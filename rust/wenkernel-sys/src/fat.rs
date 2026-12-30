// SPDX-License-Identifier: GPL-3.0-or-later
//! M14.2：FAT12/16/32（vfat）VFS 后端。


use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::cmp::min;
use core::ffi::c_void;
use core::ptr;

use crate::fsabi::{
    Attr, InodeOps, Setattr, Superblock, ATTR_ATIME, ATTR_GID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE,
    ATTR_UID, NODE_DIR, NODE_FILE,
};

unsafe extern "C" {
    fn wenkernel_vfs_mount_root(sb: *mut c_void) -> i32;
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_blk_write(index: u32, offset: u64, buf: *const u8, len: u64) -> i64;
}

/// 超级块 magic（VFS 只当作后端标识，不参与分派）。
const FAT_MAGIC: u64 = 0x5646_4154_0001;
/// 与 `kernel/fs/vfs.h` 的 `WENKERNEL_NAME_MAX` 一致（含结尾 NUL）。
const VFS_NAME_MAX: usize = 256;
/// 目录/根 inode 编号（0 不可用，1 恒为根）。
const ROOT_INO: u64 = 1;
const DIRENT: u64 = 32;
/// 单次块设备传输上限（`blk::kMaxIoBytes`）。
const IO_CHUNK: usize = 4096;
/// 簇缓冲上限：允许 64 KiB 簇（32 扇区 × 2 KiB 扇区），内核堆分配。
const MAX_CLUSTER_BYTES: u64 = 65536;

const EPERM: i32 = -1;
const ENOENT: i32 = -2;
const EIO: i32 = -5;
const EEXIST: i32 = -17;
const ENODEV: i32 = -19;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EFBIG: i32 = -27;
const ENOSPC: i32 = -28;
const EROFS: i32 = -30;
const ENAMETOOLONG: i32 = -36;
const ENOTEMPTY: i32 = -39;
const EOPNOTSUPP: i32 = -95;

const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_HIDDEN: u8 = 0x02;
const ATTR_SYSTEM: u8 = 0x04;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = 0x0F;

/// FAT 短名的合法字符集（其余字符只能经 LFN 表达）。
const SFN_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&";

fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn wr16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/* ---------------- 时间：FAT 日期时间 ↔ Unix 秒（UTC 近似） ---------------- */

/// Howard Hinnant 的 days→civil（1970-01-01 起的天数）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// civil→days（与 `civil_from_days` 互逆）。
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

/// Unix 秒 → FAT（date, time）。1980 年前夹到 1980-01-01，2107 年后夹到上限。
fn fat_stamp(secs: i64) -> (u16, u16) {
    let mut days = secs.div_euclid(86400);
    let mut rem = secs.rem_euclid(86400);
    let (mut y, mut mo, mut d) = civil_from_days(days);
    if y < 1980 {
        y = 1980;
        mo = 1;
        d = 1;
        days = days_from_civil(1980, 1, 1);
        rem = 0;
    } else if y > 2107 {
        y = 2107;
        mo = 12;
        d = 31;
        days = days_from_civil(2107, 12, 31);
        rem = 86398;
    }
    let _ = days;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = (rem % 60) & !1; /* FAT 时间只有 2 秒精度 */
    let date = (((y - 1980) as u16) << 9) | ((mo as u16) << 5) | (d as u16);
    let time = ((hh as u16) << 11) | ((mm as u16) << 5) | (ss as u16 / 2);
    (date, time)
}

/// FAT 日期 + 时间 → Unix 秒（UTC 近似）。
fn fat_unix(date: u16, time: u16) -> i64 {
    let y = 1980 + ((date >> 9) & 0x7F) as i64;
    let mo = ((date >> 5) & 0x0F) as u32;
    let d = (date & 0x1F) as u32;
    if mo == 0 || mo > 12 || d == 0 || d > 31 {
        return 0;
    }
    let hh = ((time >> 11) & 0x1F) as i64;
    let mm = ((time >> 5) & 0x3F) as i64;
    let ss = ((time & 0x1F) as i64) * 2;
    days_from_civil(y, mo, d) * 86400 + hh * 3600 + mm * 60 + ss
}

/* ---------------- inode 表（内存，只增不回收） ---------------- */

/// 一个 FAT 目录项对应的内存 inode。
///
/// locator 是 `(parent_cluster, parent_off)`：`parent_cluster == 0` 表示父目录
/// 是 FAT12/16 的固定根目录区，`parent_off` 是该区域内 32 字节项的字节偏移；
/// 其余情况下 `parent_cluster` 是父目录簇链首簇，`parent_off` 是父目录**流**
/// （簇链拼成的字节流）内的偏移。根 inode 自身 `parent_off == u64::MAX`。
#[derive(Clone, Copy)]
struct FatInode {
    parent_cluster: u64,
    parent_off: u64,
    first_cluster: u64,
    size: u64,
    attr: u8,
    mode: u32,
    nlink: u32,
    ctime: i64,
    mtime: i64,
    atime: i64,
    orphan: bool,
}

/// 每个已挂载 FAT 卷的私有数据（`Superblock::fs_data` 指向 leak 的 Box）。
struct FatData {
    blk: u32,
    rw: bool,
    /* BPB（挂载时一次性解出，之后只读）。 */
    bps: u64,
    spc: u64,
    cluster_bytes: u64,
    reserved: u64,
    num_fats: u64,
    fat_size: u64,
    root_entries: u64,
    total_sectors: u64,
    fat_bits: u32,
    root_cluster: u64,
    root_dir_sectors: u64,
    first_data_sector: u64,
    cluster_count: u64,
    serial: u32,
    label: [u8; 11],
    fs_type: [u8; 8],
    inodes: RefCell<Vec<FatInode>>,
    /// 簇分配游标（线性扫描的起点，减少重复遍历）。
    free_hint: Cell<u64>,
    /// 已记过一次「名字超长被跳过」的日志，避免刷屏。
    warned_long_name: Cell<bool>,
}

impl FatData {
    /* ---------------- 块设备 I/O（按字节，分块 ≤ kMaxIoBytes） ---------------- */

    fn pread(&self, off: u64, buf: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < buf.len() {
            let n = min(IO_CHUNK, buf.len() - done);
            let rc = unsafe {
                wenkernel_blk_read(
                    self.blk,
                    off + done as u64,
                    buf.as_mut_ptr().add(done),
                    n as u64,
                )
            };
            if rc != n as i64 {
                return false;
            }
            done += n;
        }
        true
    }

    fn pwrite(&self, off: u64, buf: &[u8]) -> bool {
        if !self.rw {
            return false;
        }
        let mut done = 0usize;
        while done < buf.len() {
            let n = min(IO_CHUNK, buf.len() - done);
            let rc = unsafe {
                wenkernel_blk_write(
                    self.blk,
                    off + done as u64,
                    buf.as_ptr().add(done),
                    n as u64,
                )
            };
            if rc != n as i64 {
                return false;
            }
            done += n;
        }
        true
    }

    /* ---------------- 簇与簇链 ---------------- */

    fn valid_cluster(&self, c: u64) -> bool {
        c >= 2 && c < self.cluster_count + 2
    }

    fn cluster_off(&self, c: u64) -> u64 {
        (self.first_data_sector + (c - 2) * self.spc) * self.bps
    }

    fn fat_entry_off(&self, cluster: u64, copy: u64) -> u64 {
        let base = (self.reserved + copy * self.fat_size) * self.bps;
        base + match self.fat_bits {
            12 => cluster + cluster / 2,
            16 => cluster * 2,
            _ => cluster * 4,
        }
    }

    fn eoc(&self) -> u64 {
        match self.fat_bits {
            12 => 0x0FFF,
            16 => 0xFFFF,
            _ => 0x0FFF_FFFF,
        }
    }

    fn is_eoc(&self, v: u64) -> bool {
        match self.fat_bits {
            12 => v >= 0x0FF8,
            16 => v >= 0xFFF8,
            _ => v >= 0x0FFF_FFF8,
        }
    }

    fn read_fat(&self, cluster: u64) -> u64 {
        let off = self.fat_entry_off(cluster, 0);
        match self.fat_bits {
            12 => {
                let mut b = [0u8; 2];
                if !self.pread(off, &mut b) {
                    return 0x0FFF;
                }
                let v = u16::from_le_bytes(b);
                /* 奇数簇号取高 12 位，偶数簇号取低 12 位。 */
                (if cluster & 1 == 0 { v & 0x0FFF } else { v >> 4 }) as u64
            }
            16 => {
                let mut b = [0u8; 2];
                if !self.pread(off, &mut b) {
                    return 0xFFFF;
                }
                u16::from_le_bytes(b) as u64
            }
            _ => {
                let mut b = [0u8; 4];
                if !self.pread(off, &mut b) {
                    return 0x0FFF_FFFF;
                }
                (u32::from_le_bytes(b) & 0x0FFF_FFFF) as u64
            }
        }
    }

    /// 写 FAT 表项（**所有副本**都写；FAT12 两表项共享字节，需 RMW）。
    fn write_fat(&self, cluster: u64, value: u64) -> bool {
        if !self.rw {
            return false;
        }
        for copy in 0..self.num_fats {
            let off = self.fat_entry_off(cluster, copy);
            let ok = match self.fat_bits {
                12 => {
                    let mut b = [0u8; 2];
                    if !self.pread(off, &mut b) {
                        return false;
                    }
                    let v = u16::from_le_bytes(b);
                    let nv = if cluster & 1 == 0 {
                        (v & 0xF000) | ((value as u16) & 0x0FFF)
                    } else {
                        (v & 0x000F) | (((value as u16) & 0x0FFF) << 4)
                    };
                    self.pwrite(off, &nv.to_le_bytes())
                }
                16 => self.pwrite(off, &(value as u16).to_le_bytes()),
                _ => self.pwrite(off, &((value as u32) & 0x0FFF_FFFF).to_le_bytes()),
            };
            if !ok {
                return false;
            }
        }
        true
    }

    /// 簇链上第 `n` 个簇（0 起）。
    fn chain_nth(&self, first: u64, n: u64) -> Option<u64> {
        let mut c = first;
        let mut i = 0u64;
        while self.valid_cluster(c) {
            if i == n {
                return Some(c);
            }
            let v = self.read_fat(c);
            if self.is_eoc(v) || !self.valid_cluster(v) {
                return None;
            }
            c = v;
            i += 1;
            if i > self.cluster_count {
                return None;
            }
        }
        None
    }

    fn chain_len(&self, first: u64) -> u64 {
        let mut c = first;
        let mut n = 0u64;
        while self.valid_cluster(c) {
            n += 1;
            let v = self.read_fat(c);
            if self.is_eoc(v) || !self.valid_cluster(v) {
                break;
            }
            c = v;
            if n > self.cluster_count {
                break;
            }
        }
        n
    }

    fn free_chain(&self, first: u64) -> bool {
        let mut c = first;
        let mut n = 0u64;
        while self.valid_cluster(c) {
            let v = self.read_fat(c);
            if !self.write_fat(c, 0) {
                return false;
            }
            if self.is_eoc(v) || !self.valid_cluster(v) {
                break;
            }
            c = v;
            n += 1;
            if n > self.cluster_count {
                break;
            }
        }
        true
    }

    /// 分配一个空闲簇并写 EOC。返回簇号。
    fn alloc_cluster(&self) -> Option<u64> {
        if !self.rw {
            return None;
        }
        let end = self.cluster_count + 2;
        let start = self.free_hint.get().clamp(2, end);
        /* 从游标线性扫到尾，再从头扫到游标：避免每次都从 2 开始。 */
        for round in 0..2 {
            let (lo, hi) = if round == 0 { (start, end) } else { (2, start) };
            let mut c = lo;
            while c < hi {
                if self.read_fat(c) == 0 {
                    if !self.write_fat(c, self.eoc()) {
                        return None;
                    }
                    self.free_hint.set(c + 1);
                    return Some(c);
                }
                c += 1;
            }
        }
        None
    }

    /// 保证簇链有第 `index` 簇（0 起），必要时扩容。返回该簇号。
    fn ensure_chain(&self, first: &mut u64, index: u64) -> Option<u64> {
        if !self.valid_cluster(*first) {
            let c = self.alloc_cluster()?;
            *first = c;
            if index == 0 {
                return Some(c);
            }
        }
        let mut c = *first;
        let mut i = 0u64;
        loop {
            if i == index {
                return Some(c);
            }
            let v = self.read_fat(c);
            if self.is_eoc(v) || !self.valid_cluster(v) {
                let n = self.alloc_cluster()?;
                if !self.write_fat(c, n) {
                    return None;
                }
                c = n;
            } else {
                c = v;
            }
            i += 1;
            if i > self.cluster_count {
                return None;
            }
        }
    }

    /// 把簇清零（新分配的目录簇/新文件簇）。
    fn zero_cluster(&self, cluster: u64) -> bool {
        let n = self.cluster_bytes as usize;
        if n as u64 > MAX_CLUSTER_BYTES {
            return false;
        }
        let zeros = vec![0u8; n];
        self.pwrite(self.cluster_off(cluster), &zeros)
    }

    /* ---------------- 文件数据流（按簇链读写） ---------------- */

    /// 从簇链读 `off` 起的 `buf.len()` 字节；链尾之外填 0（稀疏空洞）。
    fn chain_read(&self, first: u64, off: u64, buf: &mut [u8]) -> bool {
        if buf.is_empty() {
            return true;
        }
        let cb = self.cluster_bytes;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = off + done as u64;
            let idx = pos / cb;
            let inblock = (pos % cb) as usize;
            let chunk = min(buf.len() - done, (cb as usize) - inblock);
            match self.chain_nth(first, idx) {
                Some(c) => {
                    if !self.pread(
                        self.cluster_off(c) + inblock as u64,
                        &mut buf[done..done + chunk],
                    ) {
                        return false;
                    }
                }
                None => {
                    for b in &mut buf[done..done + chunk] {
                        *b = 0;
                    }
                }
            }
            done += chunk;
        }
        true
    }

    /// 写簇链（按需分配）；`first` 可能被改成新分配的首簇。
    fn chain_write(&self, first: &mut u64, off: u64, buf: &[u8]) -> bool {
        if buf.is_empty() {
            return true;
        }
        let cb = self.cluster_bytes;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = off + done as u64;
            let idx = pos / cb;
            let inblock = (pos % cb) as usize;
            let chunk = min(buf.len() - done, (cb as usize) - inblock);
            let c = match self.ensure_chain(first, idx) {
                Some(c) => c,
                None => return false,
            };
            if !self.pwrite(
                self.cluster_off(c) + inblock as u64,
                &buf[done..done + chunk],
            ) {
                return false;
            }
            done += chunk;
        }
        true
    }

    /* ---------------- inode 表 ---------------- */

    fn inode(&self, ino: u64) -> Option<FatInode> {
        let v = self.inodes.borrow();
        match v.get(ino as usize) {
            Some(it) if !it.orphan => Some(*it),
            _ => None,
        }
    }

    fn update_inode(&self, ino: u64, f: impl FnOnce(&mut FatInode)) {
        let mut v = self.inodes.borrow_mut();
        if let Some(it) = v.get_mut(ino as usize) {
            f(it);
        }
    }

    fn node_type(fi: &FatInode) -> u32 {
        if fi.attr & ATTR_DIRECTORY != 0 {
            NODE_DIR
        } else {
            NODE_FILE
        }
    }

    fn is_root(&self, fi: &FatInode) -> bool {
        fi.parent_off == u64::MAX
    }

    /// 目录的「父目录键」：固定根区用 0，其余用目录自身首簇。
    fn parent_key(&self, dir: &FatInode) -> u64 {
        if self.is_root(dir) && self.fat_bits != 32 {
            0
        } else {
            dir.first_cluster
        }
    }

    /* ---------------- 目录流 ---------------- */

    fn root_area_off(&self) -> u64 {
        (self.reserved + self.num_fats * self.fat_size) * self.bps
    }

    fn dir_stream(&self, dir: &FatInode) -> (u64, bool) {
        if self.is_root(dir) && self.fat_bits != 32 {
            (0, true)
        } else {
            (dir.first_cluster, false)
        }
    }

    fn dir_len(&self, dir: &FatInode) -> u64 {
        let (first, fixed) = self.dir_stream(dir);
        if fixed {
            self.root_entries * DIRENT
        } else if self.valid_cluster(first) {
            self.chain_len(first) * self.cluster_bytes
        } else {
            0
        }
    }

    /// 读目录流（`first == 0` 且 fixed 时读固定根区）。
    fn dir_read(&self, dir: &FatInode, off: u64, buf: &mut [u8]) -> bool {
        let (first, fixed) = self.dir_stream(dir);
        if fixed {
            return off + buf.len() as u64 <= self.root_entries * DIRENT
                && self.pread(self.root_area_off() + off, buf);
        }
        if buf.is_empty() {
            return true;
        }
        let cb = self.cluster_bytes;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = off + done as u64;
            let idx = pos / cb;
            let inblock = (pos % cb) as usize;
            let chunk = min(buf.len() - done, (cb as usize) - inblock);
            match self.chain_nth(first, idx) {
                Some(c) => {
                    if !self.pread(
                        self.cluster_off(c) + inblock as u64,
                        &mut buf[done..done + chunk],
                    ) {
                        return false;
                    }
                }
                None => return false,
            }
            done += chunk;
        }
        true
    }

    /// 写目录流（调用方保证容量已够）。
    fn dir_write(&self, dir: &FatInode, off: u64, buf: &[u8]) -> bool {
        let (first, fixed) = self.dir_stream(dir);
        if fixed {
            return off + buf.len() as u64 <= self.root_entries * DIRENT
                && self.pwrite(self.root_area_off() + off, buf);
        }
        if buf.is_empty() {
            return true;
        }
        let cb = self.cluster_bytes;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = off + done as u64;
            let idx = pos / cb;
            let inblock = (pos % cb) as usize;
            let chunk = min(buf.len() - done, (cb as usize) - inblock);
            match self.chain_nth(first, idx) {
                Some(c) => {
                    if !self.pwrite(
                        self.cluster_off(c) + inblock as u64,
                        &buf[done..done + chunk],
                    ) {
                        return false;
                    }
                }
                None => return false,
            }
            done += chunk;
        }
        true
    }

    /// 保证目录流至少有 `end` 字节；必要时给簇链扩容并清零新簇。
    /// 固定根区不能增长（返 false → 调用方 -ENOSPC）。
    fn dir_reserve(&self, dir: &mut FatInode, end: u64) -> bool {
        let (_, fixed) = self.dir_stream(dir);
        if fixed {
            return end <= self.root_entries * DIRENT;
        }
        let cb = self.cluster_bytes;
        let need = (end + cb - 1) / cb;
        let mut have = self.chain_len(dir.first_cluster);
        let mut last = match self.chain_nth(dir.first_cluster, have.saturating_sub(1)) {
            Some(c) if have > 0 => c,
            _ => 0,
        };
        while have < need {
            let c = match self.alloc_cluster() {
                Some(c) => c,
                None => return false,
            };
            if !self.zero_cluster(c) {
                return false;
            }
            if last == 0 {
                dir.first_cluster = c;
            } else if !self.write_fat(last, c) {
                return false;
            }
            last = c;
            have += 1;
        }
        true
    }

    /// 从某个父目录（`parent_cluster == 0` 表示固定根区）读 32 字节项。
    fn read_item(&self, parent_cluster: u64, off: u64) -> Option<[u8; 32]> {
        let mut b = [0u8; 32];
        if parent_cluster == 0 {
            if off + DIRENT > self.root_entries * DIRENT {
                return None;
            }
            if !self.pread(self.root_area_off() + off, &mut b) {
                return None;
            }
            return Some(b);
        }
        let cb = self.cluster_bytes;
        let idx = off / cb;
        let inblock = off % cb;
        let c = self.chain_nth(parent_cluster, idx)?;
        if !self.pread(self.cluster_off(c) + inblock, &mut b) {
            return None;
        }
        Some(b)
    }

    fn write_item(&self, parent_cluster: u64, off: u64, b: &[u8; 32]) -> bool {
        if parent_cluster == 0 {
            if off + DIRENT > self.root_entries * DIRENT {
                return false;
            }
            return self.pwrite(self.root_area_off() + off, b);
        }
        let cb = self.cluster_bytes;
        let idx = off / cb;
        let inblock = off % cb;
        match self.chain_nth(parent_cluster, idx) {
            Some(c) => self.pwrite(self.cluster_off(c) + inblock, b),
            None => false,
        }
    }
}

/* ---------------- 目录项解码（短名 + LFN） ---------------- */

#[derive(Clone)]
struct DirEntry {
    off: u64,
    attr: u8,
    short: [u8; 11],
    ntres: u8,
    /// 显示名（UTF-8，无 NUL）。
    name: Vec<u8>,
    first_cluster: u64,
    size: u64,
    mtime: i64,
    atime: i64,
    ctime: i64,
}

fn short_checksum(short: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in short.iter() {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    /* 上式等价于 ((sum >> 1) | ((sum & 1) << 7)) + b。 */
    sum
}

fn utf16_to_utf8(u: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(u.len());
    let mut i = 0usize;
    while i < u.len() {
        let c = u[i];
        if (0xD800..0xDC00).contains(&c) && i + 1 < u.len() && (0xDC00..0xE000).contains(&u[i + 1]) {
            let cp = 0x10000u32 + (((c as u32) - 0xD800) << 10) + ((u[i + 1] as u32) - 0xDC00);
            i += 2;
            push_utf8(&mut out, cp);
            continue;
        }
        let cp = if c == 0 || c == 0xFFFF {
            i += 1;
            continue;
        } else {
            c as u32
        };
        i += 1;
        push_utf8(&mut out, if cp >= 0xD800 && cp < 0xE000 { 0xFFFD } else { cp });
    }
    out
}

fn push_utf8(out: &mut Vec<u8>, cp: u32) {
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.push(0xC0 | (cp >> 6) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else if cp < 0x10000 {
        out.push(0xE0 | (cp >> 12) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else {
        out.push(0xF0 | (cp >> 18) as u8);
        out.push(0x80 | ((cp >> 12) & 0x3F) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    }
}

fn utf8_to_utf16(s: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        let b0 = s[i];
        let (cp, n) = if b0 < 0x80 {
            (b0 as u32, 1)
        } else if b0 & 0xE0 == 0xC0 && i + 1 < s.len() {
            ((((b0 & 0x1F) as u32) << 6) | (s[i + 1] & 0x3F) as u32, 2)
        } else if b0 & 0xF0 == 0xE0 && i + 2 < s.len() {
            (
                (((b0 & 0x0F) as u32) << 12)
                    | (((s[i + 1] & 0x3F) as u32) << 6)
                    | (s[i + 2] & 0x3F) as u32,
                3,
            )
        } else if b0 & 0xF8 == 0xF0 && i + 3 < s.len() {
            (
                (((b0 & 0x07) as u32) << 18)
                    | (((s[i + 1] & 0x3F) as u32) << 12)
                    | (((s[i + 2] & 0x3F) as u32) << 6)
                    | (s[i + 3] & 0x3F) as u32,
                4,
            )
        } else {
            (0xFFFD, 1)
        };
        i += n;
        if cp < 0x10000 {
            out.push(cp as u16);
        } else {
            let v = cp - 0x10000;
            out.push(0xD800 | (v >> 10) as u16);
            out.push(0xDC00 | (v & 0x3FF) as u16);
        }
    }
    out
}

/// 短名 11 字节 → 显示名（`NAME.EXT`），按 ntres 的标志位折叠大小写。
fn short_display(short: &[u8; 11], ntres: u8) -> Vec<u8> {
    let mut base: Vec<u8> = short[..8].iter().copied().filter(|&c| c != b' ').collect();
    let mut ext: Vec<u8> = short[8..].iter().copied().filter(|&c| c != b' ').collect();
    /* NT 保留字节：bit3=基名小写，bit4=扩展名小写。 */
    if ntres & 0x08 != 0 {
        for c in &mut base {
            *c = c.to_ascii_lowercase();
        }
    }
    if ntres & 0x10 != 0 {
        for c in &mut ext {
            *c = c.to_ascii_lowercase();
        }
    }
    let mut out = base;
    if !ext.is_empty() {
        out.push(b'.');
        out.extend_from_slice(&ext);
    }
    out
}

/// 名字比较：ASCII 不区分大小写，非 ASCII 精确比较（vfat 的实际情况）。
fn name_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .all(|(&x, &y)| x == y || x.to_ascii_lowercase() == y.to_ascii_lowercase())
}

fn is_dot_name(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/* ---------------- VFS 回调 ---------------- */

fn data_of(sb: *mut Superblock) -> Option<&'static FatData> {
    unsafe {
        let p = (*sb).fs_data as *mut FatData;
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

impl FatData {
    fn new_inode(
        &self,
        parent_cluster: u64,
        parent_off: u64,
        first_cluster: u64,
        size: u64,
        attr: u8,
        now: i64,
    ) -> u64 {
        let perms = if attr & ATTR_READ_ONLY != 0 {
            0o555
        } else if attr & ATTR_DIRECTORY != 0 {
            0o755
        } else {
            0o644
        };
        let mut v = self.inodes.borrow_mut();
        v.push(FatInode {
            parent_cluster,
            parent_off,
            first_cluster,
            size,
            attr,
            mode: perms,
            nlink: 1,
            ctime: now,
            mtime: now,
            atime: now,
            orphan: false,
        });
        (v.len() - 1) as u64
    }

    fn inode_by_locator(&self, parent_cluster: u64, parent_off: u64) -> Option<u64> {
        let v = self.inodes.borrow();
        for (i, it) in v.iter().enumerate() {
            if i > 0
                && !it.orphan
                && it.parent_cluster == parent_cluster
                && it.parent_off == parent_off
            {
                return Some(i as u64);
            }
        }
        None
    }

    fn orphan_by_locator(&self, parent_cluster: u64, parent_off: u64) {
        let mut v = self.inodes.borrow_mut();
        for it in v.iter_mut() {
            if it.parent_cluster == parent_cluster && it.parent_off == parent_off {
                it.orphan = true;
            }
        }
    }

    /// 把内存 inode 的簇号/大小/时间写回目录项（FAT 没有独立 inode 表）。
    fn commit_meta(&self, fi: &FatInode) -> bool {
        if self.is_root(fi) {
            return true;
        }
        let mut b = match self.read_item(fi.parent_cluster, fi.parent_off) {
            Some(b) => b,
            None => return false,
        };
        let (date, time) = fat_stamp(fi.mtime);
        wr16(&mut b, 20, ((fi.first_cluster >> 16) & 0xFFFF) as u16);
        wr16(&mut b, 22, time);
        wr16(&mut b, 24, date);
        wr16(&mut b, 26, (fi.first_cluster & 0xFFFF) as u16);
        wr32(&mut b, 28, fi.size as u32);
        self.write_item(fi.parent_cluster, fi.parent_off, &b)
    }

    /// 截断到 `new_size`（释放多余簇）。`fi` 就地更新，调用方负责 commit。
    fn truncate_inode(&self, fi: &mut FatInode, new_size: u64) -> i32 {
        if new_size > u32::MAX as u64 {
            return EFBIG;
        }
        let cb = self.cluster_bytes;
        if new_size == 0 {
            if self.valid_cluster(fi.first_cluster) && !self.free_chain(fi.first_cluster) {
                return EIO;
            }
            fi.first_cluster = 0;
        } else {
            let keep = (new_size + cb - 1) / cb;
            if let Some(last) = self.chain_nth(fi.first_cluster, keep - 1) {
                let next = self.read_fat(last);
                if !self.is_eoc(next) && self.valid_cluster(next) {
                    if !self.free_chain(next) || !self.write_fat(last, self.eoc()) {
                        return EIO;
                    }
                }
            }
        }
        fi.size = new_size;
        0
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
    let dir = match d.inode(dir_ino) {
        Some(i) => i,
        None => return ENOENT,
    };
    if FatData::node_type(&dir) != NODE_DIR {
        return ENOTDIR;
    }
    let nm = match name_arg(name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match d.find_entry(&dir, &nm) {
        Some(e) => {
            let pc = d.parent_key(&dir);
            let ino = match d.inode_by_locator(pc, e.off) {
                Some(i) => i,
                None => d.new_inode(
                    pc,
                    e.off,
                    e.first_cluster,
                    e.size,
                    e.attr,
                    if e.mtime != 0 { e.mtime } else { e.ctime },
                ),
            };
            unsafe {
                *out_ino = ino;
                *out_type = if e.attr & ATTR_DIRECTORY != 0 {
                    NODE_DIR
                } else {
                    NODE_FILE
                };
            }
            0
        }
        None => ENOENT,
    }
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    let fi = match d.inode(ino) {
        Some(i) => i,
        None => return ENOENT,
    };
    let dir = fi.attr & ATTR_DIRECTORY != 0;
    let size = if dir { d.dir_len(&fi) } else { fi.size };
    let mode = (if dir { 0o040000u32 } else { 0o100000u32 }) | (fi.mode & 0o7777);
    let a = Attr {
        ino,
        typ: FatData::node_type(&fi),
        mode,
        size,
        nlink: if dir { 2 } else { 1 },
        uid: 0,
        gid: 0,
        rdev: 0,
        atime_sec: fi.atime,
        atime_nsec: 0,
        mtime_sec: fi.mtime,
        mtime_nsec: 0,
        ctime_sec: fi.ctime,
        ctime_nsec: 0,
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
    let fi = match d.inode(ino) {
        Some(i) => i,
        None => return ENOENT as i64,
    };
    if fi.attr & ATTR_DIRECTORY != 0 {
        return EISDIR as i64;
    }
    if off >= fi.size {
        return 0;
    }
    let n = min(len, fi.size - off) as usize;
    if n == 0 {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    if !d.chain_read(fi.first_cluster, off, slice) {
        return EIO as i64;
    }
    n as i64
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
    let mut fi = match d.inode(ino) {
        Some(i) => i,
        None => return ENOENT as i64,
    };
    if fi.attr & ATTR_DIRECTORY != 0 {
        return EISDIR as i64;
    }
    if off + len > u32::MAX as u64 {
        return EFBIG as i64;
    }
    if len == 0 {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts(buf, len as usize) };
    if !d.chain_write(&mut fi.first_cluster, off, slice) {
        return EIO as i64;
    }
    let end = off + len;
    if end > fi.size {
        fi.size = end;
    }
    fi.mtime = crate::time::unix_now().0;
    if !d.commit_meta(&fi) {
        return EIO as i64;
    }
    d.update_inode(ino, |it| {
        it.first_cluster = fi.first_cluster;
        it.size = fi.size;
        it.mtime = fi.mtime;
        it.ctime = fi.ctime;
    });
    len as i64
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
    let dir = match d.inode(ino) {
        Some(i) => i,
        None => return ENOENT,
    };
    if dir.attr & ATTR_DIRECTORY == 0 {
        return ENOTDIR;
    }
    let pc = d.parent_key(&dir);
    let mut nth = 0u64;
    let mut hit: Option<DirEntry> = None;
    let ok = d.for_each_dir(&dir, |e| {
        if is_dot_name(&e.name) {
            return true; /* VFS 层自己合成 "." 与 ".." */
        }
        if e.name.len() >= VFS_NAME_MAX {
            if !d.warned_long_name.get() {
                d.warned_long_name.set(true);
                crate::klog!("[vfat] entry name longer than {} bytes skipped", VFS_NAME_MAX - 1);
            }
            return true;
        }
        if nth == index {
            hit = Some(e.clone());
            false
        } else {
            nth += 1;
            true
        }
    });
    if !ok {
        return EIO;
    }
    match hit {
        None => 1, /* 结束 */
        Some(e) => {
            let ino = match d.inode_by_locator(pc, e.off) {
                Some(i) => i,
                None => d.new_inode(
                    pc,
                    e.off,
                    e.first_cluster,
                    e.size,
                    e.attr,
                    if e.mtime != 0 { e.mtime } else { e.ctime },
                ),
            };
            unsafe {
                ptr::copy_nonoverlapping(e.name.as_ptr(), name_out, e.name.len());
                *name_out.add(e.name.len()) = 0;
                *out_ino = ino;
                *out_type = if e.attr & ATTR_DIRECTORY != 0 {
                    NODE_DIR
                } else {
                    NODE_FILE
                };
            }
            0
        }
    }
}

/* ---------------- 名字编码：8.3 短名 + LFN ---------------- */

fn split_name(name: &[u8]) -> (&[u8], &[u8]) {
    /* 以最后一个点分割（只有前导点或没有点 → 无扩展名）。 */
    match name.iter().rposition(|&c| c == b'.') {
        Some(pos) if pos > 0 => (&name[..pos], &name[pos + 1..]),
        _ => (name, &[]),
    }
}

fn sfn_char_ok(c: u8) -> bool {
    SFN_CHARS.contains(&c)
}

/// 名字能否直接当 8.3 短名（大写化后逐字符合法且长度够）。
fn try_short(name: &[u8]) -> Option<[u8; 11]> {
    let (base, ext) = split_name(name);
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    let mut out = [b' '; 11];
    for (i, &c) in base.iter().enumerate() {
        let u = c.to_ascii_uppercase();
        if !sfn_char_ok(u) {
            return None;
        }
        out[i] = u;
    }
    for (i, &c) in ext.iter().enumerate() {
        let u = c.to_ascii_uppercase();
        if !sfn_char_ok(u) {
            return None;
        }
        out[8 + i] = u;
    }
    Some(out)
}

/// 生成 `NAME~N.EXT` 形式的短名（非法字符一律替换成 `_`）。
fn tilde_short(name: &[u8], n: u32) -> [u8; 11] {
    let (base, ext) = split_name(name);
    let tail = {
        let mut buf = [0u8; 8];
        let mut len = 0usize;
        let mut v = n;
        loop {
            buf[len] = b'0' + (v % 10) as u8;
            len += 1;
            v /= 10;
            if v == 0 || len == 8 {
                break;
            }
        }
        let mut s = [0u8; 8];
        for i in 0..len {
            s[i] = buf[len - 1 - i];
        }
        (s, len)
    };
    let (digits, dlen) = tail;
    let mut out = [b' '; 11];
    let keep = if 8 > dlen + 1 { 8 - dlen - 1 } else { 0 };
    let src = if base.is_empty() { b"_".as_slice() } else { base };
    for i in 0..min(keep, src.len()) {
        let u = src[i].to_ascii_uppercase();
        out[i] = if sfn_char_ok(u) { u } else { b'_' };
    }
    out[keep] = b'~';
    out[keep + 1..keep + 1 + dlen].copy_from_slice(&digits[..dlen]);
    for i in 0..min(3, ext.len()) {
        let u = ext[i].to_ascii_uppercase();
        out[8 + i] = if sfn_char_ok(u) { u } else { b'_' };
    }
    out
}

/// LFN 项内第 `k`（0..13）个 UTF-16 字符在 32 字节项里的字节偏移。
///
/// 长名项**不是**从偏移 1 起连续排 13 个 UTF-16 单元：11..14 这三个字节被
/// attr(0x0F) / type / 短名校验和占用，字符因此被切成 5 + 6 + 2 三段：
///   字符 0..4  → 1,3,5,7,9
///   字符 5..10 → 14,16,18,20,22,24
///   字符 11,12 → 28,30
/// 早先按 `1 + k*2` 连续写满 13 个单元，写第 5、6 个字符时正好把 attr 与
/// 校验和覆盖成字符的低字节，磁盘上那几项就既不是长名项（attr != 0x0F）
/// 也不是合法短名项，`find_entry` 自然查不到长名（自测 LFN 用例必失败）。
const fn lfn_char_off(k: usize) -> usize {
    if k < 5 {
        1 + k * 2
    } else if k < 11 {
        14 + (k - 5) * 2
    } else {
        28 + (k - 11) * 2
    }
}

/// 构造 LFN 项序列（按磁盘顺序：序号从高到低）。
fn make_lfn(name: &[u8], short: &[u8; 11]) -> Vec<[u8; 32]> {
    let u = utf8_to_utf16(name);
    let count = (u.len() + 12) / 13;
    let sum = short_checksum(short);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let ord = (count - i) as u8;
        let mut b = [0u8; 32];
        /* 先按规范填未用字符位（0xFFFF），再写头三个字节与校验和，最后写
         * 字符 —— 字符占的偏移与 11..14 不重叠，写序无所谓，但仍按此序便于对照
         * 规范图。 */
        for k in 0..13 {
            wr16(&mut b, lfn_char_off(k), 0xFFFF);
        }
        b[0] = ord | if ord as usize == count { 0x40 } else { 0 };
        b[11] = ATTR_LFN;
        b[12] = 0;
        b[13] = sum;
        /* 序号 ord 的项承载第 (ord-1)*13 起的 13 个 UTF-16 单元；整名对齐时
         * 最后一格既无 NUL 也无 0xFFFF（规范允许）。 */
        let base = (ord as usize - 1) * 13;
        for k in 0..13 {
            let idx = base + k;
            let v = if idx < u.len() {
                u[idx]
            } else if idx == u.len() {
                0
            } else {
                0xFFFF
            };
            wr16(&mut b, lfn_char_off(k), v);
        }
        out.push(b);
    }
    out
}

/// 打包短名目录项（32 字节）。
#[allow(clippy::too_many_arguments)]
fn pack_entry(
    short: &[u8; 11],
    attr: u8,
    ntres: u8,
    first_cluster: u64,
    size: u64,
    now: i64,
) -> [u8; 32] {
    let (date, time) = fat_stamp(now);
    let mut b = [0u8; 32];
    b[..11].copy_from_slice(short);
    b[11] = attr;
    b[12] = ntres;
    b[13] = 0; /* crt_tenth */
    wr16(&mut b, 14, time);
    wr16(&mut b, 16, date);
    wr16(&mut b, 18, date); /* lst_acc_date */
    wr16(&mut b, 20, ((first_cluster >> 16) & 0xFFFF) as u16);
    wr16(&mut b, 22, time);
    wr16(&mut b, 24, date);
    wr16(&mut b, 26, (first_cluster & 0xFFFF) as u16);
    wr32(&mut b, 28, size as u32);
    b
}

impl FatData {
    /* ---------------- 目录遍历 ---------------- */

    /// 遍历目录项（含 LFN 组装）。`f` 返回 false 提前结束。
    /// 返回值：false 表示 I/O 失败（区别于「正常扫到结尾」）。
    fn for_each_dir(&self, dir: &FatInode, mut f: impl FnMut(&DirEntry) -> bool) -> bool {
        let len = self.dir_len(dir);
        let key = self.parent_key(dir);
        let mut off = 0u64;
        let mut lfn: Vec<u16> = Vec::new();
        let mut lfn_count = 0usize;
        let mut lfn_sum = 0u8;
        let mut lfn_ok = false;
        while off + DIRENT <= len {
            let b = match self.read_item(key, off) {
                Some(b) => b,
                None => return false,
            };
            let first = b[0];
            if first == 0 {
                return true; /* 0x00：后面全是空项 */
            }
            if first == 0xE5 {
                lfn.clear();
                lfn_ok = false;
                off += DIRENT;
                continue;
            }
            let attr = b[11];
            if attr == ATTR_LFN {
                let ord = first as usize;
                let part = ord & 0x1F;
                if ord & 0x40 != 0 {
                    /* 新的一组 LFN，从最高序号开始。 */
                    lfn_count = part;
                    lfn_sum = b[13];
                    lfn_ok = part >= 1 && part <= 20;
                    lfn.clear();
                    lfn.resize(lfn_count * 13, 0);
                }
                if lfn_ok && part >= 1 && part <= lfn_count && b[13] == lfn_sum {
                    let base = (part - 1) * 13;
                    for k in 0..13 {
                        /* 字符偏移与 make_lfn 共用 lfn_char_off：LFN 项里
                         * 11..14 是 attr/type/校验和，字符分成 5+6+2 三段。 */
                        lfn[base + k] = rd16(&b, lfn_char_off(k));
                    }
                } else {
                    lfn_ok = false;
                }
                off += DIRENT;
                continue;
            }
            let mut short = [0u8; 11];
            short.copy_from_slice(&b[..11]);
            if attr & ATTR_VOLUME_ID != 0 {
                lfn.clear();
                lfn_ok = false;
                off += DIRENT;
                continue;
            }
            let name = if lfn_ok && lfn_sum == short_checksum(&short) {
                let mut u = lfn.clone();
                while let Some(&last) = u.last() {
                    if last == 0 || last == 0xFFFF {
                        u.pop();
                    } else {
                        break;
                    }
                }
                let nm = utf16_to_utf8(&u);
                if nm.is_empty() {
                    short_display(&short, b[12])
                } else {
                    nm
                }
            } else {
                short_display(&short, b[12])
            };
            lfn.clear();
            lfn_ok = false;
            let e = DirEntry {
                off,
                attr,
                short,
                ntres: b[12],
                name,
                first_cluster: ((rd16(&b, 20) as u64) << 16) | rd16(&b, 26) as u64,
                /* 短名目录项里 size 在偏移 28；偏移 8 是扩展名的三个字节。 */
                size: rd32(&b, 28) as u64,
                mtime: fat_unix(rd16(&b, 24), rd16(&b, 22)),
                atime: fat_unix(rd16(&b, 18), 0),
                ctime: fat_unix(rd16(&b, 16), rd16(&b, 14)),
            };
            if !f(&e) {
                return true;
            }
            off += DIRENT;
        }
        true
    }

    fn find_entry(&self, dir: &FatInode, name: &[u8]) -> Option<DirEntry> {
        let mut hit: Option<DirEntry> = None;
        self.for_each_dir(dir, |e| {
            if name_eq(&e.name, name) {
                hit = Some(e.clone());
                false
            } else {
                true
            }
        });
        hit
    }

    /// 目录里除 "."/".." 之外的条目数（rmdir 的非空判定）。
    fn dir_child_count(&self, dir: &FatInode) -> u32 {
        let mut n = 0u32;
        self.for_each_dir(dir, |e| {
            if !is_dot_name(&e.name) {
                n += 1;
            }
            true
        });
        n
    }

    /// 在目录流里找 `need` 字节的连续空闲项（0xE5 或 0x00 起）。
    fn free_run(&self, dir: &FatInode, need: u64, len: u64) -> Option<u64> {
        let key = self.parent_key(dir);
        let mut off = 0u64;
        let mut run = 0u64;
        let mut run_start = 0u64;
        while off + DIRENT <= len {
            let b = self.read_item(key, off)?;
            let free = b[0] == 0xE5 || b[0] == 0x00;
            if !free {
                run = 0;
                off += DIRENT;
                continue;
            }
            if run == 0 {
                run_start = off;
            }
            run += DIRENT;
            if run >= need {
                return Some(run_start);
            }
            if b[0] == 0x00 && len - (off + DIRENT) < need - run {
                return None;
            }
            off += DIRENT;
        }
        None
    }

    /// 在目录里插入一个条目（可选 LFN）；返回 32 字节短名项的偏移。
    /// `dir` 可能因扩容而更新首簇，调用方负责回写。
    fn insert_entry(
        &self,
        dir: &mut FatInode,
        name: &[u8],
        attr: u8,
        first_cluster: u64,
        size: u64,
        now: i64,
    ) -> Result<u64, i32> {
        /* 短名：先试直接 8.3，冲突/非法时退化到 NAME~N。 */
        let short = match try_short(name) {
            Some(s) if self.find_entry(dir, &short_display(&s, 0)).is_none() => s,
            _ => {
                let mut found: Option<[u8; 11]> = None;
                for n in 1..=99u32 {
                    let cand = tilde_short(name, n);
                    if self.find_entry(dir, &short_display(&cand, 0)).is_none() {
                        found = Some(cand);
                        break;
                    }
                }
                match found {
                    Some(s) => s,
                    None => return Err(EEXIST),
                }
            }
        };
        let display = short_display(&short, 0);
        let lfn = if display.as_slice() == name {
            Vec::new()
        } else {
            make_lfn(name, &short)
        };
        let need = (lfn.len() as u64 + 1) * DIRENT;
        let mut len = self.dir_len(dir);
        let mut at = self.free_run(dir, need, len);
        if at.is_none() {
            if !self.dir_reserve(dir, len + need) {
                return Err(ENOSPC);
            }
            len = self.dir_len(dir);
            at = self.free_run(dir, need, len);
        }
        let at = match at {
            Some(v) => v,
            None => return Err(ENOSPC),
        };
        for (i, b) in lfn.iter().enumerate() {
            if !self.dir_write(dir, at + i as u64 * DIRENT, b) {
                return Err(EIO);
            }
        }
        let rec = pack_entry(&short, attr, 0, first_cluster, size, now);
        let off = at + lfn.len() as u64 * DIRENT;
        if !self.dir_write(dir, off, &rec) {
            return Err(EIO);
        }
        /* 若紧接的项原本是 0x00 区的第一项，保持它的「空」语义即可。 */
        Ok(off)
    }

    /// 把某个目录项（连同它前面的 LFN 项）标记删除。
    fn mark_deleted(&self, parent_cluster: u64, off: u64) -> bool {
        let mut b = match self.read_item(parent_cluster, off) {
            Some(b) => b,
            None => return false,
        };
        b[0] = 0xE5;
        if !self.write_item(parent_cluster, off, &b) {
            return false;
        }
        let mut cur = off;
        while cur >= DIRENT {
            cur -= DIRENT;
            let mut prev = match self.read_item(parent_cluster, cur) {
                Some(b) => b,
                None => return false,
            };
            if prev[11] != ATTR_LFN || prev[0] == 0xE5 {
                break;
            }
            prev[0] = 0xE5;
            if !self.write_item(parent_cluster, cur, &prev) {
                return false;
            }
        }
        true
    }

    /// 写新目录的 "." 与 ".." 项（簇已清零）。
    fn write_dot_entries(&self, cluster: u64, parent_first: u64, now: i64) -> bool {
        let mut d1 = [b' '; 11];
        d1[0] = b'.';
        let mut d2 = [b' '; 11];
        d2[0] = b'.';
        d2[1] = b'.';
        let e1 = pack_entry(&d1, ATTR_DIRECTORY, 0, cluster, 0, now);
        let e2 = pack_entry(&d2, ATTR_DIRECTORY, 0, parent_first, 0, now);
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&e1);
        buf[32..].copy_from_slice(&e2);
        self.pwrite(self.cluster_off(cluster), &buf)
    }

    /// 改子目录里的 ".." 指向（目录被移到别的父目录时）。
    fn patch_dotdot(&self, dir_first: u64, new_parent_first: u64) -> bool {
        if !self.valid_cluster(dir_first) {
            return false;
        }
        let mut off = 0u64;
        loop {
            let mut b = match self.read_item(dir_first, off) {
                Some(b) => b,
                None => return false,
            };
            if b[0] == 0 {
                return false;
            }
            if b[11] != ATTR_LFN
                && b[0] == b'.'
                && b[1] == b'.'
                && b[2] == b' '
            {
                wr16(&mut b, 20, ((new_parent_first >> 16) & 0xFFFF) as u16);
                wr16(&mut b, 26, (new_parent_first & 0xFFFF) as u16);
                return self.write_item(dir_first, off, &b);
            }
            off += DIRENT;
        }
    }
}

/// 目录的 ".." 应指向的簇号（FAT12/16 的根目录固定区用 0）。
fn dotdot_target(d: &FatData, parent: &FatInode) -> u64 {
    if d.is_root(parent) && d.fat_bits != 32 {
        0
    } else {
        parent.first_cluster
    }
}

unsafe extern "C" fn op_create(
    sb: *mut Superblock,
    dir_ino: u64,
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
    let mut dir = match d.inode(dir_ino) {
        Some(i) => i,
        None => return ENOENT,
    };
    if FatData::node_type(&dir) != NODE_DIR {
        return ENOTDIR;
    }
    let nm = match name_arg(name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if nm == b"." || nm == b".." {
        return EEXIST;
    }
    if t != NODE_FILE && t != NODE_DIR {
        return EINVAL;
    }
    if d.find_entry(&dir, &nm).is_some() {
        return EEXIST;
    }
    let now = crate::time::unix_now().0;
    let attr = if t == NODE_DIR {
        ATTR_DIRECTORY
    } else {
        ATTR_ARCHIVE
    };
    let mut first = 0u64;
    if t == NODE_DIR {
        let c = match d.alloc_cluster() {
            Some(c) => c,
            None => return ENOSPC,
        };
        if !d.zero_cluster(c) {
            return EIO;
        }
        if !d.write_dot_entries(c, dotdot_target(d, &dir), now) {
            return EIO;
        }
        first = c;
    }
    let off = match d.insert_entry(&mut dir, &nm, attr, first, 0, now) {
        Ok(o) => o,
        Err(e) => return e,
    };
    /* 目录扩容可能换了父目录首簇：回写内存 inode 与它自己的目录项。 */
    if !d.is_root(&dir) {
        d.update_inode(dir_ino, |it| {
            it.first_cluster = dir.first_cluster;
            it.mtime = now;
        });
        if !d.commit_meta(&dir) {
            return EIO;
        }
    }
    let ino = d.new_inode(d.parent_key(&dir), off, first, 0, attr, now);
    unsafe { *out = ino };
    0
}

unsafe extern "C" fn op_unlink(sb: *mut Superblock, dir_ino: u64, name: *const u8) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let dir = match d.inode(dir_ino) {
        Some(i) => i,
        None => return ENOENT,
    };
    if FatData::node_type(&dir) != NODE_DIR {
        return ENOTDIR;
    }
    let nm = match name_arg(name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if nm == b"." || nm == b".." {
        return EPERM;
    }
    let e = match d.find_entry(&dir, &nm) {
        Some(e) => e,
        None => return ENOENT,
    };
    let pc = d.parent_key(&dir);
    if e.attr & ATTR_DIRECTORY != 0 {
        /* 非空目录不能删（VFS 层通常已拦，后端再判一次）。 */
        let child = FatInode {
            parent_cluster: pc,
            parent_off: e.off,
            first_cluster: e.first_cluster,
            size: 0,
            attr: e.attr,
            mode: 0o755,
            nlink: 2,
            ctime: 0,
            mtime: 0,
            atime: 0,
            orphan: false,
        };
        if d.dir_child_count(&child) > 0 {
            return ENOTEMPTY;
        }
    }
    if d.valid_cluster(e.first_cluster) && !d.free_chain(e.first_cluster) {
        return EIO;
    }
    if !d.mark_deleted(pc, e.off) {
        return EIO;
    }
    d.orphan_by_locator(pc, e.off);
    0
}

unsafe extern "C" fn op_rename(
    sb: *mut Superblock,
    old_dir: u64,
    old_name: *const u8,
    new_dir: u64,
    new_name: *const u8,
    flags: u32,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let od = match d.inode(old_dir) {
        Some(i) => i,
        None => return ENOENT,
    };
    let mut nd = match d.inode(new_dir) {
        Some(i) => i,
        None => return ENOENT,
    };
    if FatData::node_type(&od) != NODE_DIR || FatData::node_type(&nd) != NODE_DIR {
        return ENOTDIR;
    }
    let on = match name_arg(old_name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let nn = match name_arg(new_name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if is_dot_name(&on) || is_dot_name(&nn) {
        return EINVAL;
    }
    let oe = match d.find_entry(&od, &on) {
        Some(e) => e,
        None => return ENOENT,
    };
    let pc_old = d.parent_key(&od);
    let old_ino = d.inode_by_locator(pc_old, oe.off);
    if let Some(t) = d.find_entry(&nd, &nn) {
        if t.off == oe.off && old_dir == new_dir {
            /* 同一个项只改大小写/长名：走「摘旧 + 建新」但复用数据簇。 */
        } else {
            if flags & 1 != 0 {
                return EEXIST;
            }
            let old_is_dir = oe.attr & ATTR_DIRECTORY != 0;
            let t_is_dir = t.attr & ATTR_DIRECTORY != 0;
            if old_is_dir && !t_is_dir {
                return ENOTDIR;
            }
            if !old_is_dir && t_is_dir {
                return EISDIR;
            }
            let pc_new = d.parent_key(&nd);
            if t_is_dir {
                let child = FatInode {
                    parent_cluster: pc_new,
                    parent_off: t.off,
                    first_cluster: t.first_cluster,
                    size: 0,
                    attr: t.attr,
                    mode: 0o755,
                    nlink: 2,
                    ctime: 0,
                    mtime: 0,
                    atime: 0,
                    orphan: false,
                };
                if d.dir_child_count(&child) > 0 {
                    return ENOTEMPTY;
                }
            }
            if d.valid_cluster(t.first_cluster) && !d.free_chain(t.first_cluster) {
                return EIO;
            }
            if !d.mark_deleted(pc_new, t.off) {
                return EIO;
            }
            d.orphan_by_locator(pc_new, t.off);
        }
    }
    /* 摘掉旧项（数据簇不释放，随后挂到新名下）。 */
    if !d.mark_deleted(pc_old, oe.off) {
        return EIO;
    }
    let now = crate::time::unix_now().0;
    let off = match d.insert_entry(
        &mut nd,
        &nn,
        oe.attr & !ATTR_VOLUME_ID,
        oe.first_cluster,
        oe.size,
        if oe.mtime != 0 { oe.mtime } else { now },
    ) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if !d.is_root(&nd) {
        d.update_inode(new_dir, |it| it.first_cluster = nd.first_cluster);
        if !d.commit_meta(&nd) {
            return EIO;
        }
    }
    let pc_new = d.parent_key(&nd);
    /* 目录换父目录：修 ".."。 */
    if oe.attr & ATTR_DIRECTORY != 0 && pc_old != pc_new {
        if !d.patch_dotdot(oe.first_cluster, dotdot_target(d, &nd)) {
            return EIO;
        }
    }
    if let Some(ino) = old_ino {
        d.update_inode(ino, |it| {
            it.parent_cluster = pc_new;
            it.parent_off = off;
            it.mtime = now;
        });
    } else {
        d.new_inode(pc_new, off, oe.first_cluster, oe.size, oe.attr, now);
    }
    0
}

unsafe extern "C" fn op_setattr(sb: *mut Superblock, ino: u64, req: *const Setattr) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let mut fi = match d.inode(ino) {
        Some(i) => i,
        None => return ENOENT,
    };
    let r = unsafe { &*req };
    let now = crate::time::unix_now().0;
    /* FAT 没有 uid/gid：显式接受但忽略（偏差记文档）。 */
    let _ = r.valid & (ATTR_UID | ATTR_GID);
    if r.valid & ATTR_MODE != 0 {
        if fi.attr & ATTR_DIRECTORY == 0 {
            /* 写权限有无 ⇄ 只读属性位。 */
            if r.mode & 0o222 != 0 {
                fi.attr &= !ATTR_READ_ONLY;
            } else {
                fi.attr |= ATTR_READ_ONLY;
            }
        }
        fi.mode = r.mode & 0o7777;
    }
    if r.valid & ATTR_SIZE != 0 {
        if fi.attr & ATTR_DIRECTORY != 0 {
            return EISDIR;
        }
        let rc = d.truncate_inode(&mut fi, r.size);
        if rc < 0 {
            return rc;
        }
        fi.mtime = now;
    }
    if r.valid & ATTR_MTIME != 0 {
        fi.mtime = r.mtime_sec;
    }
    if r.valid & ATTR_ATIME != 0 {
        fi.atime = r.atime_sec;
    }
    if r.valid & (ATTR_MODE | ATTR_SIZE | ATTR_MTIME) != 0 {
        fi.ctime = now;
    }
    if !d.is_root(&fi) && !d.commit_meta(&fi) {
        return EIO;
    }
    d.update_inode(ino, |it| *it = fi);
    0
}

static OPS: InodeOps = InodeOps {
    lookup: op_lookup,
    getattr: op_getattr,
    read: op_read,
    write: op_write,
    readdir: op_readdir,
    create: op_create,
    unlink: op_unlink,
    /* FAT 没有硬链接（规格如此，不是没实现）。 */
    link: None,
    rename: op_rename,
    setattr: Some(op_setattr),
    /* FAT 没有扩展属性；ACL/capability 在 vfat 上不可用（偏差）。 */
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ---------------- 挂载 ---------------- */

/// 解析 BPB。返回 Err(负 errno)（-19 ENODEV：不是 FAT 卷）。
fn probe(blk: u32) -> Result<Box<FatData>, i32> {
    let mut sb = [0u8; 512];
    unsafe {
        if wenkernel_blk_read(blk, 0, sb.as_mut_ptr(), 512) != 512 {
            crate::klog!("[vfat] probe: read boot sector failed (blk {})", blk);
            return Err(EIO);
        }
    }
    if sb[510] != 0x55 || sb[511] != 0xAA {
        return Err(ENODEV);
    }
    let bps = rd16(&sb, 11) as u64;
    if !(bps == 512 || bps == 1024 || bps == 2048 || bps == 4096) {
        return Err(ENODEV);
    }
    let spc = sb[13] as u64;
    if spc == 0 || spc & (spc - 1) != 0 || spc * bps > MAX_CLUSTER_BYTES {
        crate::klog!("[vfat] probe: bad sectors/cluster {} (blk {})", spc, blk);
        return Err(EINVAL);
    }
    let reserved = rd16(&sb, 14) as u64;
    let num_fats = sb[16] as u64;
    let root_entries = rd16(&sb, 17) as u64;
    let total16 = rd16(&sb, 19) as u64;
    let fat16 = rd16(&sb, 22) as u64;
    let total_sectors = if total16 != 0 {
        total16
    } else {
        rd32(&sb, 32) as u64
    };
    let mut fat_size = fat16;
    let mut root_cluster = 0u64;
    let mut fat_bits = 0u32;
    if fat16 == 0 {
        /* FAT32：fat_size 与 root_cluster 在扩展 BPB 里。 */
        fat_size = rd32(&sb, 36) as u64;
        root_cluster = rd32(&sb, 44) as u64;
        fat_bits = 32;
    }
    if reserved == 0
        || num_fats == 0
        || num_fats > 4
        || fat_size == 0
        || total_sectors == 0
        || (fat_bits != 32 && root_entries == 0)
    {
        return Err(ENODEV);
    }
    let root_dir_sectors = (root_entries * DIRENT + bps - 1) / bps;
    let first_data_sector = reserved + num_fats * fat_size + root_dir_sectors;
    if first_data_sector >= total_sectors {
        return Err(ENODEV);
    }
    let cluster_count = (total_sectors - first_data_sector) / spc;
    if cluster_count == 0 {
        return Err(ENODEV);
    }
    if fat_bits == 0 {
        /* 规范阈值（与 Linux 一致：按簇总数推断 12/16/32）。 */
        fat_bits = if cluster_count < 4085 {
            12
        } else if cluster_count < 65525 {
            16
        } else {
            32
        };
    }
    if fat_bits == 32 && (root_cluster < 2 || root_cluster >= cluster_count + 2) {
        crate::klog!("[vfat] probe: bad root_cluster {} (blk {})", root_cluster, blk);
        return Err(EINVAL);
    }
    /* FAT 表容量校验：必须覆盖 cluster_count+2 个表项。 */
    let need = match fat_bits {
        12 => ((cluster_count + 2) * 3 + 1) / 2,
        16 => (cluster_count + 2) * 2,
        _ => (cluster_count + 2) * 4,
    };
    if fat_size * bps < need {
        crate::klog!(
            "[vfat] probe: fat too small ({} bytes < {}) (blk {})",
            fat_size * bps,
            need,
            blk
        );
        return Err(EINVAL);
    }
    /* 卷标/类型串：FAT12/16 在 43/54（扩展 BPB 之前），FAT32 在 71/82。 */
    let mut label = [0u8; 11];
    let mut fs_type = [0u8; 8];
    if fat_bits == 32 {
        label.copy_from_slice(&sb[71..82]);
        fs_type.copy_from_slice(&sb[82..90]);
    } else {
        label.copy_from_slice(&sb[43..54]);
        fs_type.copy_from_slice(&sb[54..62]);
    }
    let d = Box::new(FatData {
        blk,
        rw: false,
        bps,
        spc,
        cluster_bytes: spc * bps,
        reserved,
        num_fats,
        fat_size,
        root_entries,
        total_sectors,
        fat_bits,
        root_cluster,
        root_dir_sectors,
        first_data_sector,
        cluster_count,
        /* 卷序列号：FAT12/16 在扩展 BPB 的 39，FAT32 在 67。 */
        serial: if fat_bits == 32 { rd32(&sb, 67) } else { rd32(&sb, 39) },
        label,
        fs_type,
        inodes: RefCell::new(Vec::new()),
        free_hint: Cell::new(2),
        warned_long_name: Cell::new(false),
    });
    {
        /* ino 0 占位，ino 1 = 根。 */
        let mut v = d.inodes.borrow_mut();
        v.push(FatInode {
            parent_cluster: 0,
            parent_off: 0,
            first_cluster: 0,
            size: 0,
            attr: 0,
            mode: 0,
            nlink: 0,
            ctime: 0,
            mtime: 0,
            atime: 0,
            orphan: true,
        });
        v.push(FatInode {
            parent_cluster: 0,
            parent_off: u64::MAX,
            first_cluster: if fat_bits == 32 { root_cluster } else { 0 },
            size: 0,
            attr: ATTR_DIRECTORY,
            mode: 0o755,
            nlink: 2,
            ctime: 0,
            mtime: 0,
            atime: 0,
            orphan: false,
        });
    }
    crate::klog!(
        "[vfat] blk {}: FAT{} bps={} spc={} clusters={} root_entries={} rw_pending",
        blk,
        fat_bits,
        bps,
        spc,
        cluster_count,
        root_entries
    );
    Ok(d)
}

fn make_sb(d: Box<FatData>) -> *mut Superblock {
    let data = Box::leak(d);
    Box::leak(Box::new(Superblock {
        magic: FAT_MAGIC,
        fs_data: data as *mut FatData as *mut c_void,
        ops: &OPS,
        root_ino: ROOT_INO,
    }))
}

/// C ABI：把 blk 上的 FAT 卷挂为**根**。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fat_mount_root(blk: u32, rw: u32) -> i32 {
    match probe(blk) {
        Err(e) => e,
        Ok(mut d) => {
            d.rw = rw != 0;
            unsafe { wenkernel_vfs_mount_root(make_sb(d) as *mut c_void) }
        }
    }
}

/// C ABI：把 blk 上的 FAT 卷挂到 `path`。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fat_mount_at(blk: u32, path: *const u8, rw: u32) -> i32 {
    match probe(blk) {
        Err(e) => e,
        Ok(mut d) => {
            d.rw = rw != 0;
            unsafe { wenkernel_vfs_mount(path, make_sb(d) as *mut c_void) }
        }
    }
}

/// M15 第十四批：新 mount API（fsmount 432）用 —— 只造超级块、不挂载。
/// 成功返回 sb 指针，失败把负 errno 写进 `*out_err` 并返回 null。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fat_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut c_void {
    if !out_err.is_null() {
        unsafe {
            *out_err = 0;
        }
    }
    match probe(blk) {
        Err(e) => {
            if !out_err.is_null() {
                unsafe {
                    *out_err = e;
                }
            }
            core::ptr::null_mut()
        }
        Ok(mut d) => {
            d.rw = rw != 0;
            make_sb(d) as *mut c_void
        }
    }
}
/// C ABI：只探测是不是 FAT 卷（根挂载自动识别用）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fat_probe(blk: u32) -> bool {
    match probe(blk) {
        Ok(d) => {
            drop(d);
            true
        }
        Err(_) => false,
    }
}

/* ---------------- 自测（M14.2） ----------------
 * 没有真实 FAT 镜像也能验收：C++ 侧注册一块 3 MiB 擦写内存盘，这里就地格式化
 * （spc=1 → FAT16，spc=2 → FAT12；另有一块稀疏盘走 FAT32），再走一遍创建/写入/
 * 读回/readdir/长名/子目录扩容/改名/截断/删除。三种宽度共用同一份 `exercise()`
 * 断言，任一条失败即整体 FAIL。 */

/// 自测内存盘的扇区数（3 MiB）：spc=1 → 6063 簇（FAT16），spc=2 → 3046 簇（FAT12）。
const TEST_DISK_SECTORS: u64 = 6144;
/// FAT32 要 ≥ 65525 簇才立得住，512 B 扇区下约 33 MiB；C 侧是稀疏后端，只有写
/// 过的 4 KiB 块占内存，所以这里可以声明得很大而不吃静态内存。
const FAT32_TEST_DISK_SECTORS: u64 = 68000;

unsafe extern "C" {
    fn wenkernel_blk_fat_testdisk() -> i32;
    fn wenkernel_blk_fat_testdisk_release(index: u32);
    fn wenkernel_blk_fat32_testdisk() -> i32;
}

/// 往（已清零的）内存盘写一个最小可用卷：引导扇区 + 两份 FAT + 空根目录。
/// `force32` 为真时按 FAT32 布局写（根目录是 `root_cluster` 的簇链，不是固定区）。
fn format(blk: u32, total: u64, spc: u64, force32: bool) -> Result<u32, i32> {
    let bps = 512u64;
    let root_entries = if force32 { 0u64 } else { 512u64 };
    let root_dir_sectors = (root_entries * DIRENT + bps - 1) / bps;
    let reserved = 1u64;
    let num_fats = 2u64;
    /* 定点迭代：簇数 → 表项宽度 → 表字节数 → 表占的扇区数 → 重算簇数。 */
    let mut fat_size = 1u64;
    let mut bits = 12u32;
    let mut cluster_count = 0u64;
    let mut stable = false;
    for _ in 0..16 {
        let overhead = reserved + num_fats * fat_size + root_dir_sectors;
        if overhead >= total {
            return Err(EIO);
        }
        cluster_count = (total - overhead) / spc;
        bits = if force32 {
            32
        } else if cluster_count < 4085 {
            12
        } else if cluster_count < 65525 {
            16
        } else {
            32
        };
        let need = match bits {
            12 => ((cluster_count + 2) * 3 + 1) / 2,
            16 => (cluster_count + 2) * 2,
            _ => (cluster_count + 2) * 4,
        };
        let next = (need + bps - 1) / bps;
        if next == fat_size {
            stable = true;
            break;
        }
        fat_size = next;
    }
    /* FAT12/16 的自测盘够不到 32 位簇数区间；FAT32 必须真的落进 ≥65525 簇。 */
    if !stable || cluster_count < 16 || (force32 && cluster_count < 65525) {
        return Err(EIO);
    }
    let mut bs = [0u8; 512];
    bs[0] = 0xEB;
    bs[1] = 0x3C;
    bs[2] = 0x90;
    bs[3..11].copy_from_slice(b"WENOS   ");
    wr16(&mut bs, 11, bps as u16);
    bs[13] = spc as u8;
    wr16(&mut bs, 14, reserved as u16);
    bs[16] = num_fats as u8;
    bs[21] = 0xF8;
    wr16(&mut bs, 24, 63);
    wr16(&mut bs, 26, 255);
    let root_cluster = 2u32;
    if force32 {
        /* FAT32 的扩展 BPB 从 36 起，与 FAT12/16 的 drive/boot-sig 区重叠，
         * 所以两套字段只能分支写。 */
        wr16(&mut bs, 17, 0);
        wr32(&mut bs, 32, total as u32);
        wr32(&mut bs, 36, fat_size as u32);
        wr32(&mut bs, 44, root_cluster);
        wr16(&mut bs, 48, 1); /* FSInfo 扇区（本实现不读，占位给真机工具看） */
        wr16(&mut bs, 50, 6); /* 备份引导扇区 */
        bs[64] = 0x80;
        bs[66] = 0x29;
        wr32(&mut bs, 67, 0x5745_4E4F);
        bs[71..82].copy_from_slice(b"WENOSTEST  ");
        bs[82..90].copy_from_slice(b"FAT32   ");
    } else {
        wr16(&mut bs, 17, root_entries as u16);
        wr16(&mut bs, 19, total as u16);
        wr16(&mut bs, 22, fat_size as u16);
        bs[36] = 0x80;
        bs[38] = 0x29;
        wr32(&mut bs, 39, 0x5745_4E4F);
        bs[43..54].copy_from_slice(b"WENOSTEST  ");
        bs[54..62].copy_from_slice(if bits == 16 { b"FAT16   " } else { b"FAT12   " });
    }
    bs[510] = 0x55;
    bs[511] = 0xAA;
    let mut fat = [0u8; 512];
    if bits == 32 {
        /* entry0 = 0x0FFFFFF8（介质 + EOC），entry1 = EOC，entry2 = 根目录 EOC。 */
        fat[0..4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);
        fat[4..8].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0x0F]);
        fat[8..12].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0x0F]);
    } else {
        fat[0] = 0xF8; /* 介质描述子 + 保留位 */
        fat[1] = 0xFF;
        fat[2] = 0xFF;
        if bits == 16 {
            fat[3] = 0xFF;
        }
    }
    unsafe {
        if wenkernel_blk_write(blk, 0, bs.as_ptr(), 512) != 512 {
            return Err(EIO);
        }
        for i in 0..num_fats {
            let off = (reserved + i * fat_size) * bps;
            if wenkernel_blk_write(blk, off, fat.as_ptr(), 512) != 512 {
                return Err(EIO);
            }
        }
    }
    Ok(bits)
}

fn zeroed_attr() -> Attr {
    unsafe { core::mem::zeroed() }
}

/// 在一个已格式化并挂上（内存超级块）的卷上跑一遍完整语义。
fn exercise(blk: u32, expect_bits: u32) -> bool {
    let mut d = match probe(blk) {
        Ok(d) => d,
        Err(_) => return false,
    };
    if d.fat_bits != expect_bits || d.cluster_count < 16 {
        return false;
    }
    d.rw = true;
    let sb = make_sb(d);

    let mut at = zeroed_attr();
    let mut ok = unsafe { op_getattr(sb, ROOT_INO, &mut at) } == 0 && at.typ == NODE_DIR;

    /* 建文件 → 写 → 读回 → 元数据。 */
    let mut ino = 0u64;
    ok &= unsafe { op_create(sb, ROOT_INO, b"HELLO.TXT\0".as_ptr(), NODE_FILE, &mut ino) } == 0;
    let payload = b"hello fat\r\n";
    ok &= unsafe { op_write(sb, ino, payload.as_ptr(), 0, payload.len() as u64) }
        == payload.len() as i64;
    let mut rbuf = [0u8; 64];
    ok &= unsafe { op_read(sb, ino, rbuf.as_mut_ptr(), 0, payload.len() as u64) }
        == payload.len() as i64
        && &rbuf[..payload.len()] == &payload[..];
    let mut at = zeroed_attr();
    ok &= unsafe { op_getattr(sb, ino, &mut at) } == 0
        && at.size == payload.len() as u64
        && at.typ == NODE_FILE;

    /* readdir 能看见它；lookup 不区分大小写。 */
    let mut nm = [0u8; VFS_NAME_MAX];
    let mut rino = 0u64;
    let mut rtyp = 0u32;
    ok &= unsafe { op_readdir(sb, ROOT_INO, 0, nm.as_mut_ptr(), &mut rino, &mut rtyp) } == 0;
    let nlen = nm.iter().position(|&b| b == 0).unwrap_or(nm.len());
    ok &= rtyp == NODE_FILE && &nm[..nlen] == b"HELLO.TXT";
    let mut lino = 0u64;
    let mut ltyp = 0u32;
    ok &= unsafe { op_lookup(sb, ROOT_INO, b"hello.txt\0".as_ptr(), &mut lino, &mut ltyp) } == 0
        && lino == ino;

    /* 跨簇写（1500 B > 512 B 簇）与部分截断。 */
    let mut big = [0u8; 1500];
    for (i, b) in big.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    ok &= unsafe { op_write(sb, ino, big.as_ptr(), 0, big.len() as u64) } == big.len() as i64;
    let mut whole = [0u8; 1500];
    ok &= unsafe { op_read(sb, ino, whole.as_mut_ptr(), 0, big.len() as u64) }
        == big.len() as i64
        && whole[..] == big[..];
    let mut req: Setattr = unsafe { core::mem::zeroed() };
    req.valid = ATTR_SIZE;
    req.size = 100;
    ok &= unsafe { op_setattr(sb, ino, &req) } == 0;
    let mut at2 = zeroed_attr();
    ok &= unsafe { op_getattr(sb, ino, &mut at2) } == 0 && at2.size == 100;
    ok &= unsafe { op_read(sb, ino, rbuf.as_mut_ptr(), 100, 16) } == 0;
    ok &= unsafe { op_write(sb, ino, big.as_ptr(), 100, 10) } == 10;

    /* 长名（LFN）+ 改名。 */
    let mut lname = 0u64;
    ok &= unsafe {
        op_create(
            sb,
            ROOT_INO,
            b"A long file name.txt\0".as_ptr(),
            NODE_FILE,
            &mut lname,
        )
    } == 0;
    ok &= unsafe {
        op_lookup(
            sb,
            ROOT_INO,
            b"a long FILE name.TXT\0".as_ptr(),
            &mut lino,
            &mut ltyp,
        )
    } == 0
        && lino == lname;
    ok &= unsafe {
        op_rename(
            sb,
            ROOT_INO,
            b"HELLO.TXT\0".as_ptr(),
            ROOT_INO,
            b"RENAMED.TXT\0".as_ptr(),
            0,
        )
    } == 0;
    ok &= unsafe { op_lookup(sb, ROOT_INO, b"HELLO.TXT\0".as_ptr(), &mut lino, &mut ltyp) }
        == ENOENT;
    ok &= unsafe { op_lookup(sb, ROOT_INO, b"RENAMED.TXT\0".as_ptr(), &mut lino, &mut ltyp) }
        == 0;
    /* 改名后仍是同一个 inode（已打开的 fd 继续可用）。 */
    ok &= lino == ino;
    let mut at3 = zeroed_attr();
    ok &= unsafe { op_getattr(sb, ino, &mut at3) } == 0 && at3.size == 110;

    /* 子目录 + 目录扩容（16 槽/簇，40 个文件必然要长链）+ 非空目录拒删。 */
    let mut sub = 0u64;
    ok &= unsafe { op_create(sb, ROOT_INO, b"SUB\0".as_ptr(), NODE_DIR, &mut sub) } == 0;
    for i in 0..40u32 {
        let mut nmb = [0u8; 9];
        nmb[0] = b'F';
        nmb[1] = b'0' + (i / 10) as u8;
        nmb[2] = b'0' + (i % 10) as u8;
        nmb[3] = b'.';
        nmb[4] = b'D';
        nmb[5] = b'A';
        nmb[6] = b'T';
        nmb[7] = 0;
        let mut cino = 0u64;
        ok &= unsafe { op_create(sb, sub, nmb.as_ptr(), NODE_FILE, &mut cino) } == 0;
    }
    let mut count = 0u64;
    loop {
        let mut nbuf = [0u8; VFS_NAME_MAX];
        let mut cino = 0u64;
        let mut ctyp = 0u32;
        let r = unsafe { op_readdir(sb, sub, count, nbuf.as_mut_ptr(), &mut cino, &mut ctyp) };
        if r != 0 {
            break;
        }
        count += 1;
    }
    ok &= count == 40;
    /* 子目录里能查到刚建的文件。 */
    ok &= unsafe { op_lookup(sb, sub, b"F07.DAT\0".as_ptr(), &mut lino, &mut ltyp) } == 0;
    /* 非空目录不能删。 */
    ok &= unsafe { op_unlink(sb, ROOT_INO, b"SUB\0".as_ptr()) } == ENOTEMPTY;
    /* 删一个子目录文件，再删整个子目录（先清空）。 */
    ok &= unsafe { op_unlink(sb, sub, b"F07.DAT\0".as_ptr()) } == 0;
    ok &= unsafe { op_lookup(sb, sub, b"F07.DAT\0".as_ptr(), &mut lino, &mut ltyp) } == ENOENT;

    /* 删文件后空间可回收：簇链被写回 FAT，重建还能成功。 */
    ok &= unsafe { op_unlink(sb, ROOT_INO, b"RENAMED.TXT\0".as_ptr()) } == 0;
    ok &= unsafe { op_lookup(sb, ROOT_INO, b"RENAMED.TXT\0".as_ptr(), &mut lino, &mut ltyp) }
        == ENOENT;
    let mut again = 0u64;
    ok &= unsafe { op_create(sb, ROOT_INO, b"AGAIN.TXT\0".as_ptr(), NODE_FILE, &mut again) } == 0;
    ok &= unsafe { op_write(sb, again, payload.as_ptr(), 0, payload.len() as u64) }
        == payload.len() as i64;

    ok
}

/// C ABI：FAT 后端自测（就地格式化 + 全语义回归，三遍：FAT16 / FAT12 / FAT32）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fat_selftest() -> bool {
    let mut all = true;
    for (spc, want) in [(1u64, 16u32), (2u64, 12u32)] {
        let slot = unsafe { wenkernel_blk_fat_testdisk() };
        if slot < 0 {
            crate::klog!("[vfat] self-test: cannot register scratch block device");
            return false;
        }
        let blk = slot as u32;
        let pass = match format(blk, TEST_DISK_SECTORS, spc, false) {
            Ok(b) => b == want && exercise(blk, want),
            Err(_) => false,
        };
        unsafe { wenkernel_blk_fat_testdisk_release(blk) };
        crate::klog!(
            "[vfat] self-test FAT{} (spc={}) -> {}",
            want,
            spc,
            if pass { "PASS" } else { "FAIL" }
        );
        all &= pass;
    }
    /* FAT32：根目录是簇链、表项 32 位，与 FAT12/16 是两条不同的代码路径。 */
    let slot = unsafe { wenkernel_blk_fat32_testdisk() };
    if slot < 0 {
        crate::klog!("[vfat] self-test: cannot register FAT32 scratch block device");
        return false;
    }
    let blk = slot as u32;
    let pass = match format(blk, FAT32_TEST_DISK_SECTORS, 1, true) {
        Ok(b) => b == 32 && exercise(blk, 32),
        Err(_) => false,
    };
    unsafe { wenkernel_blk_fat_testdisk_release(blk) };
    crate::klog!(
        "[vfat] self-test FAT32 (spc=1) -> {}",
        if pass { "PASS" } else { "FAIL" }
    );
    all &= pass;
    all
}


