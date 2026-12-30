// SPDX-License-Identifier: GPL-3.0-or-later
//! WenKernel tmpfs —— 内存文件系统后端（Rust）。
//!
//! 以 C ABI 操作表注册到 C++ 的 VFS 核心。节点存放在 `Vec<Node>` 中，
//! inode 号即数组下标（0 为哨兵，根目录为 1）。

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::fsabi::{
    Attr, InodeOps, Setattr, Superblock, ATTR_ATIME, ATTR_GID, ATTR_MODE, ATTR_MTIME, ATTR_RDEV,
    ATTR_SIZE, ATTR_UID, NODE_DIR, NODE_FIFO, NODE_FILE, NODE_SYMLINK,
};
use crate::time::unix_now;

const NAME_MAX: usize = 256;
/* M36：Linux TMPFS_MAGIC。systemd 用 statfs("/run").f_type 判断临时文件系统，
 * 自定义 magic 会让它把 /run 当成未知磁盘文件系统。 */
const TMPFS_MAGIC: u64 = 0x0102_1994;
/// 根目录 inode（0 是哨兵，永远不可达）。
pub(crate) const ROOT_INO: u64 = 1;

/* M10.4：单个文件长度上限。M36 改为分块稀疏存储（见 `FileBuf`）后不再需要
 * 一次性向堆申请整文件大小的连续内存，上限可以放大到 256 MiB（真实占用
 * 仍只按写入的块计）。systemd-journald 在 /run（tmpfs）上首次 fallocate
 * 就是 8 MiB（FILE_SIZE_INCREASE），旧的 8 MiB-64 KiB 上限直接返回 -EFBIG，
 * journald 报 `Failed to open runtime journal: File too large` 起不来。 */
pub(crate) const FILE_SIZE_MAX: u64 = 256 << 20;

/// tmpfs 文件的分块稀疏存储。每块 64 KiB，按需分配；未分配的块读出为 0，
/// truncate/fallocate 只改 `len`，不触碰堆。
const CHUNK_BITS: u32 = 16;
const CHUNK_SIZE: usize = 1 << CHUNK_BITS;
const CHUNK_MASK: u64 = (CHUNK_SIZE as u64) - 1;

struct FileBuf {
    chunks: Vec<Option<Box<[u8]>>>,
    len: u64,
}

impl FileBuf {
    fn new() -> Self {
        FileBuf { chunks: Vec::new(), len: 0 }
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn clear(&mut self) {
        self.chunks.clear();
        self.len = 0;
    }

    /// 截断/扩展（稀疏）：缩小释放尾部块并清零末块残留，扩展只改长度。
    fn set_len(&mut self, new_len: u64) {
        if new_len < self.len {
            if new_len == 0 {
                self.chunks.clear();
            } else {
                let keep = ((new_len + CHUNK_MASK) >> CHUNK_BITS) as usize;
                if keep < self.chunks.len() {
                    self.chunks.truncate(keep);
                }
                let off = (new_len & CHUNK_MASK) as usize;
                if off != 0 {
                    if let Some(Some(ch)) = self.chunks.get_mut(keep - 1) {
                        for b in &mut ch[off..] {
                            *b = 0;
                        }
                    }
                }
            }
        }
        self.len = new_len;
    }

    fn set(&mut self, data: &[u8]) {
        self.clear();
        let _ = self.write_at(0, data);
    }

    fn write_at(&mut self, off: u64, data: &[u8]) -> bool {
        let end = match off.checked_add(data.len() as u64) {
            Some(e) => e,
            None => return false,
        };
        let mut pos = off;
        let mut src = 0usize;
        while src < data.len() {
            let ci = (pos >> CHUNK_BITS) as usize;
            let co = (pos & CHUNK_MASK) as usize;
            let n = core::cmp::min(CHUNK_SIZE - co, data.len() - src);
            if ci >= self.chunks.len() {
                self.chunks.resize(ci + 1, None);
            }
            if self.chunks[ci].is_none() {
                let mut v: Vec<u8> = Vec::new();
                v.resize(CHUNK_SIZE, 0);
                self.chunks[ci] = Some(v.into_boxed_slice());
            }
            if let Some(ch) = self.chunks[ci].as_mut() {
                ch[co..co + n].copy_from_slice(&data[src..src + n]);
            }
            pos += n as u64;
            src += n;
        }
        if end > self.len {
            self.len = end;
        }
        true
    }

    fn read_at(&self, off: u64, out: *mut u8, len: u64) -> u64 {
        if off >= self.len {
            return 0;
        }
        let avail = core::cmp::min(len, self.len - off);
        let mut pos = off;
        let mut dst = 0u64;
        while dst < avail {
            let ci = (pos >> CHUNK_BITS) as usize;
            let co = (pos & CHUNK_MASK) as usize;
            let n = core::cmp::min((CHUNK_SIZE - co) as u64, avail - dst) as usize;
            match self.chunks.get(ci) {
                Some(Some(ch)) => unsafe {
                    ptr::copy_nonoverlapping(ch.as_ptr().add(co), out.add(dst as usize), n)
                },
                _ => unsafe { ptr::write_bytes(out.add(dst as usize), 0, n) },
            }
            pos += n as u64;
            dst += n as u64;
        }
        avail
    }
}

unsafe extern "C" {
    fn wenkernel_vfs_mount_root(sb: *mut c_void) -> i32;
    fn serial_puts_line(s: *const u8);
}

struct Node {
    typ: u32,
    /// 目录项把名字带在 Dent 里；Node.name 只保留最初记下的名字供调试，
    /// 硬链接改名/多父后不再参与查找。
    #[allow(dead_code)]
    name: [u8; NAME_MAX],
    #[allow(dead_code)]
    parent: u64,
    mode: u32,
    nlink: u64,
    /// M10.4：属主。initramfs 解包时取 cpio 头的 uid/gid，chown 一族改这里。
    /// 内核不做权限强制（access 按 root 放行），这两个字段只用于 stat 报告。
    uid: u32,
    gid: u32,
    /// mknod 传入的设备号（老式 (major << 8) | minor 编码）。
    rdev: u64,
    /// M10.4：三个时间戳（Unix 秒 + 纳秒）。ctime 不可显式设置，任何 write
    /// 或 setattr 成功都会把它刷成当前时间；atime 目前只在创建与显式
    /// utimens 时更新（读不刷新，等价 Linux 的 relatime/noatime 折中）。
    atime_sec: i64,
    atime_nsec: u64,
    mtime_sec: i64,
    mtime_nsec: u64,
    ctime_sec: i64,
    ctime_nsec: u64,
    data: FileBuf,
    children: Vec<Dent>,
    /// M13：扩展属性（不带命名空间校验，由 VFS 层与 setxattr 调用方负责）。
    /// tmpfs 是唯一实现 xattr 的后端，`security.capability` 的 file caps
    /// 就存在这里。
    xattrs: Vec<Xattr>,
}

/// M13：单条扩展属性。名字带命名空间全名（"security.capability"/"user.foo"…）。
#[derive(Clone)]
struct Xattr {
    name: Vec<u8>,
    value: Vec<u8>,
}

/// M10.3：目录项——硬链接要求同一个 inode 能有多个名字，查找必须按
/// 目录项自身的名字而不是 inode 里那份 name。
#[derive(Clone)]
struct Dent {
    ino: u64,
    name: [u8; NAME_MAX],
}

impl Node {
    fn new(typ: u32, name: &[u8], parent: u64, mode: u32) -> Node {
        let mut nm = [0u8; NAME_MAX];
        let n = if name.len() < NAME_MAX - 1 { name.len() } else { NAME_MAX - 1 };
        nm[..n].copy_from_slice(&name[..n]);
        let (sec, nsec) = unix_now();
        Node {
            typ,
            name: nm,
            parent,
            mode,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
            atime_sec: sec,
            atime_nsec: nsec,
            mtime_sec: sec,
            mtime_nsec: nsec,
            ctime_sec: sec,
            ctime_nsec: nsec,
            data: FileBuf::new(),
            children: Vec::new(),
            xattrs: Vec::new(),
        }
    }

    /// 刷新 mtime 与 ctime（写入/截断路径用）。
    fn touch_mtime(&mut self) {
        let (sec, nsec) = unix_now();
        self.mtime_sec = sec;
        self.mtime_nsec = nsec;
        self.ctime_sec = sec;
        self.ctime_nsec = nsec;
    }

    /// 只刷新 ctime（属性变更用）。
    fn touch_ctime(&mut self) {
        let (sec, nsec) = unix_now();
        self.ctime_sec = sec;
        self.ctime_nsec = nsec;
    }
}

impl Dent {
    fn new(ino: u64, name: &[u8]) -> Dent {
        let mut nm = [0u8; NAME_MAX];
        let n = if name.len() < NAME_MAX - 1 { name.len() } else { NAME_MAX - 1 };
        nm[..n].copy_from_slice(&name[..n]);
        Dent { ino, name: nm }
    }
}

struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(data: T) -> SpinLock<T> {
        SpinLock { locked: AtomicBool::new(false), data: UnsafeCell::new(data) }
    }

    fn lock(&self) -> SpinGuard<'_, T> {
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        SpinGuard { lock: self }
    }
}

struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> core::ops::Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

static FS: SpinLock<Vec<Node>> = SpinLock::new(Vec::new());
/// M10.14：根 superblock 单实例缓存（`register()` 与 `remount_root()` 共用）。
static ROOT_SB: AtomicPtr<Superblock> = AtomicPtr::new(ptr::null_mut());

fn cstr_len(s: *const u8) -> usize {
    let mut n = 0;
    unsafe {
        while *s.add(n) != 0 {
            n += 1;
        }
    }
    n
}

fn name_eq(stored: &[u8; NAME_MAX], name: *const u8) -> bool {
    let n = cstr_len(name);
    if n == 0 || n >= NAME_MAX {
        return false;
    }
    for i in 0..n {
        if stored[i] != unsafe { *name.add(i) } {
            return false;
        }
    }
    stored[n] == 0
}

unsafe extern "C" fn op_getattr(_sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    if out.is_null() {
        return -22; // WN_EINVAL
    }
    let fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2; // ENOENT
    }
    let node = &fs[idx];
    (*out).ino = ino;
    (*out).typ = node.typ;
    (*out).mode = node.mode;
    (*out).size = if node.typ == NODE_DIR { 0 } else { node.data.len() };
    (*out).nlink = if node.typ == NODE_DIR {
        2 + node.children.len() as u64
    } else {
        node.nlink
    };
    /* M10.4：Attr 扩到 96 字节，新增字段必须逐项填满——调用方的缓冲可能是
     * 栈上未初始化内存。rdev 记录 mknod 传入的设备号。 */
    (*out).uid = node.uid;
    (*out).gid = node.gid;
    (*out).rdev = node.rdev;
    (*out).atime_sec = node.atime_sec;
    (*out).atime_nsec = node.atime_nsec;
    (*out).mtime_sec = node.mtime_sec;
    (*out).mtime_nsec = node.mtime_nsec;
    (*out).ctime_sec = node.ctime_sec;
    (*out).ctime_nsec = node.ctime_nsec;
    0
}

unsafe extern "C" fn op_lookup(
    _sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let fs = FS.lock();
    let idx = dir_ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2;
    }
    if fs[idx].typ != NODE_DIR {
        return -20; // ENOTDIR
    }
    for d in &fs[idx].children {
        let ci = d.ino as usize;
        if ci < fs.len() && name_eq(&d.name, name) {
            *out_ino = d.ino;
            *out_type = fs[ci].typ;
            return 0;
        }
    }
    -2 // ENOENT
}

unsafe extern "C" fn op_read(
    _sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    off: u64,
    len: u64,
) -> i64 {
    let fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2;
    }
    let node = &fs[idx];
    if node.typ == NODE_DIR {
        return -21; // EISDIR
    }
    let size = node.data.len();
    if off >= size {
        return 0;
    }
    node.data.read_at(off, buf, len) as i64
}

unsafe extern "C" fn op_write(
    _sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    off: u64,
    len: u64,
) -> i64 {
    let mut fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2;
    }
    if fs[idx].typ == NODE_DIR {
        return -21;
    }
    let start = if off == u64::MAX { fs[idx].data.len() } else { off };
    /* 64 位加法在 release 下会回绕：start 接近 u64::MAX 时 end 反而变小，
     * 于是 resize 被跳过、后面的 copy 直接写到分配之外。这里先做带溢出
     * 检查的加法，并按 truncate 用的同一个上限挡住（-EFBIG），不越界。 */
    let end = match start.checked_add(len) {
        Some(e) => e,
        None => return -27, // EFBIG
    };
    if end > FILE_SIZE_MAX {
        return -27; // EFBIG
    }
    if len > 0 {
        let src = unsafe { core::slice::from_raw_parts(buf, len as usize) };
        if !fs[idx].data.write_at(start, src) {
            return -27;
        }
    }
    fs[idx].touch_mtime();
    len as i64
}

unsafe extern "C" fn op_readdir(
    _sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2;
    }
    if fs[idx].typ != NODE_DIR {
        return -20;
    }
    let dents = fs[idx].children.clone();
    if index as usize >= dents.len() {
        return 1; // 结束
    }
    let d = &dents[index as usize];
    let c = d.ino as usize;
    if c >= fs.len() {
        return 1;
    }
    let node = &fs[c];
    let mut n = 0;
    while n < NAME_MAX - 1 && d.name[n] != 0 {
        *name_out.add(n) = d.name[n];
        n += 1;
    }
    *name_out.add(n) = 0;
    *out_ino = d.ino;
    *out_type = node.typ;
    0
}

unsafe extern "C" fn op_create(
    _sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    typ: u32,
    out_ino: *mut u64,
) -> i32 {
    let mut fs = FS.lock();
    let didx = dir_ino as usize;
    if didx == 0 || didx >= fs.len() {
        return -2;
    }
    if fs[didx].typ != NODE_DIR {
        return -20;
    }
    let children = fs[didx].children.clone();
    for d in children {
        let ci = d.ino as usize;
        if ci < fs.len() && name_eq(&d.name, name) {
            return -17; // EEXIST
        }
    }
    let nm_len = cstr_len(name);
    let nm = core::slice::from_raw_parts(name, nm_len);
    // 符号链接按 Linux 惯例恒为 lrwxrwxrwx，权限位不参与访问判定。
    let mode = if typ == NODE_DIR {
        0o755
    } else if typ == NODE_SYMLINK {
        0o777
    } else {
        0o644
    };
    let new_ino = fs.len() as u64;
    fs.push(Node::new(typ, nm, dir_ino, mode));
    fs[didx].children.push(Dent::new(new_ino, nm));
    if !out_ino.is_null() {
        *out_ino = new_ino;
    }
    0
}

fn name_bytes_eq(stored: &[u8; NAME_MAX], name: &[u8]) -> bool {
    if name.is_empty() || name.len() >= NAME_MAX {
        return false;
    }
    for (i, &b) in name.iter().enumerate() {
        if stored[i] != b {
            return false;
        }
    }
    stored[name.len()] == 0
}

/// 在 `dir_ino` 下查找名为 `name`（不含 NUL）的子节点，返回其 inode。
pub(crate) fn find_child(dir_ino: u64, name: &[u8]) -> Option<u64> {
    let fs = FS.lock();
    let idx = dir_ino as usize;
    if idx == 0 || idx >= fs.len() || fs[idx].typ != NODE_DIR {
        return None;
    }
    for d in &fs[idx].children {
        let ci = d.ino as usize;
        if ci < fs.len() && name_bytes_eq(&d.name, name) {
            return Some(d.ino);
        }
    }
    None
}

/// M10.4：给已存在的节点套用归档元数据（mode 低 12 位 + uid/gid + mtime）。
/// 符号链接的权限位恒为 lrwxrwxrwx，归档里的 mode 不覆盖它，但 owner 与
/// mtime 照套。ctime 一并刷新（属性变更语义）。
fn apply_meta(ino: u64, mode: u32, uid: u32, gid: u32, mtime: Option<i64>) -> bool {
    let mut fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return false;
    }
    if fs[idx].typ != NODE_SYMLINK {
        fs[idx].mode = mode & 0o7777;
    }
    fs[idx].uid = uid;
    fs[idx].gid = gid;
    if let Some(sec) = mtime {
        fs[idx].mtime_sec = sec;
        fs[idx].mtime_nsec = 0;
    }
    fs[idx].touch_ctime();
    true
}

/// M10.14：克隆收尾时把 ext2 根目录的 mode/owner/mtime 套到 tmpfs 根（节点 1）。
pub(crate) fn set_root_meta(mode: u32, uid: u32, gid: u32, mtime: i64) {
    apply_meta(ROOT_INO, mode, uid, gid, Some(mtime));
}

/// 建目录的公共体：已存在则直接返回（不改动其属性，由调用方决定是否套元数据）。
fn mkdir_raw(dir_ino: u64, name: &[u8], mode: u32) -> Option<u64> {
    if let Some(ino) = find_child(dir_ino, name) {
        return Some(ino);
    }
    let mut fs = FS.lock();
    let didx = dir_ino as usize;
    if didx == 0 || didx >= fs.len() || fs[didx].typ != NODE_DIR || name.len() >= NAME_MAX {
        return None;
    }
    let new_ino = fs.len() as u64;
    fs.push(Node::new(NODE_DIR, name, dir_ino, mode));
    fs[didx].children.push(Dent::new(new_ino, name));
    Some(new_ino)
}

/// 在 `dir_ino` 下取得或创建名为 `name` 的目录（0755 root:root），返回其 inode。
pub(crate) fn mkdir(dir_ino: u64, name: &[u8]) -> Option<u64> {
    mkdir_raw(dir_ino, name, 0o755)
}

/// M10.4：带 cpio 元数据的建目录。目录已存在时同样套用元数据——两段 cpio
/// 叠加（主 initramfs + Alpine rootfs）时，后一段对 `/etc` 一类目录的
/// mode/owner 才算数。`mtime` 为 None 表示用当前时间。
pub(crate) fn mkdir_meta(
    dir_ino: u64,
    name: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> Option<u64> {
    let m = if mode == 0 { 0o755 } else { mode & 0o7777 };
    let ino = mkdir_raw(dir_ino, name, m)?;
    apply_meta(ino, m, uid, gid, mtime);
    Some(ino)
}

/// 在 `dir_ino` 下创建/覆盖名为 `name` 的普通文件并写入 `data`，返回其 inode。
fn mkfile_raw(dir_ino: u64, name: &[u8], data: &[u8], mode: u32) -> Option<u64> {
    let mut fs = FS.lock();
    let didx = dir_ino as usize;
    if didx == 0 || didx >= fs.len() || fs[didx].typ != NODE_DIR || name.len() >= NAME_MAX {
        return None;
    }
    let mut existing = None;
    for d in &fs[didx].children {
        let ci = d.ino as usize;
        if ci < fs.len() && fs[ci].typ != NODE_DIR && name_bytes_eq(&d.name, name) {
            existing = Some(ci);
            break;
        }
    }
    if let Some(ci) = existing {
        fs[ci].data.set(data);
        fs[ci].mode = mode;
        return Some(ci as u64);
    }
    let new_ino = fs.len() as u64;
    let mut node = Node::new(NODE_FILE, name, dir_ino, mode);
    node.data.set(data);
    fs.push(node);
    fs[didx].children.push(Dent::new(new_ino, name));
    Some(new_ino)
}

/// M10.4：带 cpio 元数据的建文件（mode 为 0 时按 0644；覆盖写时同样套用元数据）。
pub(crate) fn mkfile_meta(
    dir_ino: u64,
    name: &[u8],
    data: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> Option<u64> {
    let m = if mode == 0 { 0o644 } else { mode & 0o7777 };
    let ino = mkfile_raw(dir_ino, name, data, m)?;
    apply_meta(ino, m, uid, gid, mtime);
    Some(ino)
}

/// 在 `dir_ino` 下创建/覆盖名为 `name` 的符号链接，目标为 `target`（不含 NUL）。
/// 目标原样存进 data，VFS 靠 `read` 取它，所以不需要额外的 readlink op。
fn mklink_raw(dir_ino: u64, name: &[u8], target: &[u8]) -> Option<u64> {
    let mut fs = FS.lock();
    let didx = dir_ino as usize;
    if didx == 0 || didx >= fs.len() || fs[didx].typ != NODE_DIR || name.len() >= NAME_MAX {
        return None;
    }
    let mut existing = None;
    for d in &fs[didx].children {
        let ci = d.ino as usize;
        if ci < fs.len() && fs[ci].typ != NODE_DIR && name_bytes_eq(&d.name, name) {
            existing = Some(ci);
            break;
        }
    }
    if let Some(ci) = existing {
        fs[ci].typ = NODE_SYMLINK;
        fs[ci].mode = 0o777;
        fs[ci].data.set(target);
        return Some(ci as u64);
    }
    let new_ino = fs.len() as u64;
    let mut node = Node::new(NODE_SYMLINK, name, dir_ino, 0o777);
    node.data.set(target);
    fs.push(node);
    fs[didx].children.push(Dent::new(new_ino, name));
    Some(new_ino)
}

/// M10.4：带 cpio 元数据的建符号链接。权限位不受归档影响（Linux 惯例，恒 lrwxrwxrwx），
/// 但 owner 与 mtime 照套。
pub(crate) fn mklink_meta(
    dir_ino: u64,
    name: &[u8],
    target: &[u8],
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> Option<u64> {
    let ino = mklink_raw(dir_ino, name, target)?;
    apply_meta(ino, 0o777, uid, gid, mtime);
    Some(ino)
}

/// M10.2：从父目录摘除名为 `name` 的目录项。
/// 惰性删除：节点本身留在 FS 表里，只从父目录 children 中移除。已打开的 fd 仍持有
/// 其 ino，可继续读写（POSIX 的 unlink-while-open 语义）；inode 号不复用，
/// 陈旧引用不会串到后来新建的节点上。代价是被删节点占用的槽不回收，
/// tmpfs 常驻内存、rootfs 规模下可接受。
unsafe extern "C" fn op_unlink(_sb: *mut Superblock, dir_ino: u64, name: *const u8) -> i32 {
    let mut fs = FS.lock();
    let didx = dir_ino as usize;
    if didx == 0 || didx >= fs.len() {
        return -2; // ENOENT
    }
    if fs[didx].typ != NODE_DIR {
        return -20; // ENOTDIR
    }
    let dents = fs[didx].children.clone();
    for (pos, d) in dents.iter().enumerate() {
        if (d.ino as usize) < fs.len() && name_eq(&d.name, name) {
            fs[didx].children.swap_remove(pos);
            if fs[d.ino as usize].typ != NODE_DIR && fs[d.ino as usize].nlink > 1 {
                fs[d.ino as usize].nlink -= 1;
            }
            return 0;
        }
    }
    -2 // ENOENT
}

/// M10.3：同一超级块内改名/移动。名字挂在父目录的 `Dent` 上（硬链接允许
/// 同一 inode 有多个名字），因此改名 = 从旧父目录摘下目录项、按新名造一个
/// 挂到新父目录；`Node.parent` 仅作调试记录，不参与查找。目标已存在时：
/// flags 带 bit0（RENAME_NOREPLACE）返回 -17（EEXIST）；目标与源是同一个
/// 目录项/同一个 inode 的硬链接时按 POSIX 直接成功；否则摘掉旧目标，沿用
/// 惰性删除，已打开的 fd 照旧可读写。
unsafe extern "C" fn op_rename(
    _sb: *mut Superblock,
    olddir_ino: u64,
    oldname: *const u8,
    newdir_ino: u64,
    newname: *const u8,
    flags: u32,
) -> i32 {
    let mut fs = FS.lock();
    let oidx = olddir_ino as usize;
    let nidx = newdir_ino as usize;
    if oidx == 0 || oidx >= fs.len() || nidx == 0 || nidx >= fs.len() {
        return -2; // ENOENT
    }
    if fs[oidx].typ != NODE_DIR || fs[nidx].typ != NODE_DIR {
        return -20; // ENOTDIR
    }
    let nm_len = cstr_len(newname);
    if nm_len >= NAME_MAX {
        return -36; // ENAMETOOLONG：VFS 层已限长，这里兜底
    }

    /* 源名字必须存在。 */
    let mut child: u64 = 0;
    let mut opos = usize::MAX;
    let children = fs[oidx].children.clone();
    for (pos, d) in children.iter().enumerate() {
        if (d.ino as usize) < fs.len() && name_eq(&d.name, oldname) {
            child = d.ino;
            opos = pos;
            break;
        }
    }
    if opos == usize::MAX {
        return -2; // ENOENT
    }

    /* 目标名已存在的情况。同一个目录项（rename(a, a)）或同一 inode 的另一个
     * 硬链接名按 POSIX 直接成功返回，否则会误把源自己摘掉。 */
    let mut tpos = usize::MAX;
    let nchildren = fs[nidx].children.clone();
    for (pos, d) in nchildren.iter().enumerate() {
        if (d.ino as usize) < fs.len() && name_eq(&d.name, newname) {
            if (oidx == nidx && pos == opos) || d.ino == child {
                return 0;
            }
            tpos = pos;
            break;
        }
    }
    if tpos != usize::MAX {
        if flags & 1 != 0 {
            return -17; // EEXIST：RENAME_NOREPLACE
        }
        let tino = fs[nidx].children[tpos].ino as usize;
        fs[nidx].children.remove(tpos);
        /* 覆盖掉一个非目录名字时 nlink 减一（与 op_unlink 一致；目录不计）。 */
        if tino < fs.len() && fs[tino].typ != NODE_DIR && fs[tino].nlink > 1 {
            fs[tino].nlink -= 1;
        }
        /* 同一目录内先摘目标会让后面的源下标前移；用保序 remove 后同步修正。 */
        if oidx == nidx && tpos < opos {
            opos -= 1;
        }
    }

    fs[oidx].children.remove(opos);
    let nm = core::slice::from_raw_parts(newname, nm_len);
    fs[nidx].children.push(Dent::new(child, nm));
    fs[child as usize].parent = newdir_ino;
    0
}

/// M10.3：硬链接——把已存在的 `src_ino` 以 `name` 再挂进 `dir_ino`。
/// 目录（含挂载点）不允许被 hardlink（-EPERM），同名冲突 -EEXIST。
/// nlink 加一；op_unlink 摘目录项时减回。数据还是同一份 inode，两个名字
/// 之争只是 tmpFS 里 append 到同一 `data` 的两种读法。
unsafe extern "C" fn op_link(_sb: *mut Superblock, dir_ino: u64, name: *const u8, src_ino: u64) -> i32
{
    let mut fs = FS.lock();
    let didx = dir_ino as usize;
    let sidx = src_ino as usize;
    if didx == 0 || didx >= fs.len() || sidx == 0 || sidx >= fs.len() {
        return -2; // ENOENT
    }
    if fs[didx].typ != NODE_DIR {
        return -20; // ENOTDIR
    }
    if fs[sidx].typ == NODE_DIR {
        return -1; // EPERM
    }
    let nm_len = cstr_len(name);
    if nm_len == 0 {
        return -2; // ENOENT（空名无意义，Linux 为 ENOENT）
    }
    if nm_len >= NAME_MAX {
        return -36; // ENAMETOOLONG
    }
    let dents = fs[didx].children.clone();
    for d in dents {
        if (d.ino as usize) < fs.len() && name_eq(&d.name, name) {
            return -17; // EEXIST
        }
    }
    let nm = core::slice::from_raw_parts(name, nm_len);
    fs[sidx].nlink += 1;
    fs[didx].children.push(Dent::new(src_ino, nm));
    0
}

/// M10.14：把已存在的 `src_ino` 以 `name` 挂进 `dir_ino`——ext2→tmpfs 克隆
/// 重建 `nlink>1` 硬链接用。与 `op_link` 的区别：名字按切片传入、不做
/// 用户态错误码映射，只返回成败（克隆失败由调用方整体回退）。
pub(crate) fn link_raw(dir_ino: u64, name: &[u8], src_ino: u64) -> bool {
    if name.is_empty() || name.len() >= NAME_MAX {
        return false;
    }
    let mut fs = FS.lock();
    let didx = dir_ino as usize;
    let sidx = src_ino as usize;
    if didx == 0 || didx >= fs.len() || sidx == 0 || sidx >= fs.len() {
        return false;
    }
    if fs[didx].typ != NODE_DIR || fs[sidx].typ == NODE_DIR {
        return false;
    }
    let dents = fs[didx].children.clone();
    for d in dents {
        if (d.ino as usize) < fs.len() && name_bytes_eq(&d.name, name) {
            return false;
        }
    }
    fs[sidx].nlink += 1;
    fs[didx].children.push(Dent::new(src_ino, name));
    true
}

/// M10.4：属性修改（chmod/chown/truncate/utimens 共用）。只处理 `valid`
/// 置位的字段，成功时统一刷新时间戳（SIZE 位同时更新 mtime 与 ctime，其余
/// 只更新 ctime，与 Linux 一致）。
///
/// 拒绝路径：符号链接改 MODE 返 -EOPNOTSUPP(95)（Linux 同语义，链接权限位
/// 恒 0777 且不参与判定）；目录带 SIZE 位返 -EISDIR(21)；非普通文件截断
/// 返 -EINVAL(22)；目标长度超过 `FILE_SIZE_MAX` 返 -EFBIG(27)——不挡的话
/// `Vec::resize` 会让内核堆分配失败并直接 panic。
unsafe extern "C" fn op_setattr(_sb: *mut Superblock, ino: u64, req: *const Setattr) -> i32 {
    if req.is_null() {
        return -22; // EINVAL
    }
    let r = &*req;
    const KNOWN: u32 = ATTR_MODE | ATTR_UID | ATTR_GID | ATTR_SIZE | ATTR_ATIME | ATTR_MTIME
        | ATTR_RDEV;
    if r.valid & !KNOWN != 0 {
        return -22; // EINVAL：未知的 valid 位
    }
    let mut fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2; // ENOENT
    }
    if fs[idx].typ == NODE_SYMLINK && r.valid & ATTR_MODE != 0 {
        return -95; // EOPNOTSUPP
    }
    if r.valid & ATTR_SIZE != 0 {
        if fs[idx].typ == NODE_DIR {
            return -21; // EISDIR
        }
        if fs[idx].typ != NODE_FILE {
            return -22; // EINVAL
        }
        if r.size > FILE_SIZE_MAX {
            return -27; // EFBIG
        }
    }

    let node = &mut fs[idx];
    if r.valid & ATTR_SIZE != 0 {
        node.data.set_len(r.size);
    }
    if r.valid & ATTR_MODE != 0 {
        node.mode = r.mode & 0o7777;
    }
    if r.valid & ATTR_UID != 0 {
        node.uid = r.uid;
    }
    if r.valid & ATTR_GID != 0 {
        node.gid = r.gid;
    }
    if r.valid & ATTR_RDEV != 0 {
        node.rdev = r.rdev;
    }
    if r.valid & ATTR_ATIME != 0 {
        node.atime_sec = r.atime_sec;
        node.atime_nsec = r.atime_nsec;
    }
    if r.valid & ATTR_MTIME != 0 {
        node.mtime_sec = r.mtime_sec;
        node.mtime_nsec = r.mtime_nsec;
    }
    if r.valid & ATTR_SIZE != 0 {
        node.touch_mtime();
    } else {
        node.touch_ctime();
    }
    0
}

/// M13：扩展属性值上限（Linux 对 tmpfs 的 user.* 也是数千字节量级）。
const XATTR_VALUE_MAX: usize = 4096;
const XATTR_NAME_MAX: usize = 255;
/// setxattr 的 flags（与 Linux 数值一致）。
const XATTR_CREATE: u32 = 0x1;
const XATTR_REPLACE: u32 = 0x2;

/// M13：按名字查属性下标（名字按字节比较，含命名空间前缀）。
fn xattr_find(list: &[Xattr], name: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < list.len() {
        if list[i].name.as_slice() == name {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// M13：读扩展属性。`value == NULL` 或 `size` 不足时只返回所需长度。
unsafe extern "C" fn op_getxattr(
    _sb: *mut Superblock,
    ino: u64,
    name: *const u8,
    value: *mut u8,
    size: u64,
) -> i64 {
    if name.is_null() {
        return -22; // EINVAL
    }
    let nlen = cstr_len(name);
    if nlen == 0 || nlen > XATTR_NAME_MAX {
        return -22;
    }
    let nm = core::slice::from_raw_parts(name, nlen);
    let fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2; // ENOENT
    }
    match xattr_find(&fs[idx].xattrs, nm) {
        Some(i) => {
            let need = fs[idx].xattrs[i].value.len();
            if value.is_null() || size < need as u64 {
                return need as i64;
            }
            core::ptr::copy_nonoverlapping(fs[idx].xattrs[i].value.as_ptr(), value, need);
            need as i64
        }
        None => -61, // ENODATA
    }
}

/// M13：写扩展属性。`XATTR_CREATE` 要求不存在、`XATTR_REPLACE` 要求已存在。
unsafe extern "C" fn op_setxattr(
    _sb: *mut Superblock,
    ino: u64,
    name: *const u8,
    value: *const u8,
    size: u64,
    flags: u32,
) -> i32 {
    if name.is_null() || (value.is_null() && size != 0) {
        return -22; // EINVAL
    }
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0
        || (flags & XATTR_CREATE != 0 && flags & XATTR_REPLACE != 0)
    {
        return -22;
    }
    let nlen = cstr_len(name);
    if nlen == 0 || nlen > XATTR_NAME_MAX {
        return -22;
    }
    if size as usize > XATTR_VALUE_MAX {
        return -7; // E2BIG
    }
    let nm = core::slice::from_raw_parts(name, nlen);
    let vals = if size == 0 {
        Vec::new()
    } else {
        core::slice::from_raw_parts(value, size as usize).to_vec()
    };
    let mut fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2; // ENOENT
    }
    match xattr_find(&fs[idx].xattrs, nm) {
        Some(i) => {
            if flags & XATTR_CREATE != 0 {
                return -17; // EEXIST
            }
            fs[idx].xattrs[i].value = vals;
        }
        None => {
            if flags & XATTR_REPLACE != 0 {
                return -61; // ENODATA
            }
            fs[idx].xattrs.push(Xattr { name: nm.to_vec(), value: vals });
        }
    }
    fs[idx].touch_ctime();
    0
}

/// M13：列出全部属性名，返回 "name\0" 串接；`out` 为 NULL 或 `size` 不足时
/// 只返回所需字节数。
unsafe extern "C" fn op_listxattr(
    _sb: *mut Superblock,
    ino: u64,
    out: *mut u8,
    size: u64,
) -> i64 {
    let fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2; // ENOENT
    }
    let list = &fs[idx].xattrs;
    let mut need = 0usize;
    let mut i = 0;
    while i < list.len() {
        need += list[i].name.len() + 1;
        i += 1;
    }
    if out.is_null() || size < need as u64 {
        return need as i64;
    }
    let mut off = 0usize;
    i = 0;
    while i < list.len() {
        let n = list[i].name.len();
        core::ptr::copy_nonoverlapping(list[i].name.as_ptr(), out.add(off), n);
        *out.add(off + n) = 0;
        off += n + 1;
        i += 1;
    }
    need as i64
}

/// M13：删除扩展属性。不存在返回 -ENODATA(61)。
unsafe extern "C" fn op_removexattr(_sb: *mut Superblock, ino: u64, name: *const u8) -> i32 {
    if name.is_null() {
        return -22;
    }
    let nlen = cstr_len(name);
    if nlen == 0 || nlen > XATTR_NAME_MAX {
        return -22;
    }
    let nm = core::slice::from_raw_parts(name, nlen);
    let mut fs = FS.lock();
    let idx = ino as usize;
    if idx == 0 || idx >= fs.len() {
        return -2;
    }
    match xattr_find(&fs[idx].xattrs, nm) {
        Some(i) => {
            fs[idx].xattrs.remove(i);
            fs[idx].touch_ctime();
            0
        }
        None => -61, // ENODATA
    }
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
    getxattr: Some(op_getxattr),
    setxattr: Some(op_setxattr),
    listxattr: Some(op_listxattr),
    removexattr: Some(op_removexattr),
};

/// 重建 tmpfs 节点表：哨兵 0 + 根目录 1（不挂载）。
/// M10.14 起与 `register()` 分离：ext2→tmpfs 克隆要先清空并灌入，
/// 灌入完成才重挂根，避免半成品暴露给路径解析。
fn init_tree() {
    let mut fs = FS.lock();
    fs.clear();
    fs.push(Node::new(NODE_DIR, b"", 0, 0)); // 哨兵，下标 0
    fs.push(Node::new(NODE_DIR, b"/", ROOT_INO, 0o755)); // 根，inode 1
}

/// 懒建并缓存根 superblock（重复调用不重复 leak）。
fn root_sb() -> *mut Superblock {
    let p = ROOT_SB.load(Ordering::Acquire);
    if !p.is_null() {
        return p;
    }
    let sb = Box::leak(Box::new(Superblock {
        magic: TMPFS_MAGIC,
        fs_data: ptr::null_mut(),
        ops: &OPS,
        root_ino: ROOT_INO,
    }));
    ROOT_SB.store(sb, Ordering::Release);
    sb
}

/// M22：新建一个独立的 tmpfs 实例（`mount -t tmpfs`）。
///
/// 实例隔离靠「inode 号全局单调 + 目录项天然私有」：节点表 `FS` 仍然只有
/// 一份，但每个实例的根目录是一个全新的 inode，`lookup`/`readdir`/`create`
/// 都从该根出发遍历各自的 `children`，因此不需要额外的实例字段。inode 号
/// 即数组下标，由 `fs.len()` 分配，跨实例永不重复。
///
/// `mode` 是根目录权限（`-o mode=1777` 挂 /tmp 的常见用法）。
///
/// 偏差：不实现 `size=`/`nr_inodes=` 限额（内存由 PMM 统一约束），也不
/// 支持 `-o remount` 改尺寸；`fs_data` 留空。
pub fn make_sb(mode: u32) -> *mut Superblock {
    let mut fs = FS.lock();
    if fs.is_empty() {
        /* 极端情况：根实例尚未建立（正常启动顺序里 register() 先跑）。
         * 这里补一个哨兵，保证 inode 号不为 0。 */
        fs.push(Node::new(NODE_DIR, b"", 0, 0));
    }
    let root_ino = fs.len() as u64;
    fs.push(Node::new(NODE_DIR, b"/", 0, mode & 0o7777));
    drop(fs);
    Box::leak(Box::new(Superblock {
        magic: TMPFS_MAGIC,
        fs_data: ptr::null_mut(),
        ops: &OPS,
        root_ino,
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_tmpfs_make_sb(mode: u32) -> *mut Superblock {
    make_sb(mode)
}

/// M36：为 memfd_create 在内核 tmpfs 实例中分配一个匿名普通文件 inode。
/// 不建目录项、inode 号只增不复用（避免与已释放 inode 的页缓存串页），
/// 数据只存在 Node.data 里，不落盘。返回 inode 号。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_tmpfs_anon_file() -> u64 {
    let mut fs = FS.lock();
    if fs.is_empty() {
        fs.push(Node::new(NODE_DIR, b"", 0, 0));
    }
    let ino = fs.len() as u64;
    let mut node = Node::new(NODE_FILE, b"memfd", ROOT_INO, 0o600);
    node.nlink = 0; /* 匿名节点：无目录项，nlink 恒 0 */
    fs.push(node);
    ino
}

/// 内核 tmpfs 超级块（匿名 memfd 节点挂在这个 sb 上，read/write 走 tmpfs ops）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_tmpfs_root_sb() -> *mut Superblock {
    root_sb()
}

/// 建立 tmpfs 根目录并将其挂载到 VFS 根 "/"。返回是否成功。
pub fn register() -> bool {
    init_tree();
    let rc = unsafe { wenkernel_vfs_mount_root(root_sb() as *mut Superblock as *mut c_void) };
    rc == 0
}

/// M10.14：清空节点表并以空根重建（ext2→tmpfs 克隆灌入前调用）。
pub(crate) fn reset_tree() {
    init_tree();
}

/// M10.14：把灌入完成的 tmpfs 根重新挂为 VFS 根（克隆收尾）。
pub fn remount_root() -> bool {
    unsafe { wenkernel_vfs_mount_root(root_sb() as *mut Superblock as *mut c_void) == 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_tmpfs_register() -> bool {
    let ok = register();
    if ok {
        unsafe { serial_puts_line(b"[vfs] tmpfs mounted at /\0".as_ptr()) };
    }
    ok
}
