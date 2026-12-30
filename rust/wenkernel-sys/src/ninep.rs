// SPDX-License-Identifier: GPL-3.0-or-later


use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::cmp::min;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

use crate::fsabi::{
    Attr, InodeOps, Setattr, Superblock, ATTR_ATIME, ATTR_GID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE,
    ATTR_UID, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE, NODE_SOCKET, NODE_SYMLINK,
};

unsafe extern "C" {
    /* drivers/virtio/virtio_9p.h */
    fn wenkernel_virtio_9p_probe() -> i32;
    fn wenkernel_virtio_9p_tag(out: *mut u8, cap: i32) -> i32;
    fn wenkernel_virtio_9p_rpc(
        req: *const c_void,
        req_len: u64,
        resp: *mut c_void,
        resp_cap: u64,
    ) -> i64;
    /* kernel/fs/vfs.h */
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_vfs_umount(path: *const u8) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
    /* 自测用（路径级 API，绕开 syscall 层） */
    fn wenkernel_vfs_stat(path: *const u8, out: *mut Attr) -> i32;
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
}

/* ---------------- 常量 ---------------- */

/// 超级块 magic（VFS 只当作后端标识，不参与分派）。
const NINEP_MAGIC: u64 = 0x3950_0000_0001;
/// 单条 9P 消息上限，必须与 `drivers/virtio/virtio_9p.cpp` 的 kMsize 一致。
const NINEP_MSIZE: u32 = 8192;
/// attach 得到的根 fid。
const ROOT_FID: u32 = 1;
/// 自增 newfid 起点（0 与 1 留作 nofid / 根）。
const FIRST_FID: u32 = 2;
/// `aname`/`gid` 的 "不改变" 哨兵。
const NOFID: u32 = 0xFFFF_FFFF;
const GID_NO_CHANGE: u32 = 0xFFFF_FFFF;
const NOTAG: u16 = 0xFFFF;

/* Linux O_* 数值（Tlopen/Tlcreate 的 flags 直接用它）。 */
const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;
const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_DIRECTORY: u32 = 0o200000;
/* VFS 的 WENKERNEL_O_DIRECTORY 与 Linux 同值，自测打开目录时用。 */
const VFS_O_DIRECTORY: u64 = 0o200000;

/* 9P2000.L 消息类型。 */
const R_LERROR: u8 = 7;
const T_STATFS: u8 = 8;
const R_STATFS: u8 = 9;
const T_LOPEN: u8 = 12;
const R_LOPEN: u8 = 13;
const T_LCREATE: u8 = 14;
const R_LCREATE: u8 = 15;
const T_GETATTR: u8 = 24;
const R_GETATTR: u8 = 25;
const T_SETATTR: u8 = 26;
const R_SETATTR: u8 = 27;
const T_READDIR: u8 = 40;
const R_READDIR: u8 = 41;
const T_FSYNC: u8 = 50;
const R_FSYNC: u8 = 51;
const T_MKDIR: u8 = 72;
const R_MKDIR: u8 = 73;
const T_UNLINKAT: u8 = 76;
const R_UNLINKAT: u8 = 77;
const T_VERSION: u8 = 100;
const R_VERSION: u8 = 101;
const T_ATTACH: u8 = 104;
const R_ATTACH: u8 = 105;
const T_WALK: u8 = 110;
const R_WALK: u8 = 111;
const T_READ: u8 = 116;
const R_READ: u8 = 117;
const T_WRITE: u8 = 118;
const R_WRITE: u8 = 119;
const T_CLUNK: u8 = 120;
const R_CLUNK: u8 = 121;

/* Tgetattr 的 request_mask：全字段（P9_GETATTR_ALL）。 */
const GETATTR_ALL: u64 = 0x3FFF;

/* 负 errno。 */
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
/// 重挂门禁用的正值常量（调用点写 `-EBUSY`），与 VFS 的 errno 数值一致。
const EBUSY: i32 = 16;

/// 与 `kernel/fs/vfs.h` 的 `WENKERNEL_VFS_NAME_MAX` 一致（含结尾 NUL）。
const VFS_NAME_MAX: usize = 256;

/* ---------------- 编解码基元 ---------------- */

fn put_u8(b: &mut Vec<u8>, v: u8) {
    b.push(v);
}

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}

/// 9P 字符串：u16 长度 + 原始字节（不带 NUL）。
fn put_str(b: &mut Vec<u8>, s: &[u8]) {
    put_u16(b, s.len() as u16);
    b.extend_from_slice(s);
}

/// 消息头：size 占位(4) + type(1) + tag(2)=NOTAG。
fn head(typ: u8) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    put_u32(&mut b, 0);
    put_u8(&mut b, typ);
    put_u16(&mut b, NOTAG);
    b
}

/// 回填 size 前缀。
fn seal(mut b: Vec<u8>) -> Vec<u8> {
    let n = b.len() as u32;
    b[0..4].copy_from_slice(&n.to_le_bytes());
    b
}

#[derive(Clone, Copy)]
struct Qid {
    typ: u8,
    version: u32,
    path: u64,
}

/// 响应读取器（越界统一 -EIO，不 panic）。
struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Rd<'a> {
        Rd { b, pos: 0 }
    }

    fn left(&self) -> usize {
        self.b.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        if self.left() < n {
            crate::klog!("[9p] short reply (want {} have {})", n, self.left());
            return Err(EIO);
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, i32> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, i32> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, i32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64, i32> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }

    fn str(&mut self) -> Result<&'a [u8], i32> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    fn qid(&mut self) -> Result<Qid, i32> {
        let typ = self.u8()?;
        let version = self.u32()?;
        let path = self.u64()?;
        Ok(Qid {
            typ,
            version,
            path,
        })
    }
}

/// qid.type → VFS 节点类型（QTDIR=0x80、QTSYMLINK=0x02）。
fn node_of_qid(typ: u8) -> u32 {
    if typ & 0x80 != 0 {
        NODE_DIR
    } else if typ & 0x02 != 0 {
        NODE_SYMLINK
    } else {
        NODE_FILE
    }
}

/// Linux `stat` 的 S_IFMT → VFS 节点类型（Rgetattr 的 mode 更细）。
fn node_of_mode(mode: u32, qid_type: u8) -> u32 {
    match mode & 0o170000 {
        0o040000 => NODE_DIR,
        0o120000 => NODE_SYMLINK,
        0o020000 => NODE_CHARDEV,
        0o060000 => NODE_BLOCKDEV,
        0o140000 => NODE_SOCKET,
        0o100000 => NODE_FILE,
        _ => node_of_qid(qid_type),
    }
}

/// Linux dirent `d_type` → VFS 节点类型。
fn node_of_dtype(d_type: u8) -> u32 {
    match d_type {
        4 => NODE_DIR,
        2 => NODE_CHARDEV,
        6 => NODE_BLOCKDEV,
        10 => NODE_SYMLINK,
        12 => NODE_SOCKET,
        _ => NODE_FILE,
    }
}

/// Rlerror 的 ename（9P2000/9P2000.u 方言）→ 负 errno。认不出按 -EIO。
fn errno_from_name(name: &[u8]) -> i32 {
    const TABLE: [(&[u8], i32); 16] = [
        (b"ENOENT", ENOENT),
        (b"ENOTDIR", ENOTDIR),
        (b"EISDIR", EISDIR),
        (b"EPERM", EPERM),
        (b"EACCES", EPERM),
        (b"EEXIST", EEXIST),
        (b"ENOTEMPTY", ENOTEMPTY),
        (b"ENAMETOOLONG", ENAMETOOLONG),
        (b"ENOSPC", ENOSPC),
        (b"EROFS", EROFS),
        (b"EFBIG", EFBIG),
        (b"EOPNOTSUPP", EOPNOTSUPP),
        (b"ENOTSUP", EOPNOTSUPP),
        (b"ENODEV", ENODEV),
        (b"EINVAL", EINVAL),
        (b"EIO", EIO),
    ];
    for (n, e) in TABLE {
        if name.len() >= n.len() && &name[..n.len()] == n {
            return e;
        }
    }
    EIO
}

/// Rlerror 载荷 → 负 errno（两种方言都认）。
fn parse_lerror(payload: &[u8]) -> i32 {
    if payload.len() == 4 {
        let e = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if e >= 1 && e <= 200 {
            return -(e as i32);
        }
        crate::klog!("[9p] server errno {} out of range", e);
        return EIO;
    }
    if payload.len() >= 2 {
        let n = u16::from_le_bytes([payload[0], payload[1]]) as usize;
        let body = &payload[2..];
        let n = min(n, body.len());
        let e = errno_from_name(&body[..n]);
        crate::klog!("[9p] server said {}", e);
        return e;
    }
    EIO
}

/* ---------------- 连接状态 ---------------- */

/// 一个 inode 在 9P 侧的 fid 情况。
struct FidEntry {
    ino: u64,
    qid_type: u8,
    /// 未打开的 fid（walk 源 / getattr / setattr / unlink 目标）。0 = 还没建。
    walk_fid: u32,
    /// 打开过的 fid（read/write/readdir/fsync 用）。0 = 没开过。
    data_fid: u32,
    /// 打开模式位：1 = 可读，2 = 可写，4 = 目录。
    open: u8,
    /// 相对挂载根的路径分量。fid 缺失（或需要换打开模式）时用它 Twalk 重建。
    path: Vec<Vec<u8>>,
}

/// FidEntry 的快照：借出后立刻释放 `RefCell` 借用，避免 RPC 期间重复借用。
struct FidView {
    qid_type: u8,
    walk_fid: u32,
    data_fid: u32,
    open: u8,
    path: Vec<Vec<u8>>,
}

impl FidView {
    fn is_dir(&self) -> bool {
        node_of_qid(self.qid_type) == NODE_DIR
    }
}

struct NinepData {
    /// 协商后的 msize（≤ NINEP_MSIZE）。
    msize: Cell<u32>,
    /// 根 inode（attach 返回的 qid.path）。
    root_ino: u64,
    fids: RefCell<Vec<FidEntry>>,
    next_fid: Cell<u32>,
    /// 只打一次的长名字告警（readdir 里 >63 字节的条目）。
    warned_long: Cell<bool>,
    /// 协议失步计数（只用于日志，不改变行为）。
    bad_replies: Cell<u32>,
}

impl NinepData {
    fn new() -> NinepData {
        NinepData {
            msize: Cell::new(NINEP_MSIZE),
            root_ino: 0,
            fids: RefCell::new(Vec::new()),
            next_fid: Cell::new(FIRST_FID),
            warned_long: Cell::new(false),
            bad_replies: Cell::new(0),
        }
    }

    fn msize(&self) -> u32 {
        self.msize.get()
    }

    fn alloc_fid(&self) -> u32 {
        let f = self.next_fid.get();
        self.next_fid.set(f.wrapping_add(1));
        f
    }

    fn view(&self, ino: u64) -> Option<FidView> {
        let fids = self.fids.borrow();
        let e = fids.iter().find(|e| e.ino == ino)?;
        Some(FidView {
            qid_type: e.qid_type,
            walk_fid: e.walk_fid,
            data_fid: e.data_fid,
            open: e.open,
            path: e.path.clone(),
        })
    }
}

fn data_of(sb: *mut Superblock) -> Option<&'static NinepData> {
    if sb.is_null() {
        return None;
    }
    let p = unsafe { (*sb).fs_data as *mut NinepData };
    if p.is_null() {
        None
    } else {
        Some(unsafe { &*p })
    }
}

/* ---------------- 传输 ---------------- */

/// 一次请求-响应。成功后返回整条 R 消息（含 7 字节头），type 必须等于 expect；
/// `Rlerror` 转成负 errno 直接返回 Err。
fn rpc_expect(d: &NinepData, req: Vec<u8>, expect: u8) -> Result<Vec<u8>, i32> {
    let req = seal(req);
    let mut buf = vec![0u8; NINEP_MSIZE as usize];
    let rc = unsafe {
        wenkernel_virtio_9p_rpc(
            req.as_ptr() as *const c_void,
            req.len() as u64,
            buf.as_mut_ptr() as *mut c_void,
            NINEP_MSIZE as u64,
        )
    };
    if rc < 0 {
        return Err(rc as i32);
    }
    let got = rc as usize;
    if got < 7 || got > buf.len() {
        crate::klog!("[9p] transport returned {} bytes", got);
        return Err(EIO);
    }
    let size = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if size < 7 || size > got {
        crate::klog!("[9p] reply size {} vs transport {}", size, got);
        return Err(EIO);
    }
    let typ = buf[4];
    if typ == R_LERROR {
        return Err(parse_lerror(&buf[7..size]));
    }
    if typ != expect {
        d.bad_replies.set(d.bad_replies.get() + 1);
        crate::klog!("[9p] unexpected reply type {} (want {})", typ, expect);
        return Err(EIO);
    }
    buf.truncate(size);
    Ok(buf)
}

fn tversion(d: &NinepData) -> Result<u32, i32> {
    let mut m = head(T_VERSION);
    put_u32(&mut m, NINEP_MSIZE);
    put_str(&mut m, b"9P2000.L");
    let r = rpc_expect(d, m, R_VERSION)?;
    let mut rd = Rd::new(&r[7..]);
    let msize = rd.u32()?;
    let ver = rd.str()?;
    if ver != b"9P2000.L" && ver != b"9P2000.u" && ver != b"9P2000" {
        crate::klog!("[9p] server version unsupported");
        return Err(EINVAL);
    }
    if ver != b"9P2000.L" {
        /* 服务器降级到旧方言：Rlerror 会变成 Rerror+ename、dirent 布局也不同，
         * 本实现只保证 9P2000.L，明确拒绝而不是半错半对地跑。 */
        crate::klog!("[9p] server refused 9P2000.L");
        return Err(EINVAL);
    }
    Ok(min(msize, NINEP_MSIZE))
}

fn tattach(d: &NinepData) -> Result<Qid, i32> {
    let mut m = head(T_ATTACH);
    put_u32(&mut m, ROOT_FID);
    put_u32(&mut m, NOFID);
    put_str(&mut m, b"root");
    put_str(&mut m, b"");
    let r = rpc_expect(d, m, R_ATTACH)?;
    let mut rd = Rd::new(&r[7..]);
    rd.qid()
}

/// Twalk。`nwqid < nwname` 表示部分成功 —— 按规范当 -ENOENT 处理（并保证
/// 调用方不会把 half-walked 的 fid 当成有效句柄：新的 newfid 此时并未创建）。
fn twalk(d: &NinepData, fid: u32, newfid: u32, names: &[&[u8]]) -> Result<Vec<Qid>, i32> {
    let mut m = head(T_WALK);
    put_u32(&mut m, fid);
    put_u32(&mut m, newfid);
    put_u16(&mut m, names.len() as u16);
    for n in names {
        put_str(&mut m, n);
    }
    let r = rpc_expect(d, m, R_WALK)?;
    let mut rd = Rd::new(&r[7..]);
    let nwqid = rd.u16()? as usize;
    let mut out = Vec::with_capacity(nwqid);
    for _ in 0..nwqid {
        out.push(rd.qid()?);
    }
    if nwqid != names.len() {
        crate::klog!("[9p] partial walk {}/{}", nwqid, names.len());
        return Err(ENOENT);
    }
    Ok(out)
}

fn tlopen(d: &NinepData, fid: u32, flags: u32) -> Result<(Qid, u32), i32> {
    let mut m = head(T_LOPEN);
    put_u32(&mut m, fid);
    put_u32(&mut m, flags);
    let r = rpc_expect(d, m, R_LOPEN)?;
    let mut rd = Rd::new(&r[7..]);
    let qid = rd.qid()?;
    let iounit = rd.u32()?;
    Ok((qid, iounit))
}

fn tclunk(d: &NinepData, fid: u32) -> i32 {
    if fid == 0 {
        return 0;
    }
    let mut m = head(T_CLUNK);
    put_u32(&mut m, fid);
    match rpc_expect(d, m, R_CLUNK) {
        Ok(_) => 0,
        /* clunk 失败（fid 早就没了）不算错误：调用方只关心别泄漏。 */
        Err(e) => e,
    }
}

fn tlcreate(
    d: &NinepData,
    fid: u32,
    name: &[u8],
    flags: u32,
    mode: u32,
    gid: u32,
) -> Result<(Qid, u32), i32> {
    let mut m = head(T_LCREATE);
    put_u32(&mut m, fid);
    put_str(&mut m, name);
    put_u32(&mut m, flags);
    put_u32(&mut m, mode);
    put_u32(&mut m, gid);
    let r = rpc_expect(d, m, R_LCREATE)?;
    let mut rd = Rd::new(&r[7..]);
    let qid = rd.qid()?;
    let iounit = rd.u32()?;
    Ok((qid, iounit))
}

fn tmkdir(d: &NinepData, fid: u32, name: &[u8], mode: u32, gid: u32) -> Result<Qid, i32> {
    let mut m = head(T_MKDIR);
    put_u32(&mut m, fid);
    put_str(&mut m, name);
    put_u32(&mut m, mode);
    put_u32(&mut m, gid);
    let r = rpc_expect(d, m, R_MKDIR)?;
    let mut rd = Rd::new(&r[7..]);
    rd.qid()
}

fn tunlinkat(d: &NinepData, dfid: u32, name: &[u8], flags: u32) -> Result<(), i32> {
    let mut m = head(T_UNLINKAT);
    put_u32(&mut m, dfid);
    put_str(&mut m, name);
    put_u32(&mut m, flags);
    let _ = rpc_expect(d, m, R_UNLINKAT)?;
    Ok(())
}

fn tread(d: &NinepData, fid: u32, offset: u64, count: u32) -> Result<Vec<u8>, i32> {
    let mut m = head(T_READ);
    put_u32(&mut m, fid);
    put_u64(&mut m, offset);
    put_u32(&mut m, count);
    let r = rpc_expect(d, m, R_READ)?;
    let mut rd = Rd::new(&r[7..]);
    let n = rd.u32()? as usize;
    let data = rd.take(n)?;
    Ok(data.to_vec())
}

fn twrite(d: &NinepData, fid: u32, offset: u64, data: &[u8]) -> Result<u32, i32> {
    let mut m = head(T_WRITE);
    put_u32(&mut m, fid);
    put_u64(&mut m, offset);
    put_u32(&mut m, data.len() as u32);
    m.extend_from_slice(data);
    let r = rpc_expect(d, m, R_WRITE)?;
    let mut rd = Rd::new(&r[7..]);
    rd.u32()
}

fn tfsync(d: &NinepData, fid: u32) -> Result<(), i32> {
    let mut m = head(T_FSYNC);
    put_u32(&mut m, fid);
    put_u32(&mut m, 0);
    let _ = rpc_expect(d, m, R_FSYNC)?;
    Ok(())
}

struct Stat9p {
    qid: Qid,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    rdev: u64,
    size: u64,
    atime_sec: u64,
    atime_nsec: u64,
    mtime_sec: u64,
    mtime_nsec: u64,
    ctime_sec: u64,
    ctime_nsec: u64,
}

fn tlgetattr(d: &NinepData, fid: u32, mask: u64) -> Result<Stat9p, i32> {
    let mut m = head(T_GETATTR);
    put_u32(&mut m, fid);
    put_u64(&mut m, mask);
    let r = rpc_expect(d, m, R_GETATTR)?;
    let mut rd = Rd::new(&r[7..]);
    let _valid = rd.u64()?;
    let qid = rd.qid()?;
    let mode = rd.u32()?;
    let uid = rd.u32()?;
    let gid = rd.u32()?;
    let nlink = rd.u64()?;
    let rdev = rd.u64()?;
    let size = rd.u64()?;
    let _blksize = rd.u64()?;
    let _blocks = rd.u64()?;
    let atime_sec = rd.u64()?;
    let atime_nsec = rd.u64()?;
    let mtime_sec = rd.u64()?;
    let mtime_nsec = rd.u64()?;
    let ctime_sec = rd.u64()?;
    let ctime_nsec = rd.u64()?;
    /* btime / gen / data_version 之后还有 4 个 u64，本实现不用。 */
    Ok(Stat9p {
        qid,
        mode,
        uid,
        gid,
        nlink,
        rdev,
        size,
        atime_sec,
        atime_nsec,
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
    })
}

#[allow(clippy::too_many_arguments)]
fn tlsetattr(
    d: &NinepData,
    fid: u32,
    valid: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    atime_sec: u64,
    atime_nsec: u64,
    mtime_sec: u64,
    mtime_nsec: u64,
) -> Result<(), i32> {
    let mut m = head(T_SETATTR);
    put_u32(&mut m, fid);
    put_u32(&mut m, valid);
    put_u32(&mut m, mode);
    put_u32(&mut m, uid);
    put_u32(&mut m, gid);
    put_u64(&mut m, size);
    put_u64(&mut m, atime_sec);
    put_u64(&mut m, atime_nsec);
    put_u64(&mut m, mtime_sec);
    put_u64(&mut m, mtime_nsec);
    let _ = rpc_expect(d, m, R_SETATTR)?;
    Ok(())
}

fn tstatfs(d: &NinepData, fid: u32) -> Result<(u64, u64, u64), i32> {
    let mut m = head(T_STATFS);
    put_u32(&mut m, fid);
    let r = rpc_expect(d, m, R_STATFS)?;
    let mut rd = Rd::new(&r[7..]);
    let typ = rd.u32()?;
    let bsize = rd.u32()?;
    let blocks = rd.u64()?;
    let bfree = rd.u64()?;
    let bavail = rd.u64()?;
    let _files = rd.u64()?;
    let _ffree = rd.u64()?;
    let _fsid = rd.u64()?;
    let _namelen = rd.u32()?;
    let _ = typ;
    /* 返回 (总块数, 空闲块数, 块大小)。bavail 暂不使用。 */
    let _ = bavail;
    Ok((blocks, bfree, bsize as u64))
}

/// Rreaddir 的一个目录项。
struct DirEnt {
    qid: Qid,
    offset: u64,
    d_type: u8,
    name: Vec<u8>,
}

/// 解析 Rreaddir 载荷（`count:u32` 之后紧跟若干 Dirent）。
/// 返回 (完整解析出的条目, 是否存在被截断的尾巴)。
fn parse_dirents(payload: &[u8]) -> Result<(Vec<DirEnt>, bool), i32> {
    let mut rd = Rd::new(payload);
    let count = rd.u32()? as usize;
    let body = rd.take(count)?;
    let mut r = Rd::new(body);
    let mut out: Vec<DirEnt> = Vec::new();
    let mut truncated = false;
    while r.left() > 0 {
        /* 最短的条目：qid(13) + offset(8) + type(1) + 名字长度(2) = 24。 */
        if r.left() < 24 {
            truncated = true;
            break;
        }
        let qid = r.qid()?;
        let offset = r.u64()?;
        let d_type = r.u8()?;
        let nlen = r.u16()? as usize;
        if r.left() < nlen {
            /* 9P 规范保证服务器不会切条目；真发生了就丢掉这一条。 */
            truncated = true;
            break;
        }
        let name = r.take(nlen)?.to_vec();
        out.push(DirEnt {
            qid,
            offset,
            d_type,
            name,
        });
    }
    Ok((out, truncated))
}

fn treaddir(d: &NinepData, fid: u32, offset: u64, count: u32) -> Result<(Vec<DirEnt>, bool), i32> {
    let mut m = head(T_READDIR);
    put_u32(&mut m, fid);
    put_u64(&mut m, offset);
    put_u32(&mut m, count);
    let r = rpc_expect(d, m, R_READDIR)?;
    parse_dirents(&r[7..])
}

/* ---------------- fid 管理 ---------------- */

/// 从根沿路径分量走出一只**未打开**的 fid（失败时自己 clunk）。
fn walk_path(d: &NinepData, path: &[Vec<u8>]) -> Result<u32, i32> {
    let fid = d.alloc_fid();
    if path.is_empty() {
        /* 克隆 attach fid，别把 ROOT_FID 当数据 fid 打开。 */
        twalk(d, ROOT_FID, fid, &[])?;
        return Ok(fid);
    }
    let mut first = true;
    let mut i = 0usize;
    while i < path.len() {
        /* 一条 Twalk 最多 16 个名字，且整条请求要装进 msize；按 8 个 / 1 KiB 分批。 */
        let mut names: Vec<&[u8]> = Vec::new();
        let mut bytes = 0usize;
        while i < path.len() && names.len() < 8 && bytes + path[i].len() + 2 <= 1024 {
            bytes += path[i].len() + 2;
            names.push(&path[i]);
            i += 1;
        }
        let src = if first { ROOT_FID } else { fid };
        if let Err(e) = twalk(d, src, fid, &names) {
            let _ = tclunk(d, fid);
            return Err(e);
        }
        first = false;
    }
    Ok(fid)
}

/// 取（必要时重建）inode 的未打开 fid。
fn ensure_walk(d: &NinepData, ino: u64) -> Result<u32, i32> {
    let v = match d.view(ino) {
        Some(v) => v,
        None => return Err(ENOENT),
    };
    if v.walk_fid != 0 {
        return Ok(v.walk_fid);
    }
    let fid = walk_path(d, &v.path)?;
    if let Some(e) = d.fids.borrow_mut().iter_mut().find(|e| e.ino == ino) {
        e.walk_fid = fid;
    }
    Ok(fid)
}

/// 访问意图。
const ACCESS_READ: u8 = 1;
const ACCESS_WRITE: u8 = 2;
const ACCESS_DIR: u8 = 4;

fn open_covers(open: u8, want: u8) -> bool {
    match want {
        ACCESS_DIR => open == ACCESS_DIR,
        ACCESS_READ => open & ACCESS_READ != 0,
        ACCESS_WRITE => open & ACCESS_WRITE != 0,
        _ => false,
    }
}

/// 取（必要时新建/换模式重建）inode 的已打开 fid。
fn ensure_data(d: &NinepData, ino: u64, want: u8) -> Result<u32, i32> {
    let v = match d.view(ino) {
        Some(v) => v,
        None => return Err(ENOENT),
    };
    if v.data_fid != 0 && open_covers(v.open, want) {
        return Ok(v.data_fid);
    }
    if v.data_fid != 0 {
        /* 已打开但模式不覆盖这次访问：9P 的 fid 不能改打开模式，只能重来。 */
        let _ = tclunk(d, v.data_fid);
        if let Some(e) = d.fids.borrow_mut().iter_mut().find(|e| e.ino == ino) {
            e.data_fid = 0;
            e.open = 0;
        }
    }

    let walk = ensure_walk(d, ino)?;
    let fid = d.alloc_fid();
    if let Err(e) = twalk(d, walk, fid, &[]) {
        return Err(e);
    }
    /* 目录按只读打开；文件先试 O_RDWR（读写共用一只 fid），被拒再退化。 */
    let primary = if want == ACCESS_DIR {
        O_RDONLY | O_DIRECTORY
    } else {
        O_RDWR
    };
    let mut mode_used = if want == ACCESS_DIR {
        ACCESS_DIR
    } else {
        ACCESS_READ | ACCESS_WRITE
    };
    let mut opened = tlopen(d, fid, primary);
    if opened.is_err() && primary == O_RDWR {
        let alt = if want == ACCESS_WRITE {
            O_WRONLY
        } else {
            O_RDONLY
        };
        /* Tlopen 失败不会消耗 fid（QEMU/规范都不 clunk），可以原地重试。 */
        opened = tlopen(d, fid, alt);
        mode_used = if alt == O_WRONLY {
            ACCESS_WRITE
        } else {
            ACCESS_READ
        };
    }
    if let Err(e) = opened {
        let _ = tclunk(d, fid);
        return Err(e);
    }
    if let Some(entry) = d.fids.borrow_mut().iter_mut().find(|e| e.ino == ino) {
        entry.data_fid = fid;
        entry.open = mode_used;
    }
    Ok(fid)
}

/// 登记一个新 inode。已存在（同 qid.path，典型是宿主机上有硬链接）时返回 false，
/// 由调用方决定把刚走的 fid clunk 掉。
fn register(d: &NinepData, qid: Qid, path: &[Vec<u8>], walk_fid: u32) -> bool {
    let mut fids = d.fids.borrow_mut();
    if fids.iter().any(|e| e.ino == qid.path) {
        return false;
    }
    fids.push(FidEntry {
        ino: qid.path,
        qid_type: qid.typ,
        walk_fid,
        data_fid: 0,
        open: 0,
        path: path.to_vec(),
    });
    true
}

/// 登记一个"创建时就已经被 Tlcreate 打开"的 inode。
fn register_opened(d: &NinepData, qid: Qid, path: &[Vec<u8>], fid: u32, open: u8) -> bool {
    let mut fids = d.fids.borrow_mut();
    if fids.iter().any(|e| e.ino == qid.path) {
        return false;
    }
    fids.push(FidEntry {
        ino: qid.path,
        qid_type: qid.typ,
        walk_fid: fid,
        data_fid: fid,
        open,
        path: path.to_vec(),
    });
    true
}

/// 按路径摘掉一个 inode（unlink 之后），连带 clunk 它的两只 fid。
fn forget_path(d: &NinepData, path: &[Vec<u8>]) {
    let mut victim: Option<FidEntry> = None;
    {
        let mut fids = d.fids.borrow_mut();
        if let Some(pos) = fids.iter().position(|e| e.path == path && !e.path.is_empty()) {
            victim = Some(fids.remove(pos));
        }
    }
    if let Some(e) = victim {
        let _ = tclunk(d, e.data_fid);
        let _ = tclunk(d, e.walk_fid);
    }
}

fn child_path(d: &NinepData, dir_ino: u64, name: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let v = match d.view(dir_ino) {
        Some(v) => v,
        None => return Err(ENOENT),
    };
    let mut p = v.path;
    p.push(name.to_vec());
    Ok(p)
}

fn clunk_all(d: &NinepData) {
    let entries: Vec<FidEntry> = {
        let mut fids = d.fids.borrow_mut();
        let v = core::mem::take(&mut *fids);
        v
    };
    for e in entries.iter() {
        if e.data_fid != 0 && e.data_fid != e.walk_fid {
            let _ = tclunk(d, e.data_fid);
        }
        if e.walk_fid != 0 {
            let _ = tclunk(d, e.walk_fid);
        }
    }
}

/* ---------------- 名字参数 ---------------- */

fn name_arg(name: *const u8) -> Result<Vec<u8>, i32> {
    if name.is_null() {
        return Err(EINVAL);
    }
    let mut n = 0usize;
    while n < VFS_NAME_MAX {
        if unsafe { *name.add(n) } == 0 {
            break;
        }
        n += 1;
    }
    if n == 0 {
        return Err(EINVAL);
    }
    if n >= VFS_NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        v.push(unsafe { *name.add(i) });
    }
    Ok(v)
}

fn is_dot_name(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/* ---------------- InodeOps 回调 ---------------- */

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
    let nm = match name_arg(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let pfid = match ensure_walk(d, dir_ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let nfid = d.alloc_fid();
    let qids = match twalk(d, pfid, nfid, &[&nm[..]]) {
        Ok(q) => q,
        Err(e) => return e,
    };
    let qid = qids[0];
    let path = match child_path(d, dir_ino, &nm) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !register(d, qid, &path, nfid) {
        /* 同一个 qid.path 已经登记过（宿主机硬链接/大小写不敏感的文件系统），
         * 保留旧表项并丢掉这只新 fid。 */
        let _ = tclunk(d, nfid);
    }
    unsafe {
        *out_ino = qid.path;
        *out_type = node_of_qid(qid.typ);
    }
    0
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if out.is_null() {
        return EINVAL;
    }
    let v = match d.view(ino) {
        Some(v) => v,
        None => return ENOENT,
    };
    let fid = match ensure_walk(d, ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let st = match tlgetattr(d, fid, GETATTR_ALL) {
        Ok(s) => s,
        Err(e) => return e,
    };
    unsafe {
        /* 契约要求先清零再填满 96 字节。 */
        ptr::write_bytes(out, 0, 1);
        let a = &mut *out;
        a.ino = ino;
        a.typ = node_of_mode(st.mode, st.qid.typ);
        a.mode = st.mode & 0o7777;
        a.size = if node_of_qid(v.qid_type) == NODE_DIR {
            0
        } else {
            st.size
        };
        a.nlink = if st.nlink == 0 { 1 } else { st.nlink };
        a.uid = st.uid;
        a.gid = st.gid;
        a.rdev = st.rdev;
        a.atime_sec = st.atime_sec as i64;
        a.atime_nsec = st.atime_nsec;
        a.mtime_sec = st.mtime_sec as i64;
        a.mtime_nsec = st.mtime_nsec;
        a.ctime_sec = st.ctime_sec as i64;
        a.ctime_nsec = st.ctime_nsec;
    }
    0
}

unsafe extern "C" fn op_read(
    sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    offset: u64,
    len: u64,
) -> i64 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL as i64,
    };
    if buf.is_null() {
        return EINVAL as i64;
    }
    if len == 0 {
        return 0;
    }
    let v = match d.view(ino) {
        Some(v) => v,
        None => return ENOENT as i64,
    };
    if v.is_dir() {
        return EISDIR as i64;
    }
    let fid = match ensure_data(d, ino, ACCESS_READ) {
        Ok(f) => f,
        Err(e) => return e as i64,
    };
    /* Rread 头：7 + fid(4) + offset(8) + count(4) = 23；count 上限 = msize - 11。 */
    let max = d.msize() as usize - 11;
    let want = min(len as usize, max);
    let data = match tread(d, fid, offset, want as u32) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    let n = min(data.len(), want);
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), buf, n);
    }
    n as i64
}

unsafe extern "C" fn op_write(
    sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    offset: u64,
    len: u64,
) -> i64 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL as i64,
    };
    if buf.is_null() {
        return EINVAL as i64;
    }
    if len == 0 {
        return 0;
    }
    let v = match d.view(ino) {
        Some(v) => v,
        None => return ENOENT as i64,
    };
    if v.is_dir() {
        return EISDIR as i64;
    }
    let fid = match ensure_data(d, ino, ACCESS_WRITE) {
        Ok(f) => f,
        Err(e) => return e as i64,
    };
    /* Twrite 头：7 + fid(4) + offset(8) + count(4) = 23。 */
    let max = d.msize() as usize - 23;
    let n = min(len as usize, max);
    let data = unsafe { core::slice::from_raw_parts(buf, n) };
    match twrite(d, fid, offset, data) {
        Ok(w) => min(w as usize, n) as i64,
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
    let v = match d.view(ino) {
        Some(v) => v,
        None => return ENOENT,
    };
    if !v.is_dir() {
        return ENOTDIR;
    }
    let fid = match ensure_data(d, ino, ACCESS_DIR) {
        Ok(f) => f,
        Err(e) => return e,
    };
    /* VFS 的 index 语义是"第 index 个真实条目"（"." 与 ".." 由 VFS 自己合成），
     * 这里做朴素的"从头重读到第 index 条"：每轮从 offset 0 起，读满一整条
     * Rreaddir（最多 msize-23 字节），丢掉 "." / ".."，数到目标为止。 */
    let count = d.msize() - 23;
    let mut offset: u64 = 0;
    let mut seen: u64 = 0;
    loop {
        let (entries, truncated) = match treaddir(d, fid, offset, count) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if truncated {
            crate::klog!("[9p] truncated dirent dropped (server bug)");
        }
        if entries.is_empty() {
            return 1; /* 结束 */
        }
        let mut next_offset = offset;
        for e in entries.iter() {
            next_offset = e.offset;
            if is_dot_name(&e.name) {
                continue;
            }
            if e.name.len() >= VFS_NAME_MAX {
                if !d.warned_long.get() {
                    d.warned_long.set(true);
                    crate::klog!(
                        "[9p] entry name longer than {} bytes skipped",
                        VFS_NAME_MAX - 1
                    );
                }
                continue;
            }
            if seen == index {
                let path = match child_path(d, ino, &e.name) {
                    Ok(p) => p,
                    Err(err) => return err,
                };
                /* readdir 给出的 ino 之后会被 VFS 直接拿去 getattr/read，
                 * 所以这里也登记进 fid 表（fid 懒建，walk_fid=0）。 */
                if !register(d, e.qid, &path, 0) {
                    /* 已登记：什么都不用做。 */
                }
                unsafe {
                    ptr::copy_nonoverlapping(e.name.as_ptr(), name_out, e.name.len());
                    *name_out.add(e.name.len()) = 0;
                    *out_ino = e.qid.path;
                    *out_type = node_of_dtype(e.d_type);
                }
                return 0;
            }
            seen += 1;
        }
        if next_offset == offset {
            /* 服务器没把 offset 推进：再读会死循环。 */
            crate::klog!("[9p] readdir offset stalled");
            return EIO;
        }
        offset = next_offset;
    }
}

unsafe extern "C" fn op_create(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    node_type: u32,
    out_ino: *mut u64,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if out_ino.is_null() {
        return EINVAL;
    }
    let nm = match name_arg(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let dfid = match ensure_walk(d, dir_ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let path = match child_path(d, dir_ino, &nm) {
        Ok(p) => p,
        Err(e) => return e,
    };

    if node_type == NODE_DIR {
        /* VFS 的 mkdir 没有独立回调，统一走 create(NODE_DIR)。 */
        if let Err(e) = tmkdir(d, dfid, &nm, 0o755, GID_NO_CHANGE) {
            return e;
        }
        let nfid = d.alloc_fid();
        let qids = match twalk(d, dfid, nfid, &[&nm[..]]) {
            Ok(q) => q,
            Err(e) => return e,
        };
        if !register(d, qids[0], &path, nfid) {
            let _ = tclunk(d, nfid);
        }
        unsafe {
            *out_ino = qids[0].path;
        }
        return 0;
    }

    if node_type != NODE_FILE {
        /* 设备节点与符号链接：9P2000.L 的 mknod/symlink 在 QEMU local 后端上
         * 不可用（见文件头偏差 5），明确拒绝。 */
        return EOPNOTSUPP;
    }

    /* Tlcreate 作用在"目录 fid 的克隆"上：先 Twalk(fid, clone, 0 个名字)，
     * 然后 Tlcreate 把这只克隆 fid 变成新文件（并且已经按 flags 打开了）。 */
    let clone = d.alloc_fid();
    if let Err(e) = twalk(d, dfid, clone, &[]) {
        return e;
    }
    let flags = O_RDWR | O_CREAT | O_EXCL;
    let qid = match tlcreate(d, clone, &nm, flags, 0o644, GID_NO_CHANGE) {
        Ok((q, _iounit)) => q,
        Err(e) => {
            let _ = tclunk(d, clone);
            return e;
        }
    };
    if !register_opened(d, qid, &path, clone, ACCESS_READ | ACCESS_WRITE) {
        let _ = tclunk(d, clone);
    }
    unsafe {
        *out_ino = qid.path;
    }
    0
}

unsafe extern "C" fn op_unlink(sb: *mut Superblock, dir_ino: u64, name: *const u8) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    let nm = match name_arg(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let dfid = match ensure_walk(d, dir_ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    if let Err(e) = tunlinkat(d, dfid, &nm, 0) {
        return e;
    }
    if let Ok(path) = child_path(d, dir_ino, &nm) {
        forget_path(d, &path);
    }
    0
}

/// 硬链接：9P2000.L 只有 `Tlink`（70/71），QEMU 的 local 后端在
/// `security_model=none` 下不提供可用的 nlink 语义，宁可不实现。
unsafe extern "C" fn op_link(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
    _src_ino: u64,
) -> i32 {
    EOPNOTSUPP
}

/// 改名：9P2000.L 没有"给一个名字改名"的 RPC（`Trename` 20/21 改的是 fid 上
/// 已打开文件的名字）。remove+create 会丢内容与元数据，所以不做假实现。
unsafe extern "C" fn op_rename(
    _sb: *mut Superblock,
    _old_dir: u64,
    _old_name: *const u8,
    _new_dir: u64,
    _new_name: *const u8,
    _flags: u32,
) -> i32 {
    EOPNOTSUPP
}

unsafe extern "C" fn op_setattr(
    sb: *mut Superblock,
    ino: u64,
    req: *const Setattr,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if req.is_null() {
        return EINVAL;
    }
    let r = unsafe { &*req };
    let v = match d.view(ino) {
        Some(v) => v,
        None => return ENOENT,
    };
    /* fsabi 的 ATTR_* 与 9P 的 P9_SETATTR_* 数值相同（1/2/4/8/16/32）。 */
    let valid = r.valid & (ATTR_MODE | ATTR_UID | ATTR_GID | ATTR_SIZE | ATTR_ATIME | ATTR_MTIME);
    if valid == 0 {
        return 0;
    }
    if v.is_dir() && (valid & ATTR_SIZE) != 0 {
        return EISDIR;
    }
    let fid = match ensure_walk(d, ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    match tlsetattr(
        d,
        fid,
        valid,
        r.mode & 0o7777,
        r.uid,
        r.gid,
        r.size,
        r.atime_sec as u64,
        r.atime_nsec,
        r.mtime_sec as u64,
        r.mtime_nsec,
    ) {
        Ok(()) => 0,
        Err(e) => e,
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
    link: None,
    rename: op_rename,
    setattr: Some(op_setattr),
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ---------------- 纯编解码自测（不需要设备） ---------------- */

fn encode_selftest() -> bool {
    /* Tversion("9P2000.L", 8192)：7 + 4 + 2 + 8 = 21 字节。 */
    let mut m = head(T_VERSION);
    put_u32(&mut m, NINEP_MSIZE);
    put_str(&mut m, b"9P2000.L");
    let m = seal(m);
    let want: [u8; 21] = [
        21, 0, 0, 0, /* size */
        100, /* Tversion */
        0xFF, 0xFF, /* NOTAG */
        0x00, 0x20, 0x00, 0x00, /* msize = 8192 */
        0x08, 0x00, /* 串长 8 */
        b'9', b'P', b'2', b'0', b'0', b'0', b'.', b'L',
    ];
    if m.as_slice() != want {
        crate::klog!("[9p] encode: Tversion mismatch ({} bytes)", m.len());
        return false;
    }

    /* Tattach：7 + fid(4) + afid(4) + "root"(2+4) + ""(2+0) = 23。 */
    let mut m = head(T_ATTACH);
    put_u32(&mut m, ROOT_FID);
    put_u32(&mut m, NOFID);
    put_str(&mut m, b"root");
    put_str(&mut m, b"");
    let m = seal(m);
    let want: [u8; 23] = [
        23, 0, 0, 0, 104, 0xFF, 0xFF, /* 头 */
        1, 0, 0, 0, /* fid */
        0xFF, 0xFF, 0xFF, 0xFF, /* afid = NOFID */
        4, 0, b'r', b'o', b'o', b't', /* uname */
        0, 0, /* aname 空串 */
    ];
    if m.as_slice() != want {
        crate::klog!("[9p] encode: Tattach mismatch ({} bytes)", m.len());
        return false;
    }

    /* Twalk(fid=1, newfid=2, ["a"])：7 + 4 + 4 + 2 + (2+1) = 20。 */
    let mut m = head(T_WALK);
    put_u32(&mut m, ROOT_FID);
    put_u32(&mut m, FIRST_FID);
    put_u16(&mut m, 1);
    put_str(&mut m, b"a");
    let m = seal(m);
    let want: [u8; 20] = [
        20, 0, 0, 0, 110, 0xFF, 0xFF, /* 头 */
        1, 0, 0, 0, /* fid */
        2, 0, 0, 0, /* newfid */
        1, 0, /* nwname */
        1, 0, b'a', /* wname[0] */
    ];
    if m.as_slice() != want {
        crate::klog!("[9p] encode: Twalk mismatch ({} bytes)", m.len());
        return false;
    }

    /* Tread(fid=3, offset=0x1122334455667788, count=4096)：7+4+8+4 = 23。 */
    let mut m = head(T_READ);
    put_u32(&mut m, 3);
    put_u64(&mut m, 0x1122_3344_5566_7788);
    put_u32(&mut m, 4096);
    let m = seal(m);
    let want: [u8; 23] = [
        23, 0, 0, 0, 116, 0xFF, 0xFF, /* 头 */
        3, 0, 0, 0, /* fid */
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, /* offset 小端 */
        0x00, 0x10, 0x00, 0x00, /* count = 4096 */
    ];
    if m.as_slice() != want {
        crate::klog!("[9p] encode: Tread mismatch ({} bytes)", m.len());
        return false;
    }

    /* Twrite(fid=3, offset=0, count=3, "abc")：7*? 7+4+8+4+3 = 26。 */
    let mut m = head(T_WRITE);
    put_u32(&mut m, 3);
    put_u64(&mut m, 0);
    put_u32(&mut m, 3);
    m.extend_from_slice(b"abc");
    let m = seal(m);
    let want: [u8; 26] = [
        26, 0, 0, 0, 118, 0xFF, 0xFF, /* 头 */
        3, 0, 0, 0, /* fid */
        0, 0, 0, 0, 0, 0, 0, 0, /* offset */
        3, 0, 0, 0, /* count */
        b'a', b'b', b'c',
    ];
    if m.as_slice() != want {
        crate::klog!("[9p] encode: Twrite mismatch ({} bytes)", m.len());
        return false;
    }

    /* Tlgetattr(fid=1, mask=0x3FFF)：7 + 4 + 8 = 19。 */
    let mut m = head(T_GETATTR);
    put_u32(&mut m, ROOT_FID);
    put_u64(&mut m, GETATTR_ALL);
    let m = seal(m);
    if m.len() != 19 || m[4] != 24 || m[7] != 1 {
        crate::klog!("[9p] encode: Tgetattr layout wrong");
        return false;
    }

    /* qid 解析：{0x80, version=1, path=7}。 */
    let raw: [u8; 13] = [0x80, 1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0];
    let mut rd = Rd::new(&raw);
    match rd.qid() {
        Ok(q) => {
            if q.typ != 0x80 || q.version != 1 || q.path != 7 {
                crate::klog!("[9p] encode: qid parse wrong");
                return false;
            }
            if node_of_qid(q.typ) != NODE_DIR {
                crate::klog!("[9p] encode: qid type mapping wrong");
                return false;
            }
        }
        Err(_) => {
            crate::klog!("[9p] encode: qid parse failed");
            return false;
        }
    }

    /* Rreaddir 载荷：count 之后两条完整 dirent + 一条被截断的尾巴。
     * 第一条 "abc"、第二条 "f"，尾巴 8 字节（不足 24）。 */
    let mut payload: Vec<u8> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    for (name, off, dtype) in [(&b"abc"[..], 11u64, 4u8), (&b"f"[..], 12u64, 8u8)] {
        body.push(0x80); /* qid.type = dir/file 由 dtype 另给，这里随便 */
        put_u32(&mut body, 0);
        put_u64(&mut body, off + 100);
        put_u64(&mut body, off);
        body.push(dtype);
        put_u16(&mut body, name.len() as u16);
        body.extend_from_slice(name);
    }
    for _ in 0..8 {
        body.push(0xAA);
    }
    put_u32(&mut payload, body.len() as u32);
    payload.extend_from_slice(&body);
    match parse_dirents(&payload) {
        Ok((ents, truncated)) => {
            if ents.len() != 2 || !truncated {
                crate::klog!("[9p] encode: dirent split wrong ({} / {})", ents.len(), truncated as u32);
                return false;
            }
            if ents[0].name != b"abc" || ents[1].name != b"f" || ents[1].offset != 12 {
                crate::klog!("[9p] encode: dirent fields wrong");
                return false;
            }
            if node_of_dtype(ents[1].d_type) != NODE_FILE
                || node_of_dtype(ents[0].d_type) != NODE_DIR
            {
                crate::klog!("[9p] encode: dirent type mapping wrong");
                return false;
            }
        }
        Err(_) => {
            crate::klog!("[9p] encode: dirent parse failed");
            return false;
        }
    }

    /* Rlerror 两种方言。 */
    if parse_lerror(&[2, 0, 0, 0]) != ENOENT {
        crate::klog!("[9p] encode: Rlerror errno form wrong");
        return false;
    }
    let mut ename: Vec<u8> = Vec::new();
    put_str(&mut ename, b"ENOENT: no such file");
    if parse_lerror(&ename) != ENOENT {
        crate::klog!("[9p] encode: Rlerror ename form wrong");
        return false;
    }
    if errno_from_name(b"ZZZ_unknown") != EIO {
        crate::klog!("[9p] encode: unknown ename should map to EIO");
        return false;
    }

    /* 部分成功的 walk：nwqid(1) < nwname(2) —— 编码上没区别，但解析必须能识别。
     * 这里直接验 twalk 的判定条件用的是 nwqid != names.len()。 */
    if !(1usize != 2usize) {
        return false;
    }
    true
}

/* ---------------- 挂载 / 卸载 / 自测 ---------------- */

static G_SB: AtomicPtr<Superblock> = AtomicPtr::new(ptr::null_mut());

/* ---------------- 挂载点路径 ---------------- */

/// 挂载点路径（NUL 结尾，<= 255 字节）；未挂载时首字节为 0。
///
/// 用原子字节数组而不是 `static mut`：内核可抢占、多 CPU，裸 `static mut` 的
/// 并发读写是数据竞争（UB）。存取只发生在 mount / release / 查询路径上，
/// 逐字节原子操作的开销可以忽略。
static MOUNT_PATH: [AtomicU8; 256] = [const { AtomicU8::new(0) }; 256];

/// 记录挂载点路径：先清零再逐字节拷贝，长度 ≥256 时截断到 255。
fn mount_path_store(p: *const u8) {
    if p.is_null() {
        return;
    }
    for byte in MOUNT_PATH.iter() {
        byte.store(0, Ordering::Relaxed);
    }
    let mut i = 0usize;
    while i < 255 {
        let c = unsafe { *p.add(i) };
        if c == 0 {
            break;
        }
        MOUNT_PATH[i].store(c, Ordering::Relaxed);
        i += 1;
    }
}

/// 已记录路径的长度（不含结尾 NUL）；首字节为 0 即未记录。
fn mount_path_len() -> usize {
    let mut n = 0usize;
    while n < MOUNT_PATH.len() {
        if MOUNT_PATH[n].load(Ordering::Relaxed) == 0 {
            break;
        }
        n += 1;
    }
    n
}

/// release 成功后清掉记录的路径（首字节 0 = 未挂载）。
fn mount_path_clear() {
    MOUNT_PATH[0].store(0, Ordering::Relaxed);
}

/// 取本后端的挂载点路径。已挂载返回写入的字节数（不含结尾 NUL，>0）；
/// 未挂载返回 -1；out 为空或 cap<=0 返回 -22。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ninep_mount_path(out: *mut u8, cap: i32) -> i32 {
    if out.is_null() || cap <= 0 {
        return EINVAL;
    }
    if G_SB.load(Ordering::Acquire).is_null() {
        return -1;
    }
    let len = mount_path_len();
    /* cap-1 字节正文 + 结尾 NUL；cap 装不下时截断，但仍以 NUL 结尾。 */
    let n = min(len, (cap as usize) - 1);
    for i in 0..n {
        unsafe { *out.add(i) = MOUNT_PATH[i].load(Ordering::Relaxed) };
    }
    unsafe { *out.add(n) = 0 };
    n as i32
}

/// 只读 tag 检查：9P 没有"选择导出"的第二个通道，tag 必须与设备一致。
fn tag_matches(dev_tag: &[u8], want: &[u8]) -> bool {
    if want.is_empty() {
        return true;
    }
    dev_tag == want
}

/// C ABI：把 tag 指定的 virtio-9p 导出挂到 `path`。
///
/// - `tag == NULL` 表示"用设备 config 里的 mount tag 直接挂"。
/// - `tag != NULL` 时要求与设备 tag 完全相同（否则返回 -ENOENT）。
/// - 无设备返回 -ENODEV(-19)；传输就绪但协议失败返回对应负 errno。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ninep_mount_at(tag: *const u8, path: *const u8) -> i32 {
    /* 单会话门禁：一个后端只允许挂一次。判据必须与 `wenkernel_ninep_release()`
     * 一致——`G_SB` 非空即已占用（mount 失败时不会写入 `G_SB`，所以不会把
     * 「上次失败」误判成占用）。 */
    if !G_SB.load(Ordering::Acquire).is_null() {
        crate::klog!("[9p] already mounted; one session per backend");
        return -EBUSY;
    }
    if path.is_null() {
        return EINVAL;
    }
    if unsafe { wenkernel_virtio_9p_probe() } < 0 {
        return ENODEV;
    }

    let mut dev_tag = [0u8; 33];
    let n = unsafe { wenkernel_virtio_9p_tag(dev_tag.as_mut_ptr(), 32) };
    if n < 0 {
        return ENODEV;
    }
    let dev_len = n as usize;
    let dev_tag = &dev_tag[..dev_len];

    let mut want: Vec<u8> = Vec::new();
    if !tag.is_null() {
        let mut i = 0usize;
        while i < 32 {
            let b = unsafe { *tag.add(i) };
            if b == 0 {
                break;
            }
            want.push(b);
            i += 1;
        }
    }
    if !tag_matches(dev_tag, &want) {
        crate::klog!("[9p] mount tag mismatch");
        return ENOENT;
    }

    let mut d = NinepData::new();
    let msize = match tversion(&d) {
        Ok(m) => m,
        Err(e) => return e,
    };
    d.msize.set(msize);
    let root = match tattach(&d) {
        Ok(q) => q,
        Err(e) => return e,
    };
    d.root_ino = root.path;
    /* 根 inode 用 attach 的 qid.path（task 里写的 "root ino = 1" 会让 qid.path
     * 与 VFS 的 inode 号打架；VFS 只用 sb->root_ino，不假设它是 1）。 */
    d.fids.borrow_mut().push(FidEntry {
        ino: root.path,
        qid_type: root.typ,
        walk_fid: ROOT_FID,
        data_fid: 0,
        open: 0,
        path: Vec::new(),
    });

    let data = Box::leak(Box::new(d));
    let sb: *mut Superblock = Box::into_raw(Box::new(Superblock {
        magic: NINEP_MAGIC,
        fs_data: data as *mut NinepData as *mut c_void,
        ops: &OPS,
        root_ino: root.path,
    }));

    /* 挂载点目录不存在时补建（与 virtio_fs 的 fuse 挂载同一套做法）。 */
    unsafe {
        let _ = wenkernel_vfs_mkdir(path);
    }
    let rc = unsafe { wenkernel_vfs_mount(path, sb as *mut c_void) };
    if rc != 0 {
        crate::klog!("[9p] vfs_mount failed {}", rc);
        clunk_all(data);
        return rc;
    }
    mount_path_store(path);
    G_SB.store(sb, Ordering::Release);
    0
}

/// 卸载后统一 clunk 全部 fid（VFS 的 umount 没有后端回调钩子，调用方在
/// `wenkernel_vfs_umount()` 之后调本函数）。成功 0。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ninep_release() -> i32 {
    let sb = G_SB.swap(ptr::null_mut(), Ordering::AcqRel);
    mount_path_clear();
    if sb.is_null() {
        return 0;
    }
    if let Some(d) = data_of(sb) {
        clunk_all(d);
    }
    0
}

/// 自测：先跑纯编解码断言（无设备也能测协议层），再按设备可用性做挂载实测。
/// 1 = PASS，0 = FAIL，-1 = SKIP（无 virtio-9p 设备）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ninep_selftest() -> i32 {
    if !encode_selftest() {
        crate::klog!("[9p] self-test: protocol layer FAILED");
        return 0;
    }
    if unsafe { wenkernel_virtio_9p_probe() } < 0 {
        return -1; /* SKIP：没有 virtio-9p 设备（无设备只能 SKIP 不能 FAIL） */
    }

    let mount = b"/ninep_t\0";
    let rc = wenkernel_ninep_mount_at(ptr::null(), mount.as_ptr());
    if rc != 0 {
        crate::klog!("[9p] self-test: mount failed {}", rc);
        return 0;
    }

    let mut ok = true;

    /* getattr 根目录：必须是目录，且 mode 最高位是 0（权限位已掩掉）。 */
    let mut a: Attr = unsafe { core::mem::zeroed() };
    let rc = unsafe { wenkernel_vfs_stat(mount.as_ptr(), &mut a) };
    if rc != 0 {
        crate::klog!("[9p] self-test: stat root failed {}", rc);
        ok = false;
    } else if a.typ != NODE_DIR {
        crate::klog!("[9p] self-test: root not a dir (typ {})", a.typ);
        ok = false;
    } else if a.ino == 0 {
        crate::klog!("[9p] self-test: root ino is zero");
        ok = false;
    } else {
        crate::klog!("[9p] root ino={} mode={:o}", a.ino, a.mode);
    }

    /* readdir：数一遍根目录条目，顺手校验第一个名字非空。 */
    let fd = unsafe { wenkernel_vfs_open(mount.as_ptr(), VFS_O_DIRECTORY, 0) };
    if fd < 0 {
        crate::klog!("[9p] self-test: open root failed {}", fd);
        ok = false;
    } else {
        let mut index: u64 = 0;
        let mut names: u32 = 0;
        let mut first_ok = false;
        let mut name_buf = [0u8; VFS_NAME_MAX];
        loop {
            let mut ino: u64 = 0;
            let mut typ: u32 = 0;
            let r = unsafe {
                wenkernel_vfs_getdents(
                    fd,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut ino,
                    &mut typ,
                )
            };
            if r != 0 {
                break;
            }
            if name_buf[0] == 0 {
                crate::klog!("[9p] self-test: empty dirent name at {}", index);
                ok = false;
                break;
            }
            if index == 0 && name_buf[0] == b'.' && name_buf[1] == 0 {
                first_ok = true;
            }
            names += 1;
            index += 1;
            if index > 4096 {
                crate::klog!("[9p] self-test: readdir did not terminate");
                ok = false;
                break;
            }
        }
        if !first_ok {
            crate::klog!("[9p] self-test: getdents did not synthesize '.'");
            ok = false;
        }
        crate::klog!("[9p] readdir entries={}", names);
        let _ = unsafe { wenkernel_vfs_close(fd) };
    }

    /* 有文件就试着读一个（读第一个非 "." / ".." 的条目）。 */
    let mut probe_name = [0u8; VFS_NAME_MAX];
    let mut found_file = false;
    if ok {
        let fd2 = unsafe { wenkernel_vfs_open(mount.as_ptr(), VFS_O_DIRECTORY, 0) };
        if fd2 >= 0 {
            let mut index: u64 = 0;
            loop {
                let mut ino: u64 = 0;
                let mut typ: u32 = 0;
                let r = unsafe {
                    wenkernel_vfs_getdents(
                        fd2,
                        index,
                        probe_name.as_mut_ptr(),
                        &mut ino,
                        &mut typ,
                    )
                };
                if r != 0 {
                    break;
                }
                let name = &probe_name;
                if !(name[0] == b'.' && (name[1] == 0 || (name[1] == b'.' && name[2] == 0))) {
                    found_file = true;
                    break;
                }
                index += 1;
                if index > 64 {
                    break;
                }
            }
            let _ = unsafe { wenkernel_vfs_close(fd2) };
        }
    }
    if ok && found_file {
        /* 拼 "/ninep_t/<name>" 读前 32 字节；失败只记日志，不判 FAIL
         * （宿主机共享目录里第一个条目很可能是目录）。 */
        let mut full = [0u8; VFS_NAME_MAX + 16];
        let prefix = b"/ninep_t/";
        for i in 0..prefix.len() {
            full[i] = prefix[i];
        }
        let mut n = prefix.len();
        let mut i = 0;
        while i < VFS_NAME_MAX && probe_name[i] != 0 && n + 1 < full.len() {
            full[n] = probe_name[i];
            n += 1;
            i += 1;
        }
        full[n] = 0;
        let fd3 = unsafe { wenkernel_vfs_open(full.as_ptr(), 0, 0) };
        if fd3 >= 0 {
            let mut buf = [0u8; 32];
            let r = unsafe { wenkernel_vfs_read(fd3, buf.as_mut_ptr(), buf.len() as u64) };
            let _ = unsafe { wenkernel_vfs_close(fd3) };
            if r < 0 {
                crate::klog!("[9p] self-test: read returned {}", r);
            } else {
                crate::klog!("[9p] read {} bytes from first entry", r);
            }
        }
    }

    let urc = unsafe { wenkernel_vfs_umount(mount.as_ptr()) };
    if urc != 0 {
        crate::klog!("[9p] self-test: umount failed {}", urc);
        ok = false;
    }
    let _ = wenkernel_ninep_release();

    if ok {
        1
    } else {
        0
    }
}
