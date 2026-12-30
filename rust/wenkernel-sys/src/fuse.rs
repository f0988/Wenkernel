// SPDX-License-Identifier: GPL-3.0-or-later
//! M11.13：FUSE 协议核心与 VFS 后端。


use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::fsabi::{
    Attr, InodeOps, Setattr, Superblock, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE,
    NODE_SOCKET, NODE_SYMLINK,
};

const FUSE_MAGIC: u64 = 0x5745_4E4B_4552_4E46; // "WENKERNF"
const FUSE_ROOT_ID: u64 = 1;
const VFS_NAME_MAX: usize = 256;

const ENOENT: i32 = -2;
const EIO: i32 = -5;
const ENAMETOOLONG: i32 = -36;
const EINVAL: i32 = -22;
const EISDIR: i32 = -21;
const EOPNOTSUPP: i32 = -95;
const ENOSYS: i32 = -38;

/* FUSE opcode（Linux `include/uapi/linux/fuse.h`）。 */
const OP_LOOKUP: u32 = 1;
const OP_GETATTR: u32 = 3;
const OP_SETATTR: u32 = 4;
const OP_READLINK: u32 = 5;
const OP_MKDIR: u32 = 9;
const OP_UNLINK: u32 = 10;
const OP_RMDIR: u32 = 11;
const OP_RENAME: u32 = 12;
const OP_LINK: u32 = 13;
const OP_OPEN: u32 = 14;
const OP_READ: u32 = 15;
const OP_WRITE: u32 = 16;
const OP_INIT: u32 = 26;
const OP_OPENDIR: u32 = 27;
const OP_READDIR: u32 = 28;
const OP_RELEASEDIR: u32 = 29;
const OP_CREATE: u32 = 35;
const OP_DESTROY: u32 = 38;
const OP_RENAME2: u32 = 45;

/* struct fuse_setattr_in.valid 位。 */
const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;

const KIND_VIRTIO: u32 = 1;
const KIND_DEV: u32 = 2;

/* 每个传输后端单条请求/响应的数据上限。必须与 C++ 侧保持一致：
 * - `/dev/fuse`：kernel/fs/fuse_dev.cpp 的 kMaxIo = 32768
 *   （请求缓冲 40+40+32768，回复缓冲 16+32768+256）；
 * - virtio-fs：drivers/virtio/virtio_fs.cpp 的 kIoMax = 65536
 *   （请求区 kMaxReq = 40+40+65536，响应区 kMaxResp = 16+65536+256）。
 * 超出时传输层直接返 -EINVAL，所以协商出来的 max_write 必须先夹到这里的值，
 * 否则守护进程报 128 KiB 时任何一次大读写都会整条失败。 */
const DEV_MAX_IO: u32 = 32768;
const VIRTIO_MAX_IO: u32 = 65536;

fn transport_max_io(kind: u32) -> u32 {
    if kind == KIND_DEV {
        DEV_MAX_IO
    } else {
        VIRTIO_MAX_IO
    }
}

unsafe extern "C" {
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_fuse_virtio_request(
        xport: *mut c_void,
        req: *const u8,
        req_len: u64,
        out: *mut u8,
        out_cap: u64,
    ) -> i64;
    fn wenkernel_fuse_dev_request(
        xport: *mut c_void,
        req: *const u8,
        req_len: u64,
        out: *mut u8,
        out_cap: u64,
    ) -> i64;
    fn wenkernel_fuse_dev_mark_mounted(xport: *mut c_void);
    fn wenkernel_fuse_dev_xport(token: u64) -> *mut c_void;
    fn wenkernel_fuse_dev_forget(xport: *mut c_void);
    fn wenkernel_vfs_fuse_token(fd: i64) -> u64;
    fn serial_puts_line(s: *const u8);
}

fn rd32(b: &[u8], o: usize) -> u32 {
    if o + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn rd64(b: &[u8], o: usize) -> u64 {
    if o + 8 > b.len() {
        return 0;
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(v)
}

fn wr32(b: &mut [u8], o: usize, v: u32) {
    if o + 4 > b.len() {
        return;
    }
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn wr64(b: &mut [u8], o: usize, v: u64) {
    if o + 8 > b.len() {
        return;
    }
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn type_of_mode(mode: u32) -> u32 {
    match mode & 0xF000 {
        0x4000 => NODE_DIR,
        0xA000 => NODE_SYMLINK,
        0x2000 => NODE_CHARDEV,
        0x6000 => NODE_BLOCKDEV,
        0xC000 => NODE_SOCKET,
        _ => NODE_FILE,
    }
}

fn type_of_dirent(dt: u32) -> u32 {
    match dt {
        4 => NODE_DIR,
        10 => NODE_SYMLINK,
        2 => NODE_CHARDEV,
        6 => NODE_BLOCKDEV,
        12 => NODE_SOCKET,
        _ => NODE_FILE,
    }
}

#[derive(Clone, Copy)]
struct Handle {
    used: bool,
    ino: u64,
    fh: u64,
    flags: u32,
}

impl Handle {
    const fn empty() -> Handle {
        Handle { used: false, ino: 0, fh: 0, flags: 0 }
    }
}

#[derive(Clone, Copy)]
struct TypeEnt {
    used: bool,
    ino: u64,
    typ: u32,
}

impl TypeEnt {
    const fn empty() -> TypeEnt {
        TypeEnt { used: false, ino: 0, typ: 0 }
    }
}

#[derive(Clone, Copy)]
struct DirEnt {
    ino: u64,
    typ: u32,
    nlen: usize,
    name: [u8; VFS_NAME_MAX],
}

impl DirEnt {
    fn new() -> DirEnt {
        DirEnt { ino: 0, typ: NODE_FILE, nlen: 0, name: [0u8; VFS_NAME_MAX] }
    }
}

/// 目录缓存条目上限：整目录物化时按 64 字节名 + 24 字节头占内核堆，无上限
/// 时百万条目目录一次 `ls` 就能吃掉几十 MB。
const DIR_ENTRY_MAX: usize = 8192;

/// 自旋锁（与 tmpfs.rs 同款）：只用于极短的缓存读写。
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

/// 挂载实例的可变状态。
///
/// **纪律**：这把锁只在读写缓存的那几十条指令里持有，绝不在 FUSE 往返期间
/// 持有——内核不可抢占，一个阻塞在传输层的持锁者会让等锁 CPU 一直空转到
/// 死锁。所以 `data_of` 返回的是共享引用，所有改动都走 `st.lock()`。
struct FuseState {
    max_write: u32,
    handles: [Handle; 16],
    types: [TypeEnt; 32],
    dir_ino: u64,
    dir_loaded: bool,
    dir_entries: Vec<DirEnt>,
}

impl FuseState {
    fn new() -> FuseState {
        FuseState {
            max_write: 4096,
            handles: [Handle::empty(); 16],
            types: [TypeEnt::empty(); 32],
            dir_ino: 0,
            dir_loaded: false,
            dir_entries: Vec::new(),
        }
    }
}

struct FuseData {
    kind: u32,
    xport: *mut c_void,
    unique: AtomicU64,
    /// 0 = INIT 未做，1 = 正在做，2 = 已完成。
    init_state: AtomicU32,
    st: SpinLock<FuseState>,
}

impl FuseData {
    fn new(kind: u32, xport: *mut c_void) -> FuseData {
        FuseData {
            kind,
            xport,
            unique: AtomicU64::new(0),
            init_state: AtomicU32::new(0),
            st: SpinLock::new(FuseState::new()),
        }
    }

    fn max_write(&self) -> u32 {
        self.st.lock().max_write
    }

    /// 目录缓存失效（create/unlink/link/rename 无条件调用；旧代码在 create
    /// 上把条件写反，新建的文件在 `ls` 里根本不出现）。
    fn invalidate_dir(&self) {
        let mut g = self.st.lock();
        g.dir_loaded = false;
        g.dir_ino = 0;
        g.dir_entries = Vec::new();
    }
}

unsafe impl Send for FuseData {}
unsafe impl Sync for FuseData {}

fn data_of(sb: *mut Superblock) -> Option<&'static FuseData> {
    if sb.is_null() {
        return None;
    }
    let p = unsafe { (*sb).fs_data } as *const FuseData;
    if p.is_null() {
        None
    } else {
        Some(unsafe { &*p })
    }
}

/// 每次进入 VFS 回调时取挂载数据：顺带完成惰性 INIT（首个操作才协商，
/// 见 `ensure_init` 的注释）。
fn data_for(sb: *mut Superblock) -> Result<&'static FuseData, i32> {
    let d = data_of(sb).ok_or(EINVAL)?;
    ensure_init(d)?;
    Ok(d)
}

fn remember_type(d: &FuseData, ino: u64, typ: u32) {
    let mut g = d.st.lock();
    for e in g.types.iter_mut() {
        if e.used && e.ino == ino {
            e.typ = typ;
            return;
        }
    }
    for e in g.types.iter_mut() {
        if !e.used {
            *e = TypeEnt { used: true, ino, typ };
            return;
        }
    }
    let slot = (ino as usize) % g.types.len();
    g.types[slot] = TypeEnt { used: true, ino, typ };
}

fn cached_type(d: &FuseData, ino: u64) -> Option<u32> {
    let g = d.st.lock();
    for e in g.types.iter() {
        if e.used && e.ino == ino {
            return Some(e.typ);
        }
    }
    None
}

/// 把一次 FUSE 请求送进传输层并校验 out_header。
/// 返回值是响应总长度（含 16 字节 out_header）。
unsafe fn xport_call(d: &FuseData, req: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    let r = match d.kind {
        KIND_VIRTIO => unsafe {
            wenkernel_fuse_virtio_request(
                d.xport,
                req.as_ptr(),
                req.len() as u64,
                out.as_mut_ptr(),
                out.len() as u64,
            )
        },
        _ => unsafe {
            wenkernel_fuse_dev_request(
                d.xport,
                req.as_ptr(),
                req.len() as u64,
                out.as_mut_ptr(),
                out.len() as u64,
            )
        },
    };
    if r < 0 {
        return Err(r as i32);
    }
    let n = r as usize;
    if n < 16 || n > out.len() {
        return Err(EIO);
    }
    Ok(n)
}

/// 组装并发送一条 FUSE 请求。`out_cap` 是响应缓冲区容量。
unsafe fn call(
    d: &FuseData,
    nodeid: u64,
    opcode: u32,
    body: &[u8],
    out_cap: usize,
) -> Result<(Vec<u8>, usize), i32> {
    let mut unique = d.unique.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if unique == 0 {
        unique = 1;
    }
    let mut req = vec![0u8; 40 + body.len()];
    let req_len = req.len() as u32;
    wr32(&mut req, 0, req_len);
    wr32(&mut req, 4, opcode);
    wr64(&mut req, 8, unique);
    wr64(&mut req, 16, nodeid);
    /* uid/gid/pid 恒 0：内核不做 FUSE 侧的身份映射（偏差记文档）。 */
    if !body.is_empty() {
        req[40..].copy_from_slice(body);
    }
    let mut out = vec![0u8; out_cap.max(16)];
    let n = unsafe { xport_call(d, &req, &mut out)? };
    if opcode != OP_INIT {
        let echoed = rd64(&out, 8);
        if echoed != unique {
            return Err(EIO);
        }
    }
    let err = rd32(&out, 4) as i32;
    if err != 0 {
        return Err(err);
    }
    /* out_header.len 是响应总长。守护进程漏填（0）时容忍，填错则拒绝——否则
     * `out[16..n]` 会切到不属于本条响应的字节。 */
    let hlen = rd32(&out, 0) as usize;
    if hlen != 0 && hlen != n {
        return Err(EIO);
    }
    Ok((out, n))
}

fn do_init(d: &FuseData) -> Result<(), i32> {
    let mut body = [0u8; 64];
    wr32(&mut body, 0, 7); /* major */
    wr32(&mut body, 4, 31); /* minor */
    wr32(&mut body, 8, 0); /* max_readahead */
    wr32(&mut body, 12, 0); /* flags：不启用扩展 */
    wr32(&mut body, 16, 0); /* flags2 */
    let (out, n) = unsafe { call(d, 0, OP_INIT, &body, 256)? };
    let pl = &out[16..n];
    /* init_out：major@0 minor@4 max_readahead@8 flags@12 max_background@16
     * congestion@18 max_write@20 time_gran@24… —— 读 20 就必须有 24 字节。 */
    if pl.len() < 24 {
        return Err(EIO);
    }
    let major = rd32(pl, 0);
    /* 只认 7.x：更高主版本的内核必须拒绝连接（协议不兼容）。 */
    if major != 7 {
        return Err(EIO);
    }
    /* max_write 在 init_out 偏移 20（max_background/congestion 是 u16）。 */
    let mut mw = rd32(pl, 20);
    if mw == 0 {
        mw = 4096;
    }
    let cap = transport_max_io(d.kind);
    if mw > cap {
        mw = cap;
    }
    d.st.lock().max_write = mw;
    crate::klog!(
        "[fuse] init: proto {}.{} max_write={}",
        major,
        rd32(pl, 4),
        mw
    );
    Ok(())
}

/// 惰性完成 INIT。
///
/// **为什么不能只在 mount(2) 里做**：`/dev/fuse` 的守护进程是自己调
/// `mount(2)` 的，INIT 往返要等同一个线程从 `read(/dev/fuse)` 取走请求再
/// `write` 回复——在 mount 内同步等就是 100% 自死锁（单线程 libfuse 守护
/// 进程）。virtio-fs 由宿主机服务，mount 内同步做没问题。
fn ensure_init(d: &FuseData) -> Result<(), i32> {
    match d
        .init_state
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
    {
        Ok(_) => {}
        /* 别的任务正在协商，或已经协商完：用当前 max_write 先跑。 */
        Err(_) => return Ok(()),
    }
    match do_init(d) {
        Ok(()) => {
            d.init_state.store(2, Ordering::Release);
            Ok(())
        }
        Err(e) => {
            d.init_state.store(0, Ordering::Release);
            Err(e)
        }
    }
}

unsafe fn name_bytes(name: *const u8) -> Result<&'static [u8], i32> {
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
    Ok(unsafe { core::slice::from_raw_parts(name, n) })
}

fn name_body(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(prefix.len() + name.len() + 1);
    b.extend_from_slice(prefix);
    b.extend_from_slice(name);
    b.push(0);
    b
}

fn fill_attr(pl: &[u8], base: usize, req_ino: u64, out: *mut Attr) {
    let mode = rd32(pl, base + 60);
    let typ = type_of_mode(mode);
    let perm = if typ == NODE_DIR {
        0o040000u32 | (mode & 0o7777)
    } else {
        mode & 0o7777
    };
    let mut ino = rd64(pl, base);
    if ino == 0 {
        ino = req_ino;
    }
    unsafe {
        ptr::write_bytes(out, 0, 1);
        *out = Attr {
            ino,
            typ,
            mode: perm,
            size: rd64(pl, base + 8),
            nlink: rd32(pl, base + 64) as u64,
            uid: rd32(pl, base + 68),
            gid: rd32(pl, base + 72),
            rdev: rd32(pl, base + 76) as u64,
            atime_sec: rd64(pl, base + 24) as i64,
            atime_nsec: rd32(pl, base + 48) as u64,
            mtime_sec: rd64(pl, base + 32) as i64,
            mtime_nsec: rd32(pl, base + 52) as u64,
            ctime_sec: rd64(pl, base + 40) as i64,
            ctime_nsec: rd32(pl, base + 56) as u64,
        };
    }
}

fn handle_for(d: &FuseData, ino: u64, flags: u32) -> Result<u64, i32> {
    {
        let g = d.st.lock();
        for h in g.handles.iter() {
            if h.used && h.ino == ino && h.flags == flags {
                return Ok(h.fh);
            }
        }
    }
    let mut body = [0u8; 8];
    wr32(&mut body, 0, flags);
    wr32(&mut body, 4, 0);
    let (out, n) = unsafe { call(d, ino, OP_OPEN, &body, 64)? };
    let pl = &out[16..n];
    if pl.len() < 8 {
        return Err(EIO);
    }
    let fh = rd64(pl, 0);
    let mut g = d.st.lock();
    for h in g.handles.iter_mut() {
        if !h.used {
            *h = Handle { used: true, ino, fh, flags };
            break;
        }
    }
    Ok(fh)
}

fn read_entry(pl: &[u8]) -> Option<(u64, u32)> {
    if pl.len() < 128 {
        return None;
    }
    let ino = rd64(pl, 0);
    if ino == 0 {
        return None;
    }
    Some((ino, type_of_mode(rd32(pl, 100))))
}

unsafe extern "C" fn op_lookup(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let nm = match unsafe { name_bytes(name) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let body = name_body(&[], nm);
    let (out, n) = match unsafe { call(d, dir_ino, OP_LOOKUP, &body, 160) } {
        Ok(x) => x,
        Err(e) => return e,
    };
    let pl = &out[16..n];
    let (ino, typ) = match read_entry(pl) {
        Some(v) => v,
        None => return ENOENT,
    };
    remember_type(d, ino, typ);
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

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    if out.is_null() {
        return EINVAL;
    }
    let body = [0u8; 16];
    let (o, n) = match unsafe { call(d, ino, OP_GETATTR, &body, 160) } {
        Ok(x) => x,
        Err(e) => return e,
    };
    let pl = &o[16..n];
    if pl.len() < 104 {
        return EIO;
    }
    fill_attr(pl, 16, ino, out);
    let typ = unsafe { (*out).typ };
    remember_type(d, ino, typ);
    0
}

unsafe extern "C" fn op_read(
    sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    off: u64,
    len: u64,
) -> i64 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e as i64,
    };
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return EINVAL as i64;
    }
    if cached_type(d, ino) == Some(NODE_DIR) {
        return EISDIR as i64;
    }
    /* 符号链接：VFS 的 readlink 也走 op_read(off=0)。 */
    if cached_type(d, ino) == Some(NODE_SYMLINK) {
        let cap = if len > 4096 { 4096 } else { len } as usize;
        let (o, n) = match unsafe { call(d, ino, OP_READLINK, &[], 16 + cap.max(16)) } {
            Ok(x) => x,
            Err(e) => return e as i64,
        };
        let pl = &o[16..n];
        if off as usize >= pl.len() {
            return 0;
        }
        let src = &pl[off as usize..];
        let cnt = if src.len() < len as usize { src.len() } else { len as usize };
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), buf, cnt);
        }
        return cnt as i64;
    }

    let fh = match handle_for(d, ino, 0) {
        Ok(f) => f,
        Err(e) => return e as i64,
    };
    let mut done: u64 = 0;
    while done < len {
        let chunk = core::cmp::min(len - done, d.max_write() as u64);
        let mut body = [0u8; 40];
        wr64(&mut body, 0, fh);
        wr64(&mut body, 8, off + done);
        wr32(&mut body, 16, chunk as u32);
        wr32(&mut body, 20, 0); /* read_flags */
        wr64(&mut body, 24, 0); /* lock_owner */
        wr32(&mut body, 32, 0); /* flags */
        let (o, n) = match unsafe { call(d, ino, OP_READ, &body, 16 + chunk as usize) } {
            Ok(x) => x,
            Err(e) => {
                return if done > 0 { done as i64 } else { e as i64 };
            }
        };
        let pl = &o[16..n];
        if pl.is_empty() {
            break;
        }
        let cnt = core::cmp::min(pl.len() as u64, chunk);
        unsafe {
            ptr::copy_nonoverlapping(pl.as_ptr(), buf.add(done as usize), cnt as usize);
        }
        done += cnt;
        if cnt < chunk {
            break;
        }
    }
    done as i64
}

unsafe extern "C" fn op_write(
    sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    off: u64,
    len: u64,
) -> i64 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e as i64,
    };
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return EINVAL as i64;
    }
    if cached_type(d, ino) == Some(NODE_DIR) {
        return EISDIR as i64;
    }
    if cached_type(d, ino) == Some(NODE_SYMLINK) {
        return EOPNOTSUPP as i64;
    }
    let fh = match handle_for(d, ino, 2 /* O_RDWR */) {
        Ok(f) => f,
        Err(e) => return e as i64,
    };
    let mut done: u64 = 0;
    while done < len {
        let chunk = core::cmp::min(len - done, d.max_write() as u64);
        let mut body = vec![0u8; 40 + chunk as usize];
        wr64(&mut body, 0, fh);
        wr64(&mut body, 8, off + done);
        wr32(&mut body, 16, chunk as u32);
        wr32(&mut body, 20, 0); /* write_flags */
        wr64(&mut body, 24, 0); /* lock_owner */
        wr32(&mut body, 32, 0); /* flags */
        unsafe {
            ptr::copy_nonoverlapping(buf.add(done as usize), body.as_mut_ptr().add(40), chunk as usize);
        }
        let (o, n) = match unsafe { call(d, ino, OP_WRITE, &body, 32) } {
            Ok(x) => x,
            Err(e) => {
                return if done > 0 { done as i64 } else { e as i64 };
            }
        };
        let pl = &o[16..n];
        if pl.len() < 8 {
            /* write_out 是 8 字节（size@0 padding@4）。短响应不能当成 "写了 0
             * 字节"——那会让 write(2) 成功返回 0 而调用方死循环。 */
            return if done > 0 { done as i64 } else { EIO as i64 };
        }
        let wrote = (rd32(pl, 0) as u64).min(chunk);
        if wrote == 0 {
            return if done > 0 { done as i64 } else { EIO as i64 };
        }
        done += wrote;
        if wrote < chunk {
            break;
        }
    }
    done as i64
}

/// 把整个目录物化成一个 Vec（不碰共享缓存，调用方决定何时装回去）。
/// 错误必须向上传播：旧实现在 READDIR 失败时 `break` 并缓存空目录，`ls`
/// 会静默显示空目录，`rmdir` 的「目录非空」检查（VFS 用 readdir(index 0)
/// 判空）也被绕过。
unsafe fn load_dir(d: &FuseData, ino: u64) -> Result<Vec<DirEnt>, i32> {
    let mut ob = [0u8; 8];
    wr32(&mut ob, 0, 0);
    wr32(&mut ob, 4, 0);
    let (o, n) = unsafe { call(d, ino, OP_OPENDIR, &ob, 64)? };
    let pl = &o[16..n];
    if pl.len() < 8 {
        return Err(EIO);
    }
    let fh = rd64(pl, 0);

    let mut entries: Vec<DirEnt> = Vec::new();
    let mut off: u64 = 0;
    let mut chunk = d.max_write();
    if chunk > 32768 {
        chunk = 32768;
    }
    if chunk < 1024 {
        chunk = 1024;
    }
    let mut result: Result<(), i32> = Ok(());
    loop {
        let mut rb = [0u8; 40];
        wr64(&mut rb, 0, fh);
        wr64(&mut rb, 8, off);
        wr32(&mut rb, 16, chunk);
        let (o, n) = match unsafe { call(d, ino, OP_READDIR, &rb, 16 + chunk as usize) } {
            Ok(x) => x,
            Err(e) => {
                result = Err(e);
                break;
            }
        };
        let pl = &o[16..n];
        if pl.is_empty() {
            break;
        }
        let prev_off = off;
        let mut pos = 0usize;
        let mut progressed = false;
        while pos + 24 <= pl.len() {
            let dino = rd64(pl, pos);
            let doff = rd64(pl, pos + 8);
            let nl = rd32(pl, pos + 16) as usize;
            let dt = rd32(pl, pos + 20);
            if pos + 24 + nl > pl.len() {
                break;
            }
            let name = &pl[pos + 24..pos + 24 + nl];
            let is_dot = nl == 1 && name[0] == b'.';
            let is_dotdot = nl == 2 && name[0] == b'.' && name[1] == b'.';
            if nl > 0 && nl < VFS_NAME_MAX && !is_dot && !is_dotdot {
                if entries.len() >= DIR_ENTRY_MAX {
                    crate::klog!(
                        "[fuse] readdir: directory ino {} exceeds {} entries; truncated",
                        ino,
                        DIR_ENTRY_MAX
                    );
                    result = Err(-36 /* ENAMETOOLONG */);
                    break;
                }
                let mut e = DirEnt::new();
                e.ino = dino;
                e.typ = type_of_dirent(dt);
                e.nlen = nl;
                e.name[..nl].copy_from_slice(name);
                entries.push(e);
                progressed = true;
            }
            if doff != 0 {
                off = doff;
                progressed = true;
            }
            pos += (24 + nl + 7) & !7usize;
        }
        if result.is_err() || !progressed || off == prev_off {
            break;
        }
    }

    let mut xb = [0u8; 24];
    wr64(&mut xb, 0, fh);
    let _ = unsafe { call(d, ino, OP_RELEASEDIR, &xb, 32) };

    result?;
    Ok(entries)
}

/// 取目录第 `idx` 项：命中缓存直接复制（持锁时间极短），未命中先整目录
/// 重新枚举（不持锁），成功后才替换缓存。
fn dir_entry(d: &FuseData, ino: u64, idx: usize) -> Result<Option<DirEnt>, i32> {
    {
        let g = d.st.lock();
        if g.dir_loaded && g.dir_ino == ino {
            return Ok(g.dir_entries.get(idx).copied());
        }
    }
    let v = unsafe { load_dir(d, ino)? };
    let e = v.get(idx).copied();
    let mut g = d.st.lock();
    g.dir_ino = ino;
    g.dir_loaded = true;
    g.dir_entries = v;
    Ok(e)
}

unsafe extern "C" fn op_readdir(
    sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    /* 目录条目自带的 file_type 顺手记进类型缓存：否则「先 ls 再 cat」的
     * 路径上节点类型未知，op_read 会对目录/符号链接直接发 FUSE_OPEN。 */
    let e = match dir_entry(d, ino, index as usize) {
        Ok(Some(e)) => e,
        Ok(None) => return 1,
        Err(err) => return err,
    };
    remember_type(d, e.ino, e.typ);
    unsafe {
        ptr::copy_nonoverlapping(e.name.as_ptr(), name_out, e.nlen);
        *name_out.add(e.nlen) = 0;
        if !out_ino.is_null() {
            *out_ino = e.ino;
        }
        if !out_type.is_null() {
            *out_type = e.typ;
        }
    }
    0
}

unsafe extern "C" fn op_create(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    typ: u32,
    out_ino: *mut u64,
) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let nm = match unsafe { name_bytes(name) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    /* 无条件失效：旧代码把条件写反（`if !dir_loaded || dir_ino != dir_ino`），
     * 正在缓存的这个目录永远不失效，新建的文件在 `ls` 里不出现。 */
    d.invalidate_dir();
    match typ {
        NODE_DIR => {
            let mut prefix = [0u8; 8];
            wr32(&mut prefix, 0, 0o755);
            wr32(&mut prefix, 4, 0);
            let body = name_body(&prefix, nm);
            let (o, n) = match unsafe { call(d, dir_ino, OP_MKDIR, &body, 160) } {
                Ok(x) => x,
                Err(e) => return e,
            };
            let (ino, t) = match read_entry(&o[16..n]) {
                Some(v) => v,
                None => return EIO,
            };
            remember_type(d, ino, t);
            unsafe {
                if !out_ino.is_null() {
                    *out_ino = ino;
                }
            }
            0
        }
        NODE_FILE => {
            let mut prefix = [0u8; 16];
            wr32(&mut prefix, 0, 0o2 | 0o100); /* O_RDWR | O_CREAT */
            wr32(&mut prefix, 4, 0o644);
            wr32(&mut prefix, 8, 0);
            wr32(&mut prefix, 12, 0);
            let body = name_body(&prefix, nm);
            let (o, n) = match unsafe { call(d, dir_ino, OP_CREATE, &body, 192) } {
                Ok(x) => x,
                Err(e) => return e,
            };
            let pl = &o[16..n];
            let (ino, t) = match read_entry(pl) {
                Some(v) => v,
                None => return EIO,
            };
            if pl.len() >= 136 {
                let fh = rd64(pl, 128);
                let mut g = d.st.lock();
                for h in g.handles.iter_mut() {
                    if !h.used {
                        *h = Handle { used: true, ino, fh, flags: 2 };
                        break;
                    }
                }
            }
            remember_type(d, ino, t);
            unsafe {
                if !out_ino.is_null() {
                    *out_ino = ino;
                }
            }
            0
        }
        _ => EOPNOTSUPP,
    }
}

unsafe extern "C" fn op_unlink(sb: *mut Superblock, dir_ino: u64, name: *const u8) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let nm = match unsafe { name_bytes(name) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    /* VFS 的 unlink/rmdir 共用本回调，且不告诉后端目标类型：先 LOOKUP 判定。 */
    let body = name_body(&[], nm);
    let is_dir = match unsafe { call(d, dir_ino, OP_LOOKUP, &body, 160) } {
        Ok((o, n)) => match read_entry(&o[16..n]) {
            Some((_, t)) => t == NODE_DIR,
            None => return ENOENT,
        },
        Err(e) => return e,
    };
    let op = if is_dir { OP_RMDIR } else { OP_UNLINK };
    match unsafe { call(d, dir_ino, op, &body, 32) } {
        Ok(_) => {
            d.invalidate_dir();
            0
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn op_link(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    src_ino: u64,
) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let nm = match unsafe { name_bytes(name) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut prefix = [0u8; 8];
    wr64(&mut prefix, 0, src_ino);
    let body = name_body(&prefix, nm);
    match unsafe { call(d, dir_ino, OP_LINK, &body, 160) } {
        Ok((o, n)) => match read_entry(&o[16..n]) {
            Some((ino, t)) => {
                remember_type(d, ino, t);
                d.invalidate_dir();
                0
            }
            None => EIO,
        },
        Err(e) => e,
    }
}

unsafe extern "C" fn op_rename(
    sb: *mut Superblock,
    olddir_ino: u64,
    oldname: *const u8,
    newdir_ino: u64,
    newname: *const u8,
    flags: u32,
) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let old = match unsafe { name_bytes(oldname) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let new = match unsafe { name_bytes(newname) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let noreplace = flags & 1 != 0; /* WENKERNEL_RENAME_NOREPLACE */
    let mut body = Vec::with_capacity(16 + old.len() + new.len() + 2);
    body.resize(if noreplace { 16 } else { 8 }, 0);
    wr64(&mut body, 0, newdir_ino);
    if noreplace {
        wr32(&mut body, 8, 1); /* RENAME_NOREPLACE */
        wr32(&mut body, 12, 0);
    }
    body.extend_from_slice(old);
    body.push(0);
    body.extend_from_slice(new);
    body.push(0);
    let op = if noreplace { OP_RENAME2 } else { OP_RENAME };
    match unsafe { call(d, olddir_ino, op, &body, 32) } {
        Ok(_) => {
            d.invalidate_dir();
            0
        }
        Err(e) => {
            /* 守护进程不认 RENAME2 时退化为「先查目标 + 普通 RENAME」。 */
            if noreplace && e == ENOSYS {
                let probe = name_body(&[], new);
                if let Ok((o, n)) = unsafe { call(d, newdir_ino, OP_LOOKUP, &probe, 160) } {
                    if read_entry(&o[16..n]).is_some() {
                        return -17; /* EEXIST */
                    }
                }
                let mut body2 = Vec::with_capacity(8 + old.len() + new.len() + 2);
                body2.resize(8, 0);
                wr64(&mut body2, 0, newdir_ino);
                body2.extend_from_slice(old);
                body2.push(0);
                body2.extend_from_slice(new);
                body2.push(0);
                match unsafe { call(d, olddir_ino, OP_RENAME, &body2, 32) } {
                    Ok(_) => {
                        d.invalidate_dir();
                        0
                    }
                    Err(e2) => e2,
                }
            } else {
                e
            }
        }
    }
}

unsafe extern "C" fn op_setattr(
    sb: *mut Superblock,
    ino: u64,
    req: *const Setattr,
) -> i32 {
    let d = match data_for(sb) {
        Ok(d) => d,
        Err(e) => return e,
    };
    if req.is_null() {
        return EINVAL;
    }
    let r = unsafe { &*req };
    let mut body = [0u8; 88];
    let mut valid = 0u32;
    if r.valid & 0x01 != 0 {
        valid |= FATTR_MODE;
        wr32(&mut body, 68, r.mode & 0o7777);
    }
    if r.valid & 0x02 != 0 {
        valid |= FATTR_UID;
        wr32(&mut body, 76, r.uid);
    }
    if r.valid & 0x04 != 0 {
        valid |= FATTR_GID;
        wr32(&mut body, 80, r.gid);
    }
    if r.valid & 0x08 != 0 {
        valid |= FATTR_SIZE;
        wr64(&mut body, 16, r.size);
    }
    if r.valid & 0x10 != 0 {
        valid |= FATTR_ATIME;
        wr64(&mut body, 32, r.atime_sec as u64);
        wr32(&mut body, 56, r.atime_nsec as u32);
    }
    if r.valid & 0x20 != 0 {
        valid |= FATTR_MTIME;
        wr64(&mut body, 40, r.mtime_sec as u64);
        wr32(&mut body, 60, r.mtime_nsec as u32);
    }
    wr32(&mut body, 0, valid);
    match unsafe { call(d, ino, OP_SETATTR, &body, 128) } {
        Ok(_) => 0,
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
    link: Some(op_link),
    rename: op_rename,
    setattr: Some(op_setattr),
    /* M13：FUSE 扩展属性未接线（协议面留待后续）。 */
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

unsafe fn mount_common(kind: u32, xport: *mut c_void, path: *const u8, rootmode: u32) -> i32 {
    if xport.is_null() || path.is_null() {
        return EINVAL;
    }
    let d = Box::new(FuseData::new(kind, xport));
    /* virtio-fs 由宿主机服务，mount 内同步协商没问题；`/dev/fuse` 的守护进程
     * 是自己调 mount(2) 的，这里做 INIT 往返会与它的 read/write 循环互相等待
     * ——留给第一个 VFS 操作（`data_for`）惰性完成。 */
    if kind != KIND_DEV {
        if let Err(e) = ensure_init(&d) {
            return e;
        }
        /* 根节点用 GETATTR 探一次：既验证对端可用，也让类型缓存有根。 */
        let body = [0u8; 16];
        match unsafe { call(&d, FUSE_ROOT_ID, OP_GETATTR, &body, 160) } {
            Ok((o, n)) => {
                if n < 16 + 104 {
                    return EIO;
                }
                let mut a: Attr = unsafe { core::mem::zeroed() };
                fill_attr(&o[16..n], 16, FUSE_ROOT_ID, &mut a);
                /* 根必须是目录：挂在普通文件上的挂载点在这里就该失败。 */
                if a.typ != NODE_DIR {
                    crate::klog!("[fuse] mount refused: root is not a directory (type {})", a.typ);
                    return -20 /* ENOTDIR */;
                }
                if rootmode != 0 {
                    a.mode = (a.mode & !0o7777) | (rootmode & 0o7777);
                }
                remember_type(&d, FUSE_ROOT_ID, a.typ);
            }
            Err(e) => return e,
        }
    }
    /* 先挂成功再泄漏 Box：旧实现先 Box::leak 再 mount，挂失败就同时泄漏
     * FuseData（含目录缓存与句柄表）和 Superblock。 */
    let raw = &*d as *const FuseData as *mut c_void;
    let mut sb = Box::new(Superblock {
        magic: FUSE_MAGIC,
        fs_data: raw,
        ops: &OPS,
        root_ino: FUSE_ROOT_ID,
    });
    let rc = unsafe { wenkernel_vfs_mount(path, &mut *sb as *mut Superblock as *mut c_void) };
    if rc != 0 {
        return rc;
    }
    if kind == KIND_DEV {
        unsafe { wenkernel_fuse_dev_mark_mounted(xport) };
    }
    let _ = Box::leak(sb);
    let _ = Box::leak(d);
    0
}

/// C ABI：把 virtio-fs 设备挂到 `path`。返回 0 或负 errno。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fuse_mount_virtio(
    xport: *mut c_void,
    path: *const u8,
    rootmode: u32,
) -> i32 {
    unsafe { mount_common(KIND_VIRTIO, xport, path, rootmode) }
}

/// C ABI：把 `/dev/fuse` 连接挂到 `path`。返回 0 或负 errno。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fuse_mount_dev(
    xport: *mut c_void,
    path: *const u8,
    rootmode: u32,
) -> i32 {
    unsafe { mount_common(KIND_DEV, xport, path, rootmode) }
}

/// C ABI：`mount(2)` 的 fuse 分支——fd 必须是已打开的 `/dev/fuse`。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fuse_mount_dev_fd(fd: i32, path: *const u8, rootmode: u32) -> i32 {
    let token = unsafe { wenkernel_vfs_fuse_token(fd as i64) };
    if token == 0 {
        return EINVAL;
    }
    let xport = unsafe { wenkernel_fuse_dev_xport(token) };
    if xport.is_null() {
        return EINVAL;
    }
    unsafe { mount_common(KIND_DEV, xport, path, rootmode) }
}

/// C ABI：`umount(2)` 时释放 FUSE 超级块与后端状态。
///
/// 调用方（`kernel/fs/vfs.cpp::vfs_umount`）保证：挂载表条目已摘除、已经没有
/// 打开的文件描述落在该超级块上（VFS 的 EBUSY 检查负责）。不释放就会每次
/// 重挂载漏掉一份 FuseData（目录缓存 Vec + 句柄表）和一个 Superblock。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fuse_umount(sb: *mut c_void) -> i32 {
    if sb.is_null() {
        return EINVAL;
    }
    let sbp = sb as *mut Superblock;
    unsafe {
        let d = (*sbp).fs_data as *mut FuseData;
        if !d.is_null() {
            let data = &*d;
            if data.kind == KIND_VIRTIO {
                /* 宿主机服务总会应答：同步发 DESTROY 让 virtiofsd 释放
                 * 它这边的 inode/fh 引用（它没有 /dev/fuse 连接可关）。 */
                let _ = call(data, FUSE_ROOT_ID, OP_DESTROY, &[0u8; 0], 64);
            } else {
                /* 守护进程有自己的 fd 生命周期：只交还槽位，不发请求
                 * （它可能已经退出，等了会永久阻塞）。 */
                wenkernel_fuse_dev_forget(data.xport);
            }
            drop(Box::from_raw(d));
        }
        drop(Box::from_raw(sbp));
    }
    0
}

/// 自测辅助：确认 FUSE 模块在启动链里（无设备时由驱动层打 SKIP）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_fuse_selftest() -> bool {
    unsafe { serial_puts_line(b"[fuse] protocol module ready\0".as_ptr()) };
    true
}
