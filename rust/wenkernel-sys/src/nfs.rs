// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::cmp::min;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU8, Ordering};

use crate::fsabi::{
    Attr, InodeOps, Setattr, Superblock, ATTR_ATIME, ATTR_GID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE,
    ATTR_UID, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE, NODE_SOCKET, NODE_SYMLINK,
};

unsafe extern "C" {
    /* net/socket.h：IPv4 地址一律 host 字节序（127.0.0.1 == 0x7F000001）。 */
    fn wenkernel_net_socket(domain: i64, kind: i64, protocol: i64) -> i64;
    fn wenkernel_net_close(id: i64) -> i64;
    fn wenkernel_net_sendto(
        id: i64,
        address: u32,
        port: u16,
        data: *const u8,
        len: u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_recvfrom(
        id: i64,
        address: *mut u32,
        port: *mut u16,
        buffer: *mut u8,
        cap: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_poll_once();

    /* kernel/fs 的 VFS 桥（与 ninep.rs 用的是同一组）。 */
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_vfs_umount(path: *const u8) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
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

/// sb magic：'N''F''S' + v3。
const NFS_MAGIC: u64 = 0x4E46_5300_0000_0003;

const KAF_INET: i64 = 2;
const KSOCK_DGRAM: i64 = 2;
const IPPROTO_UDP: u32 = 17;

/// 请求上限：不做 RPC 分片，整条报文必须塞进一个以太网 UDP 帧。
const RPC_REQ_MAX: usize = 1400;
/// 应答缓冲：最大 UDP 载荷；解析侧再做逐字段边界检查。
const RPC_RESP_MAX: usize = 8192;
/// 单次尝试里两次重传之间轮询协议栈的次数（时间基由 C 侧 poll 决定）。
const POLLS_PER_ATTEMPT: u32 = 200_000;
/// 重传次数（首发之后再发几次）。
const RETRANSMITS: u32 = 3;
/// 自测里探路用的短预算：连不上时不要把启动日志拖太久。
const PROBE_POLLS: u32 = 40_000;
const PROBE_RETRANSMITS: u32 = 0;

const RPC_CALL: u32 = 0;
const RPC_REPLY: u32 = 1;
const RPC_VERSION: u32 = 2;
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;
const AUTH_NULL: u32 = 0;
const AUTH_UNIX: u32 = 1;
const ACCEPT_PROG_UNAVAIL: u32 = 1;
const ACCEPT_PROG_MISMATCH: u32 = 2;
const ACCEPT_PROC_UNAVAIL: u32 = 3;

const PMAP_PROG: u32 = 100_000;
const PMAP_VERS: u32 = 2;
const PMAP_GETPORT: u32 = 3;
const PMAP_PORT: u16 = 111;

const NFS_PROG: u32 = 100_003;
const NFS_VERS: u32 = 3;
const NFS_PORT_DEFAULT: u16 = 2049;

const MOUNT_PROG: u32 = 100_005;
const MOUNT_VERS: u32 = 3;
const MOUNT_MNT: u32 = 1;
const MOUNT_PORT_DEFAULT: u16 = 635;

/* 过程号（RFC 1813 §3.3）。 */
const NFSPROC3_NULL: u32 = 0;
const NFSPROC3_GETATTR: u32 = 1;
const NFSPROC3_SETATTR: u32 = 2;
const NFSPROC3_LOOKUP: u32 = 3;
const NFSPROC3_ACCESS: u32 = 4;
const NFSPROC3_READLINK: u32 = 5;
const NFSPROC3_READ: u32 = 6;
const NFSPROC3_WRITE: u32 = 7;
const NFSPROC3_CREATE: u32 = 8;
const NFSPROC3_MKDIR: u32 = 9;
const NFSPROC3_REMOVE: u32 = 12;
const NFSPROC3_RMDIR: u32 = 13;
const NFSPROC3_RENAME: u32 = 14;
const NFSPROC3_READDIRPLUS: u32 = 17;
const NFSPROC3_FSSTAT: u32 = 18;
const NFSPROC3_FSINFO: u32 = 19;
const NFSPROC3_PATHCONF: u32 = 20;
const NFSPROC3_COMMIT: u32 = 21;

/* ftype3（RFC 1813 §2.4）。 */
const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
const NF3BLK: u32 = 3;
const NF3CHR: u32 = 4;
const NF3LNK: u32 = 5;
const NF3SOCK: u32 = 6;
const NF3FIFO: u32 = 7;

/* stable_how3 */
const UNSTABLE: u32 = 0;
const DATA_SYNC: u32 = 1;
const FILE_SYNC: u32 = 2;

/* createmode3 */
const CREATE_UNCHECKED: u32 = 0;

/* time_how4 */
const SET_TO_DONT_CHANGE: u32 = 0;
const SET_TO_CLIENT_TIME: u32 = 2;

/* 访问位（ACCESS3args.access） */
const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;

/* 错误码（与 VFS 一致的负 errno）。 */
const EPERM: i32 = -1;
const ENOENT: i32 = -2;
const EIO: i32 = -5;
const EAGAIN: i32 = -11;
const EACCES: i32 = -13;
const EEXIST: i32 = -17;
const EXDEV: i32 = -18;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EFBIG: i32 = -27;
const ENOSPC: i32 = -28;
const EROFS: i32 = -30;
const ENAMETOOLONG: i32 = -36;
const ENOTEMPTY: i32 = -39;
const EOPNOTSUPP: i32 = -95;
const ETIMEDOUT: i32 = -110;
/// 重挂门禁用的正值常量（调用点写 `-EBUSY`），与 VFS 的 errno 数值一致。
const EBUSY: i32 = 16;

/// VFS 名字缓冲（含结尾 NUL，与 C++ 侧 `WENKERNEL_NAME_MAX` 一致）。
const VFS_NAME_MAX: usize = 256;
/// `.` / `..` 由 VFS 合成，后端不得返回。
const NAME_DOT: &[u8] = b".";
const NAME_DOTDOT: &[u8] = b"..";
/// 单次 READ 载荷上限：应答 = RPC 头(24) + status(4) + post_op_attr(88) +
/// count/eof/opaque 头(12)，留足余量后 1200 仍远小于一个 UDP 帧。
const READ_CHUNK_MAX: u32 = 1200;
/// 单次 WRITE 载荷上限（任务书要求 ≤1024）。
const WRITE_CHUNK_MAX: u32 = 1024;
/// 一次 read/write 循环最多搬这么多字节就先返回短计数，避免长占 CPU。
const IO_SPAN_LIMIT: u64 = 64 * 1024;
/// 单次 READDIRPLUS 的 dircount / maxcount（应答必须放得进一个 UDP 帧）。
const DIRCOUNT: u32 = 512;
const MAXCOUNT: u32 = 1024;
/// 单个目录缓存条目上限。
const DIR_ENTRIES_MAX: usize = 4096;
/// 全部目录缓存条目总量上限（超出丢别的目录）。
const DIR_TOTAL_MAX: usize = 8192;
/// 单条 READDIRPLUS 应答里最多解析这么多项（防服务端抽风）。
const DIR_PAGE_MAX: usize = 1024;
/// 服务器 = 空串时的缺省地址（127.0.0.1）。
const DEFAULT_SERVER: u32 = 0x7F00_0001;

const FNV_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

/* ---------------- XDR 编解码 ---------------- */

/// 追加一个 u32（大端：XDR 与 9P 相反）。
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_be_bytes());
}

/// 定长/变长字节串的正文 + 4 字节补齐。调用点保证此前总长 4 对齐。
fn put_bytes(b: &mut Vec<u8>, v: &[u8]) {
    b.extend_from_slice(v);
    while (b.len() & 3) != 0 {
        b.push(0);
    }
}

/// XDR 变长 opaque/string：长度前缀 + 正文 + 补齐。
fn put_opaque(b: &mut Vec<u8>, v: &[u8]) {
    put_u32(b, v.len() as u32);
    put_bytes(b, v);
}

/// XDR 只读游标。所有读取都做边界检查，越界返回 `-EIO` 并打日志。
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

    fn rest(&self) -> &'a [u8] {
        &self.b[self.pos..]
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        if n > self.left() {
            crate::klog!("[nfs] short reply at {}: want {} have {}", self.pos, n, self.left());
            return Err(EIO);
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, i32> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64, i32> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }

    fn boolean(&mut self) -> Result<bool, i32> {
        Ok(self.u32()? != 0)
    }

    /// 读到下一个 4 字节边界。
    fn align(&mut self) -> Result<(), i32> {
        let pad = (4 - (self.pos & 3)) & 3;
        self.take(pad)?;
        Ok(())
    }

    /// 变长 opaque：**按报文里给的长度跳过**，不假设任何长度。
    fn opaque(&mut self) -> Result<&'a [u8], i32> {
        let n = self.u32()? as usize;
        if n > self.left() {
            crate::klog!("[nfs] opaque len {} > remaining {}", n, self.left());
            return Err(EIO);
        }
        let s = self.take(n)?;
        self.align()?;
        Ok(s)
    }
}

/* ---------------- Sun RPC 传输 ---------------- */

static NEXT_XID: AtomicU32 = AtomicU32::new(0x4E53_0001);

fn next_xid() -> u32 {
    NEXT_XID.fetch_add(1, Ordering::Relaxed)
}

/// 拼一条完整的 RPC CALL（含 AUTH_UNIX 凭据与 AUTH_NULL 校验器）。
fn build_call(xid: u32, prog: u32, vers: u32, proc: u32, args: &[u8]) -> Vec<u8> {
    let mut m: Vec<u8> = Vec::with_capacity(96 + args.len());
    put_u32(&mut m, xid);
    put_u32(&mut m, RPC_CALL);
    put_u32(&mut m, RPC_VERSION);
    put_u32(&mut m, prog);
    put_u32(&mut m, vers);
    put_u32(&mut m, proc);

    /* 凭据：AUTH_UNIX { stamp, machine, uid, gid, gids } */
    put_u32(&mut m, AUTH_UNIX);
    let len_at = m.len();
    put_u32(&mut m, 0);
    let body_at = m.len();
    put_u32(&mut m, 0x5745_4E4F); // stamp: 'W','E','N','O'
    put_opaque(&mut m, b"wenkernel");
    put_u32(&mut m, 0); // uid：内核态统一 root
    put_u32(&mut m, 0); // gid
    put_u32(&mut m, 0); // gids 个数
    let body_len = (m.len() - body_at) as u32;
    m[len_at..len_at + 4].copy_from_slice(&body_len.to_be_bytes());

    /* 校验器：AUTH_NULL，body 空。 */
    put_u32(&mut m, AUTH_NULL);
    put_u32(&mut m, 0);

    m.extend_from_slice(args);
    m
}

/// 一次 UDP 请求-应答。成功时 `out` 是整条应答报文（含 RPC 头）。
///
/// 超时策略：`spins` 次 `wenkernel_net_poll_once()` 换一次重传，总共
/// `attempts + 1` 次发送，全部落空返回 `-ETIMEDOUT`。
fn udp_exchange(
    server: u32,
    port: u16,
    req: &[u8],
    out: &mut Vec<u8>,
    attempts: u32,
    spins: u32,
) -> Result<(), i32> {
    let id = unsafe { wenkernel_net_socket(KAF_INET, KSOCK_DGRAM, 0) };
    if id < 0 {
        crate::klog!("[nfs] socket() failed {}", id);
        return Err(id as i32);
    }
    /* 8 KiB 缓冲放堆上：内核任务栈只有 16 KiB。 */
    let mut rx = vec![0u8; RPC_RESP_MAX];
    let mut got = false;
    let mut last_err: i32 = 0;
    for _try in 0..=attempts {
        let rc = unsafe {
            wenkernel_net_sendto(id, server, port, req.as_ptr(), req.len() as u32, 0)
        };
        if rc < 0 {
            crate::klog!("[nfs] sendto {}:{} failed {}", server, port, rc);
            last_err = rc as i32;
            break;
        }
        let mut left = spins;
        loop {
            let mut from_ip: u32 = 0;
            let mut from_port: u16 = 0;
            let mut len: u32 = 0;
            let r = unsafe {
                wenkernel_net_recvfrom(
                    id,
                    &mut from_ip,
                    &mut from_port,
                    rx.as_mut_ptr(),
                    RPC_RESP_MAX as u32,
                    &mut len,
                    0,
                )
            };
            if r == 0 {
                if from_ip == server {
                    let n = min(len as usize, RPC_RESP_MAX);
                    out.clear();
                    out.extend_from_slice(&rx[..n]);
                    got = true;
                } else {
                    /* 不是我们要的对端（同 socket 上不该有别家，防御性丢弃）。 */
                    crate::klog!("[nfs] stray datagram from {:#x}", from_ip);
                }
                break;
            }
            if r != EAGAIN as i64 {
                crate::klog!("[nfs] recvfrom failed {}", r);
                last_err = r as i32;
                break;
            }
            if left == 0 {
                break; /* 本尝试额度用完 → 重传 */
            }
            left -= 1;
            unsafe { wenkernel_net_poll_once() };
        }
        if got || last_err != 0 {
            break;
        }
    }
    unsafe { wenkernel_net_close(id) };
    if got {
        Ok(())
    } else if last_err != 0 {
        Err(last_err)
    } else {
        crate::klog!("[nfs] rpc timeout {}:{} after {} sends", server, port, attempts + 1);
        Err(ETIMEDOUT)
    }
}

/// 解析 RPC 应答头，返回载荷起点偏移（调用方随后 `drain` 掉头）。
fn parse_reply(xid: u32, buf: &[u8]) -> Result<usize, i32> {
    let mut rd = Rd::new(buf);
    let got = rd.u32()?;
    if got != xid {
        crate::klog!("[nfs] xid mismatch {:#x} != {:#x}", got, xid);
        return Err(EIO);
    }
    let mt = rd.u32()?;
    if mt != RPC_REPLY {
        crate::klog!("[nfs] unexpected msg_type {}", mt);
        return Err(EIO);
    }
    let stat = rd.u32()?;
    if stat == MSG_DENIED {
        let reject = rd.u32()?;
        if reject == 0 {
            /* AUTH_ERROR：跟着一个 auth_stat，读掉即可。 */
            let _ = rd.u32()?;
            crate::klog!("[nfs] rpc auth error");
            return Err(EACCES);
        }
        let _ = rd.u32()?; /* rpcvers 不匹配时是两半个 u32，读一个即可 */
        crate::klog!("[nfs] rpc call rejected");
        return Err(EPERM);
    }
    if stat != MSG_ACCEPTED {
        crate::klog!("[nfs] rpc reply_stat {}", stat);
        return Err(EIO);
    }
    /* 校验器：flavor + 变长 body（通常是 AUTH_NULL 的 0 字节）。 */
    let _ = rd.u32()?;
    let _ = rd.opaque()?;
    let accept = rd.u32()?;
    if accept != 0 {
        /* 各种非 OK 的 accept_stat 带不同附加字段，只跳过不深解。 */
        match accept {
            ACCEPT_PROG_MISMATCH => {
                let _ = rd.u32()?; /* low  */
                let _ = rd.u32()?; /* high */
            }
            ACCEPT_PROG_UNAVAIL | ACCEPT_PROC_UNAVAIL => {}
            _ => {}
        }
        crate::klog!("[nfs] rpc accept_stat {}", accept);
        return Err(if accept == ACCEPT_PROG_UNAVAIL || accept == ACCEPT_PROC_UNAVAIL {
            EOPNOTSUPP
        } else {
            EIO
        });
    }
    Ok(rd.pos)
}

/// 发一条 RPC 到指定端口。成功时 `resp` 里只剩载荷（RPC 头已剥掉）。
fn rpc_call_port(
    server: u32,
    port: u16,
    prog: u32,
    vers: u32,
    proc: u32,
    args: &[u8],
    resp: &mut Vec<u8>,
    attempts: u32,
    spins: u32,
) -> Result<(), i32> {
    let xid = next_xid();
    let req = build_call(xid, prog, vers, proc, args);
    if req.len() >= RPC_REQ_MAX {
        crate::klog!("[nfs] request too large ({})", req.len());
        return Err(EINVAL);
    }
    resp.clear();
    udp_exchange(server, port, &req, resp, attempts, spins)?;
    let hdr = parse_reply(xid, resp)?;
    resp.drain(..hdr);
    Ok(())
}

/// Portmapper GETPORT：查 `prog`/`vers` 在 UDP 上的端口，0 视为失败。
fn pmap_getport(server: u32, prog: u32, vers: u32, attempts: u32, spins: u32) -> Result<u16, i32> {
    let mut args: Vec<u8> = Vec::with_capacity(16);
    put_u32(&mut args, prog);
    put_u32(&mut args, vers);
    put_u32(&mut args, IPPROTO_UDP);
    put_u32(&mut args, 0);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call_port(
        server,
        PMAP_PORT,
        PMAP_PROG,
        PMAP_VERS,
        PMAP_GETPORT,
        &args,
        &mut resp,
        attempts,
        spins,
    )?;
    let mut rd = Rd::new(&resp);
    let port = rd.u32()?;
    if port == 0 || port > 0xFFFF {
        return Err(EIO);
    }
    Ok(port as u16)
}

/* ---------------- 状态码 / 属性 ---------------- */

/// NFS status3 → 负 errno。
fn nfs_status(st: u32) -> i32 {
    match st {
        0 => 0,
        1 => EPERM,            // PERM
        2 => ENOENT,           // NOENT
        5 => EIO,              // IO
        6 => EIO,              // NXIO
        13 => EACCES,          // ACCES
        17 => EEXIST,          // EXIST
        18 => EXDEV,           // XDEV
        19 => EIO,             // NODEV
        20 => ENOTDIR,         // NOTDIR
        21 => EISDIR,          // ISDIR
        22 => EINVAL,          // INVAL
        27 => EFBIG,           // FBIG
        28 => ENOSPC,          // NOSPC
        30 => EROFS,           // ROFS
        31 => EIO,             // MLINK
        63 => ENAMETOOLONG,    // NAMETOOLONG
        66 => ENOTEMPTY,       // NOTEMPTY
        69 => ENOSPC,          // DQUOT
        70 => EIO,             // STALE（VFS 无 ESTALE 语义）
        71 => EIO,             // REMOTE
        10001 => EIO,          // BADHANDLE
        10002 => EIO,          // NOT_SYNC
        10003 => EINVAL,       // BAD_COOKIE（调用方据此重启目录枚举）
        10004 => EOPNOTSUPP,   // NOTSUPP
        10005 => EINVAL,       // TOOSMALL
        10006 => EIO,          // SERVERFAULT
        10007 => EIO,          // BADTYPE
        10008 => ETIMEDOUT,    // JUKEBOX
        _ => {
            crate::klog!("[nfs] unexpected nfs status {}", st);
            EIO
        }
    }
}

#[derive(Clone, Copy, Default)]
struct NfTime {
    sec: u32,
    nsec: u32,
}

/// `fattr3` 的镜像（84 字节线上布局）。
struct Fattr {
    typ: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    used: u64,
    spec_major: u32,
    spec_minor: u32,
    fsid: u64,
    fileid: u64,
    atime: NfTime,
    mtime: NfTime,
    ctime: NfTime,
}

fn nfstime(rd: &mut Rd<'_>) -> Result<NfTime, i32> {
    let sec = rd.u32()?;
    let nsec = rd.u32()?;
    Ok(NfTime { sec, nsec })
}

/// 解析 `fattr3`：type, mode, nlink, uid, gid, size, used, rdev{lo,hi},
/// fsid, fileid, atime, mtime, ctime——共 84 字节。
fn fattr3(rd: &mut Rd<'_>) -> Result<Fattr, i32> {
    let typ = rd.u32()?;
    let mode = rd.u32()?;
    let nlink = rd.u32()?;
    let uid = rd.u32()?;
    let gid = rd.u32()?;
    let size = rd.u64()?;
    let used = rd.u64()?;
    let spec_major = rd.u32()?;
    let spec_minor = rd.u32()?;
    let fsid = rd.u64()?;
    let fileid = rd.u64()?;
    let atime = nfstime(rd)?;
    let mtime = nfstime(rd)?;
    let ctime = nfstime(rd)?;
    Ok(Fattr {
        typ,
        mode,
        nlink,
        uid,
        gid,
        size,
        used,
        spec_major,
        spec_minor,
        fsid,
        fileid,
        atime,
        mtime,
        ctime,
    })
}

/// `post_op_attr`：先一个 bool，true 时跟 84 字节 `fattr3`。
fn post_op_attr(rd: &mut Rd<'_>) -> Result<Option<Fattr>, i32> {
    if !rd.boolean()? {
        return Ok(None);
    }
    Ok(Some(fattr3(rd)?))
}

/// `post_op_fh3`：先一个 bool，true 时跟变长句柄。
fn post_op_fh(rd: &mut Rd<'_>) -> Result<Option<Vec<u8>>, i32> {
    if !rd.boolean()? {
        return Ok(None);
    }
    Ok(Some(rd.opaque()?.to_vec()))
}

/// `wcc_data` = 弱缓存一致性数据；后端不用，整段跳过（长度由报文给出）。
fn skip_wcc(rd: &mut Rd<'_>) -> Result<(), i32> {
    if rd.boolean()? {
        /* wcc_attr: size(8) + mtime(8) + ctime(8) */
        let _ = rd.u64()?;
        let _ = nfstime(rd)?;
        let _ = nfstime(rd)?;
    }
    let _ = post_op_attr(rd)?;
    Ok(())
}

fn node_of_ftype(ft: u32) -> u32 {
    match ft {
        NF3DIR => NODE_DIR,
        NF3BLK => NODE_BLOCKDEV,
        NF3CHR => NODE_CHARDEV,
        NF3LNK => NODE_SYMLINK,
        NF3SOCK => NODE_SOCKET,
        NF3REG | NF3FIFO => NODE_FILE, /* VFS 无 FIFO 类型 */
        _ => {
            crate::klog!("[nfs] unknown ftype {}", ft);
            NODE_FILE
        }
    }
}

/// 把 `fattr3` 填进 VFS 的 96 字节 `Attr`（先整体清零，再逐字段写）。
unsafe fn fill_attr(out: *mut Attr, ino: u64, f: &Fattr) {
    ptr::write_bytes(out, 0, 1);
    let a = &mut *out;
    a.ino = ino;
    a.typ = node_of_ftype(f.typ);
    a.mode = f.mode & 0o7777;
    a.size = f.size;
    /* NFS 的 nlink 对目录是 2+子目录数，与本地语义一致，直接用。 */
    a.nlink = if f.nlink == 0 { 1 } else { f.nlink as u64 };
    a.uid = f.uid;
    a.gid = f.gid;
    /* specdata3 = {major, minor}；VFS 惯例是 (major << 8) | minor。 */
    a.rdev = (((f.spec_major as u64) & 0xFF) << 8) | ((f.spec_minor as u64) & 0xFF);
    a.atime_sec = f.atime.sec as i64;
    a.atime_nsec = f.atime.nsec as u64;
    a.mtime_sec = f.mtime.sec as i64;
    a.mtime_nsec = f.mtime.nsec as u64;
    a.ctime_sec = f.ctime.sec as i64;
    a.ctime_nsec = f.ctime.nsec as u64;
}

/* ---------------- sb 私有数据 ---------------- */

#[derive(Clone)]
struct RawEntry {
    name: Vec<u8>,
    typ: u32,
    cookie: u64,
    fh: Option<Vec<u8>>,
}

struct DirEntry {
    ino: u64,
    name: Vec<u8>,
    typ: u32,
}

struct DirPage {
    entries: Vec<RawEntry>,
    next_cookie: u64,
    eof: bool,
    verf: [u8; 8],
}

struct NfsData {
    server: u32,
    nfs_port: Cell<u16>,
    /// ino → 文件句柄（含根，根固定 ino = 1）。
    fh_map: RefCell<BTreeMap<u64, Vec<u8>>>,
    /// ino → NODE_* 类型缓存（read/write/setattr 用来决定要不要走特殊路径）。
    types: RefCell<BTreeMap<u64, u32>>,
    /// ino → (父 ino, 名字)：READDIRPLUS 没给句柄时靠它惰性 LOOKUP。
    hints: RefCell<BTreeMap<u64, (u64, Vec<u8>)>>,
    /// 目录 ino → 已枚举的目录项。
    dirs: RefCell<BTreeMap<u64, Vec<DirEntry>>>,
    read_max: Cell<u32>,
    write_max: Cell<u32>,
    /// 服务器没做 FILE_SYNC 的 ino（卸载前统一 COMMIT）。
    dirty: RefCell<Vec<u64>>,
    warned_long_name: Cell<bool>,
    warned_big_dir: Cell<bool>,
}

impl NfsData {
    fn new(server: u32, nfs_port: u16) -> NfsData {
        NfsData {
            server,
            nfs_port: Cell::new(nfs_port),
            fh_map: RefCell::new(BTreeMap::new()),
            types: RefCell::new(BTreeMap::new()),
            hints: RefCell::new(BTreeMap::new()),
            dirs: RefCell::new(BTreeMap::new()),
            read_max: Cell::new(READ_CHUNK_MAX),
            write_max: Cell::new(WRITE_CHUNK_MAX),
            dirty: RefCell::new(Vec::new()),
            warned_long_name: Cell::new(false),
            warned_big_dir: Cell::new(false),
        }
    }
}

fn data_of(sb: *mut Superblock) -> Option<&'static NfsData> {
    if sb.is_null() {
        return None;
    }
    let p = unsafe { (*sb).fs_data as *mut NfsData };
    if p.is_null() {
        None
    } else {
        Some(unsafe { &*p })
    }
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h = FNV_BASIS;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// 句柄 → ino。避开 0 与 1（1 留给根，0 常被当作"无效"）。
fn ino_of(fh: &[u8]) -> u64 {
    let h = fnv1a(fh);
    if h < 2 {
        h + 2
    } else {
        h
    }
}

/// 还没拿到句柄的目录项用的确定 ino：(父 ino, 名字) 的哈希。
fn hinted_ino(parent: u64, name: &[u8]) -> u64 {
    let mut h = FNV_BASIS;
    for b in parent.to_le_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    for &b in name {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    if h < 2 {
        h + 2
    } else {
        h
    }
}

/// 登记句柄 → ino。哈希撞车时保留先到者并打日志（64 位空间下几乎不可能）。
fn remember_fh(d: &NfsData, fh: &[u8]) -> u64 {
    let ino = ino_of(fh);
    let mut m = d.fh_map.borrow_mut();
    match m.get(&ino) {
        Some(old) if old.as_slice() != fh => {
            crate::klog!("[nfs] fhandle hash collision at ino {}", ino);
        }
        _ => {
            m.insert(ino, fh.to_vec());
        }
    }
    ino
}

fn remember_type(d: &NfsData, ino: u64, typ: u32) {
    d.types.borrow_mut().insert(ino, typ);
}

/// ino → 句柄：先查表，再试名字提示（补一次 LOOKUP），都没有就是 `-ENOENT`。
fn fh_for(d: &NfsData, ino: u64) -> Result<Vec<u8>, i32> {
    fh_for_depth(d, ino, 0)
}

fn fh_for_depth(d: &NfsData, ino: u64, depth: u32) -> Result<Vec<u8>, i32> {
    if depth > 32 {
        crate::klog!("[nfs] fhandle hint chain too deep at ino {}", ino);
        return Err(EIO);
    }
    {
        let m = d.fh_map.borrow();
        if let Some(f) = m.get(&ino) {
            return Ok(f.clone());
        }
    }
    let hint = {
        let h = d.hints.borrow();
        h.get(&ino).cloned()
    };
    let (parent, name) = match hint {
        Some(v) => v,
        None => {
            crate::klog!("[nfs] unknown inode {}", ino);
            return Err(ENOENT);
        }
    };
    let pfh = fh_for_depth(d, parent, depth + 1)?;
    let (fh, attr) = nfs_lookup(d, &pfh, &name)?;
    let real = remember_fh(d, &fh);
    remember_type(d, real, node_of_ftype(attr.typ));
    /* 提示 ino 与实际 fh 哈希可能不同（提示是 (父,名) 的哈希），两边都登记。 */
    if real != ino {
        d.fh_map.borrow_mut().insert(ino, fh.clone());
        remember_type(d, ino, node_of_ftype(attr.typ));
    }
    Ok(fh)
}

/// ino → NODE_* 类型；缓存未命中时补一次 GETATTR。
fn type_of(d: &NfsData, ino: u64) -> Result<u32, i32> {
    {
        let t = d.types.borrow();
        if let Some(v) = t.get(&ino) {
            return Ok(*v);
        }
    }
    let fh = fh_for(d, ino)?;
    let f = nfs_getattr(d, &fh)?;
    let typ = node_of_ftype(f.typ);
    remember_type(d, ino, typ);
    Ok(typ)
}

fn mark_dirty(d: &NfsData, ino: u64) {
    let mut v = d.dirty.borrow_mut();
    if !v.contains(&ino) {
        v.push(ino);
    }
}

/// C 字符串 → Vec<u8>（不含结尾 NUL）。超长（没找到 NUL）返回 `-EINVAL`。
unsafe fn read_cstr(p: *const u8, max: usize) -> Result<Vec<u8>, i32> {
    if p.is_null() {
        return Err(EINVAL);
    }
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < max {
        let b = *p.add(i);
        if b == 0 {
            return Ok(v);
        }
        v.push(b);
        i += 1;
    }
    Err(EINVAL)
}

/// 点分十进制 → host 序 u32（127.0.0.1 == 0x7F000001）。
fn parse_ipv4(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 15 {
        return None;
    }
    let mut parts = [0u32; 4];
    let mut idx = 0usize;
    let mut cur: u32 = 0;
    let mut digits = 0usize;
    for &b in s {
        if b == b'.' {
            if digits == 0 || idx >= 3 {
                return None;
            }
            parts[idx] = cur;
            idx += 1;
            cur = 0;
            digits = 0;
        } else if b.is_ascii_digit() {
            cur = cur * 10 + (b - b'0') as u32;
            if cur > 255 || digits >= 3 {
                return None;
            }
            digits += 1;
        } else {
            return None;
        }
    }
    if digits == 0 || idx != 3 {
        return None;
    }
    parts[3] = cur;
    Some((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3])
}

/// VFS 名字参数：NUL 结尾，空名 `-EINVAL`，超长 `-ENAMETOOLONG`。
unsafe fn name_arg(name: *const u8) -> Result<Vec<u8>, i32> {
    if name.is_null() {
        return Err(EINVAL);
    }
    let mut n = 0usize;
    while n < VFS_NAME_MAX {
        if *name.add(n) == 0 {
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
        v.push(*name.add(i));
    }
    Ok(v)
}

/* ---------------- sattr3 ---------------- */

#[derive(Default)]
struct Sattr {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    atime: Option<NfTime>,
    mtime: Option<NfTime>,
}

/// `set_mode3`/`set_uid3`/`set_gid3`：XDR union 的判别式**在前**
/// （`bool set_it` 4 字节，TRUE 时才跟值），不是值在前。
fn put_set_u32(b: &mut Vec<u8>, v: Option<u32>) {
    match v {
        Some(x) => {
            put_u32(b, 1);
            put_u32(b, x);
        }
        None => put_u32(b, SET_TO_DONT_CHANGE),
    }
}

/// `set_size3`：判别式在前，TRUE 时跟 `size3`（u64）。
fn put_set_u64(b: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => {
            put_u32(b, 1);
            put_u64(b, x);
        }
        None => put_u32(b, SET_TO_DONT_CHANGE),
    }
}

/// `set_atime3`/`set_mtime3`：先 time_how4，SET_TO_CLIENT_TIME 时再跟 `nfstime3`。
fn put_set_time(b: &mut Vec<u8>, v: Option<NfTime>) {
    match v {
        Some(t) => {
            put_u32(b, SET_TO_CLIENT_TIME);
            put_u32(b, t.sec);
            put_u32(b, t.nsec);
        }
        None => put_u32(b, SET_TO_DONT_CHANGE),
    }
}

/// 完整的 `sattr3`：全 DONT_CHANGE 时 24 字节，全 SET 时 60 字节。
fn put_sattr(b: &mut Vec<u8>, s: &Sattr) {
    put_set_u32(b, s.mode);
    put_set_u32(b, s.uid);
    put_set_u32(b, s.gid);
    put_set_u64(b, s.size);
    put_set_time(b, s.atime);
    put_set_time(b, s.mtime);
}

/* ---------------- NFS 过程 ---------------- */

fn rpc_call(d: &NfsData, proc: u32, args: &[u8], resp: &mut Vec<u8>) -> Result<(), i32> {
    rpc_call_port(
        d.server,
        d.nfs_port.get(),
        NFS_PROG,
        NFS_VERS,
        proc,
        args,
        resp,
        RETRANSMITS,
        POLLS_PER_ATTEMPT,
    )
}

fn nfs_null(d: &NfsData) -> Result<(), i32> {
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_NULL, &[], &mut resp)
}

fn nfs_getattr(d: &NfsData, fh: &[u8]) -> Result<Fattr, i32> {
    let mut args: Vec<u8> = Vec::with_capacity(72);
    put_opaque(&mut args, fh);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_GETATTR, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    fattr3(&mut rd)
}

/// `SETATTR3args` = fh + sattr3 + guard{check=false}。
fn setattr_args(fh: &[u8], s: &Sattr) -> Vec<u8> {
    let mut args: Vec<u8> = Vec::with_capacity(4 + fh.len() + 48);
    put_opaque(&mut args, fh);
    put_sattr(&mut args, s);
    put_u32(&mut args, 0); /* sattrguard3.check = FALSE */
    args
}

fn nfs_setattr(d: &NfsData, fh: &[u8], s: &Sattr) -> Result<(), i32> {
    let args = setattr_args(fh, s);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_SETATTR, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    skip_wcc(&mut rd)?;
    Ok(())
}

fn nfs_lookup(d: &NfsData, dirfh: &[u8], name: &[u8]) -> Result<(Vec<u8>, Fattr), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(8 + name.len() + 8);
    put_opaque(&mut args, dirfh);
    put_opaque(&mut args, name);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_LOOKUP, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let fh = match post_op_fh(&mut rd)? {
        Some(f) => f,
        None => {
            crate::klog!("[nfs] lookup returned no fhandle");
            return Err(EIO);
        }
    };
    let attr = match post_op_attr(&mut rd)? {
        Some(a) => a,
        None => {
            crate::klog!("[nfs] lookup returned no attributes");
            return Err(EIO);
        }
    };
    let _ = post_op_attr(&mut rd)?; /* dir_attributes */
    Ok((fh, attr))
}

fn nfs_access(d: &NfsData, fh: &[u8], mask: u32) -> Result<u32, i32> {
    let mut args: Vec<u8> = Vec::with_capacity(8);
    put_opaque(&mut args, fh);
    put_u32(&mut args, mask);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_ACCESS, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let _ = post_op_attr(&mut rd)?;
    rd.u32()
}

fn nfs_readlink(d: &NfsData, fh: &[u8]) -> Result<Vec<u8>, i32> {
    let mut args: Vec<u8> = Vec::with_capacity(72);
    put_opaque(&mut args, fh);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_READLINK, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let _ = post_op_attr(&mut rd)?;
    Ok(rd.opaque()?.to_vec())
}

/// READ：返回 (数据, 是否到文件尾)。
fn nfs_read(d: &NfsData, fh: &[u8], offset: u64, count: u32) -> Result<(Vec<u8>, bool), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(76);
    put_opaque(&mut args, fh);
    put_u64(&mut args, offset);
    put_u32(&mut args, count);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_READ, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let _ = post_op_attr(&mut rd)?;
    let got = rd.u32()?;
    let eof = rd.boolean()?;
    let data = rd.opaque()?;
    if got as usize != data.len() {
        crate::klog!("[nfs] read count {} != data {}", got, data.len());
        return Err(EIO);
    }
    Ok((data.to_vec(), eof))
}

/// WRITE：返回 (写入字节数, committed 稳定性)。
fn nfs_write(d: &NfsData, fh: &[u8], offset: u64, data: &[u8]) -> Result<(u32, u32), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(4 + fh.len() + 16 + data.len() + 4);
    put_opaque(&mut args, fh);
    put_u64(&mut args, offset);
    put_u32(&mut args, data.len() as u32);
    put_u32(&mut args, FILE_SYNC);
    put_opaque(&mut args, data);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_WRITE, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    skip_wcc(&mut rd)?;
    let count = rd.u32()?;
    let committed = rd.u32()?;
    Ok((count, committed))
}

fn nfs_create_file(
    d: &NfsData,
    dirfh: &[u8],
    name: &[u8],
    mode: u32,
) -> Result<(Option<Vec<u8>>, Option<Fattr>), i32> {
    let s = Sattr {
        mode: Some(mode),
        ..Default::default()
    };
    let mut args: Vec<u8> = Vec::with_capacity(16 + name.len() + 48);
    put_opaque(&mut args, dirfh);
    put_opaque(&mut args, name);
    put_u32(&mut args, CREATE_UNCHECKED);
    put_sattr(&mut args, &s);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_CREATE, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let fh = post_op_fh(&mut rd)?;
    let attr = post_op_attr(&mut rd)?;
    skip_wcc(&mut rd)?;
    Ok((fh, attr))
}

fn nfs_mkdir(d: &NfsData, dirfh: &[u8], name: &[u8], mode: u32) -> Result<Vec<u8>, i32> {
    let s = Sattr {
        mode: Some(mode),
        ..Default::default()
    };
    let mut args: Vec<u8> = Vec::with_capacity(16 + name.len() + 48);
    put_opaque(&mut args, dirfh);
    put_opaque(&mut args, name);
    put_sattr(&mut args, &s);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_MKDIR, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let fh = match post_op_fh(&mut rd)? {
        Some(f) => f,
        None => Vec::new(),
    };
    let _ = post_op_attr(&mut rd)?;
    skip_wcc(&mut rd)?;
    Ok(fh)
}

fn nfs_remove(d: &NfsData, dirfh: &[u8], name: &[u8], is_dir: bool) -> Result<(), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(8 + name.len() + 8);
    put_opaque(&mut args, dirfh);
    put_opaque(&mut args, name);
    let mut resp: Vec<u8> = Vec::new();
    let proc = if is_dir { NFSPROC3_RMDIR } else { NFSPROC3_REMOVE };
    rpc_call(d, proc, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    skip_wcc(&mut rd)?;
    Ok(())
}

fn nfs_rename(
    d: &NfsData,
    old_dir: &[u8],
    old_name: &[u8],
    new_dir: &[u8],
    new_name: &[u8],
) -> Result<(), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(16 + old_name.len() + new_name.len() + 8);
    put_opaque(&mut args, old_dir);
    put_opaque(&mut args, old_name);
    put_opaque(&mut args, new_dir);
    put_opaque(&mut args, new_name);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_RENAME, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    skip_wcc(&mut rd)?; /* fromdir_wcc */
    skip_wcc(&mut rd)?; /* todir_wcc   */
    Ok(())
}

/// READDIRPLUS 应答体解析（`nfs_readdirplus` 与离线自测共用）。
fn parse_dir_page(body: &[u8]) -> Result<DirPage, i32> {
    let mut rd = Rd::new(body);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let _ = post_op_attr(&mut rd)?; /* dir_attributes */
    let mut page = DirPage {
        entries: Vec::new(),
        next_cookie: 0,
        eof: false,
        verf: [0u8; 8],
    };
    page.verf.copy_from_slice(rd.take(8)?);
    loop {
        /* dirlistplus3：bool more + （entryplus3 链表）。不认识的字段一律按
         * 报文给出的长度跳过，绝不按固定步长前进。 */
        if !rd.boolean()? {
            break;
        }
        let _fileid = rd.u64()?;
        let name = rd.opaque()?;
        let cookie = rd.u64()?;
        let attr = post_op_attr(&mut rd)?;
        let fh = post_op_fh(&mut rd)?;
        page.next_cookie = cookie;
        if page.entries.len() < DIR_PAGE_MAX {
            let typ = match attr {
                Some(a) => node_of_ftype(a.typ),
                None => NODE_FILE,
            };
            page.entries.push(RawEntry {
                name: name.to_vec(),
                typ,
                cookie,
                fh,
            });
        }
    }
    page.eof = rd.boolean()?;
    Ok(page)
}

fn nfs_readdirplus(
    d: &NfsData,
    fh: &[u8],
    cookie: u64,
    verf: &[u8; 8],
) -> Result<DirPage, i32> {
    let mut args: Vec<u8> = Vec::with_capacity(4 + fh.len() + 24);
    put_opaque(&mut args, fh);
    put_u64(&mut args, cookie);
    put_bytes(&mut args, &verf[..]);
    put_u32(&mut args, DIRCOUNT);
    put_u32(&mut args, MAXCOUNT);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_READDIRPLUS, &args, &mut resp)?;
    parse_dir_page(&resp)
}

fn nfs_fsinfo(d: &NfsData, fh: &[u8]) -> Result<(u32, u32, u32, u64), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(72);
    put_opaque(&mut args, fh);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_FSINFO, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let _ = post_op_attr(&mut rd)?;
    let rtmax = rd.u32()?;
    let _rtpref = rd.u32()?;
    let _rtmult = rd.u32()?;
    let wtmax = rd.u32()?;
    let _wtpref = rd.u32()?;
    let _wtmult = rd.u32()?;
    let dtpref = rd.u32()?;
    let maxfile = rd.u64()?;
    Ok((rtmax, wtmax, dtpref, maxfile))
}

fn nfs_fsstat(d: &NfsData, fh: &[u8]) -> Result<(u64, u64, u64, u64), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(72);
    put_opaque(&mut args, fh);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_FSSTAT, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let _ = post_op_attr(&mut rd)?;
    let tbytes = rd.u64()?;
    let fbytes = rd.u64()?;
    let _abytes = rd.u64()?;
    let tfiles = rd.u64()?;
    let ffiles = rd.u64()?;
    Ok((tbytes, fbytes, tfiles, ffiles))
}

fn nfs_pathconf(d: &NfsData, fh: &[u8]) -> Result<(u32, u32), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(72);
    put_opaque(&mut args, fh);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_PATHCONF, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    let _ = post_op_attr(&mut rd)?;
    let linkmax = rd.u32()?;
    let name_max = rd.u32()?;
    Ok((linkmax, name_max))
}

fn nfs_commit(d: &NfsData, fh: &[u8]) -> Result<(), i32> {
    let mut args: Vec<u8> = Vec::with_capacity(80);
    put_opaque(&mut args, fh);
    put_u64(&mut args, 0); /* offset */
    put_u32(&mut args, 0); /* count = 全部 */
    let mut resp: Vec<u8> = Vec::new();
    rpc_call(d, NFSPROC3_COMMIT, &args, &mut resp)?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        return Err(nfs_status(st));
    }
    skip_wcc(&mut rd)?;
    let _ = rd.take(8)?; /* writeverf3 */
    Ok(())
}

/* ---------------- 目录缓存 ---------------- */

fn dir_store(d: &NfsData, ino: u64, entries: Vec<DirEntry>) {
    let mut dirs = d.dirs.borrow_mut();
    let total: usize = dirs.values().map(|v| v.len()).sum();
    if total + entries.len() > DIR_TOTAL_MAX {
        /* 超出总量预算：整片丢掉重来（目录缓存是可丢弃的纯性能结构）。 */
        dirs.clear();
    }
    dirs.insert(ino, entries);
}

fn dir_invalidate(d: &NfsData, ino: u64) {
    d.dirs.borrow_mut().remove(&ino);
}

/// 一次性把目录读完并建缓存。cookie 失效（`-EINVAL`）时重读一遍。
fn dir_fill(d: &NfsData, ino: u64) -> Result<(), i32> {
    let fh = fh_for(d, ino)?;
    let mut entries: Vec<DirEntry> = Vec::new();
    let mut verf = [0u8; 8];
    let mut cookie: u64 = 0;
    let mut restarts = 0u32;
    loop {
        let page = match nfs_readdirplus(d, &fh, cookie, &verf) {
            Ok(p) => p,
            Err(e) => {
                /* BAD_COOKIE → -EINVAL：换个 cookieverf 从头再读一次。 */
                if e == EINVAL && restarts == 0 {
                    restarts = 1;
                    cookie = 0;
                    verf = [0u8; 8];
                    continue;
                }
                return Err(e);
            }
        };
        verf = page.verf;
        let mut last: Option<u64> = None;
        let mut hit_cap = false;
        for e in page.entries.iter() {
            last = Some(e.cookie);
            if e.name.is_empty() || e.name.as_slice() == NAME_DOT || e.name.as_slice() == NAME_DOTDOT
            {
                continue;
            }
            if e.name.len() >= VFS_NAME_MAX {
                if !d.warned_long_name.get() {
                    d.warned_long_name.set(true);
                    crate::klog!("[nfs] dir entry name longer than {} bytes, skipped", VFS_NAME_MAX - 1);
                }
                continue;
            }
            let child = match &e.fh {
                Some(f) => remember_fh(d, f),
                None => hinted_ino(ino, &e.name),
            };
            remember_type(d, child, e.typ);
            if e.fh.is_none() {
                d.hints.borrow_mut().insert(child, (ino, e.name.clone()));
            }
            entries.push(DirEntry {
                ino: child,
                name: e.name.clone(),
                typ: e.typ,
            });
            if entries.len() >= DIR_ENTRIES_MAX {
                hit_cap = true;
                if !d.warned_big_dir.get() {
                    d.warned_big_dir.set(true);
                    crate::klog!(
                        "[nfs] directory {} truncated at {} entries",
                        ino,
                        DIR_ENTRIES_MAX
                    );
                }
                break;
            }
        }
        if hit_cap || page.eof || page.entries.is_empty() {
            break;
        }
        match last {
            Some(next) if next != cookie => cookie = next,
            _ => {
                crate::klog!("[nfs] readdir cookie did not advance");
                break;
            }
        }
    }
    dir_store(d, ino, entries);
    Ok(())
}

fn dir_child_type(d: &NfsData, dir_ino: u64, name: &[u8]) -> Option<u32> {
    let dirs = d.dirs.borrow();
    let list = dirs.get(&dir_ino)?;
    for e in list.iter() {
        if e.name == name {
            return Some(e.typ);
        }
    }
    None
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
    let pfh = match fh_for(d, dir_ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let (fh, attr) = match nfs_lookup(d, &pfh, &nm) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let ino = remember_fh(d, &fh);
    let typ = node_of_ftype(attr.typ);
    remember_type(d, ino, typ);
    *out_ino = ino;
    *out_type = typ;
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
    let fh = match fh_for(d, ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let f = match nfs_getattr(d, &fh) {
        Ok(f) => f,
        Err(e) => return e,
    };
    remember_type(d, ino, node_of_ftype(f.typ));
    fill_attr(out, ino, &f);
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
    let typ = match type_of(d, ino) {
        Ok(t) => t,
        Err(e) => return e as i64,
    };
    if typ == NODE_DIR {
        return EISDIR as i64;
    }
    let fh = match fh_for(d, ino) {
        Ok(f) => f,
        Err(e) => return e as i64,
    };
    if typ == NODE_SYMLINK {
        /* VFS 的 readlink 走 read(..., offset=0)：这里换成 READLINK3。 */
        if offset != 0 {
            return 0;
        }
        let target = match nfs_readlink(d, &fh) {
            Ok(t) => t,
            Err(e) => return e as i64,
        };
        let n = min(target.len() as u64, len) as usize;
        ptr::copy_nonoverlapping(target.as_ptr(), buf, n);
        return n as i64;
    }
    let mut done: u64 = 0;
    while done < len && done < IO_SPAN_LIMIT {
        let want = min(len - done, d.read_max.get() as u64);
        if want == 0 {
            break;
        }
        let (data, eof) = match nfs_read(d, &fh, offset + done, want as u32) {
            Ok(v) => v,
            Err(e) => {
                if done > 0 {
                    return done as i64;
                }
                return e as i64;
            }
        };
        /* 服务端可能回超过请求长度的数据：只拷调用方缓冲区放得下的部分，
         * 直接按 data.len() 拷贝会堆越界写（踩坏空闲链表后表现为静默死转）。 */
        let n = if data.len() as u64 > len - done {
            len - done
        } else {
            data.len() as u64
        };
        if n > 0 {
            ptr::copy_nonoverlapping(data.as_ptr(), buf.add(done as usize), n as usize);
            done += n;
        }
        if eof || n < want {
            break;
        }
    }
    done as i64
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
    let typ = match type_of(d, ino) {
        Ok(t) => t,
        Err(e) => return e as i64,
    };
    if typ == NODE_DIR {
        return EISDIR as i64;
    }
    if typ == NODE_SYMLINK {
        /* NFS 改符号链接目标只能 SYMLINK3 重建，没有 write 语义。 */
        return EOPNOTSUPP as i64;
    }
    let fh = match fh_for(d, ino) {
        Ok(f) => f,
        Err(e) => return e as i64,
    };
    let mut done: u64 = 0;
    while done < len && done < IO_SPAN_LIMIT {
        let chunk = min(len - done, d.write_max.get() as u64);
        if chunk == 0 {
            break;
        }
        let data = core::slice::from_raw_parts(buf.add(done as usize), chunk as usize);
        match nfs_write(d, &fh, offset + done, data) {
            Ok((w, committed)) => {
                if committed != FILE_SYNC {
                    mark_dirty(d, ino);
                }
                done += w as u64;
                if (w as u64) < chunk {
                    break;
                }
            }
            Err(e) => {
                if done > 0 {
                    return done as i64;
                }
                return e as i64;
            }
        }
    }
    done as i64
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
    let cached = {
        let dirs = d.dirs.borrow();
        dirs.contains_key(&ino)
    };
    if !cached {
        if let Err(e) = dir_fill(d, ino) {
            return e;
        }
    }
    let dirs = d.dirs.borrow();
    let list = match dirs.get(&ino) {
        Some(v) => v,
        None => return ENOENT,
    };
    let idx = index as usize;
    if idx >= list.len() {
        return 1; /* 越界：VFS 据此结束枚举 */
    }
    let e = &list[idx];
    for (i, &b) in e.name.iter().enumerate() {
        *name_out.add(i) = b;
    }
    *name_out.add(e.name.len()) = 0;
    *out_ino = e.ino;
    *out_type = e.typ;
    0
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
    let pfh = match fh_for(d, dir_ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let mut fh: Option<Vec<u8>> = None;
    let mut typ = NODE_FILE;
    match node_type {
        NODE_DIR => match nfs_mkdir(d, &pfh, &nm, 0o755) {
            Ok(f) => {
                fh = if f.is_empty() { None } else { Some(f) };
                typ = NODE_DIR;
            }
            Err(e) => return e,
        },
        NODE_FILE => match nfs_create_file(d, &pfh, &nm, 0o644) {
            Ok((f, _a)) => fh = f,
            Err(e) => {
                /* UNCHECKED 一般不会撞名；万一撞了就当"已存在"复用。 */
                if e != EEXIST {
                    return e;
                }
            }
        },
        _ => return EOPNOTSUPP,
    }
    let fh = match fh {
        Some(f) => f,
        None => match nfs_lookup(d, &pfh, &nm) {
            Ok((f, attr)) => {
                typ = node_of_ftype(attr.typ);
                f
            }
            Err(e) => return e,
        },
    };
    let ino = remember_fh(d, &fh);
    remember_type(d, ino, typ);
    /* 父目录缓存作废（新项不在里面）。 */
    dir_invalidate(d, dir_ino);
    *out_ino = ino;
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
    let pfh = match fh_for(d, dir_ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    /* unlink 与 rmdir 共用本回调：先确定目标类型。 */
    let typ = match dir_child_type(d, dir_ino, &nm) {
        Some(t) => t,
        None => match nfs_lookup(d, &pfh, &nm) {
            Ok((fh, attr)) => {
                let ino = remember_fh(d, &fh);
                let t = node_of_ftype(attr.typ);
                remember_type(d, ino, t);
                t
            }
            Err(e) => return e,
        },
    };
    let mut rc = nfs_remove(d, &pfh, &nm, typ == NODE_DIR);
    /* 类型缓存可能过期：按服务器反馈换一条路。 */
    if rc == Err(EISDIR) && typ != NODE_DIR {
        rc = nfs_remove(d, &pfh, &nm, true);
    } else if rc == Err(ENOTDIR) && typ == NODE_DIR {
        rc = nfs_remove(d, &pfh, &nm, false);
    }
    match rc {
        Ok(()) => {
            dir_invalidate(d, dir_ino);
            0
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn op_link(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
    _src_ino: u64,
) -> i32 {
    /* RFC 1813 确实有 LINK3(15)，但按任务书要求硬链接统一返回「不支持」，
     * 不给 VFS 一个半吊子实现。 */
    EOPNOTSUPP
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
    let on = match name_arg(old_name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let nn = match name_arg(new_name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let ofh = match fh_for(d, old_dir) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let nfh = match fh_for(d, new_dir) {
        Ok(f) => f,
        Err(e) => return e,
    };
    if (flags & 1) != 0 {
        /* RENAME_NOREPLACE：NFSv3 无原子版本，先探一次（记录偏差）。 */
        if let Ok((fh, attr)) = nfs_lookup(d, &nfh, &nn) {
            let ino = remember_fh(d, &fh);
            remember_type(d, ino, node_of_ftype(attr.typ));
            return EEXIST;
        }
    }
    match nfs_rename(d, &ofh, &on, &nfh, &nn) {
        Ok(()) => {
            dir_invalidate(d, old_dir);
            if new_dir != old_dir {
                dir_invalidate(d, new_dir);
            }
            0
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn op_setattr(sb: *mut Superblock, ino: u64, sa: *const Setattr) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if sa.is_null() {
        return EINVAL;
    }
    let s = &*sa;
    if s.valid == 0 {
        return 0;
    }
    let typ = match type_of(d, ino) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if typ == NODE_SYMLINK {
        /* vfs.h：符号链接改 MODE 必须 -EOPNOTSUPP。 */
        return EOPNOTSUPP;
    }
    let mut sattr = Sattr::default();
    if s.valid & ATTR_MODE != 0 {
        sattr.mode = Some(s.mode & 0o7777);
    }
    if s.valid & ATTR_UID != 0 {
        sattr.uid = Some(s.uid);
    }
    if s.valid & ATTR_GID != 0 {
        sattr.gid = Some(s.gid);
    }
    if s.valid & ATTR_SIZE != 0 {
        sattr.size = Some(s.size);
    }
    if s.valid & ATTR_ATIME != 0 {
        sattr.atime = Some(NfTime {
            sec: clamp_time(s.atime_sec),
            nsec: clamp_nsec(s.atime_nsec),
        });
    }
    if s.valid & ATTR_MTIME != 0 {
        sattr.mtime = Some(NfTime {
            sec: clamp_time(s.mtime_sec),
            nsec: clamp_nsec(s.mtime_nsec),
        });
    }
    let fh = match fh_for(d, ino) {
        Ok(f) => f,
        Err(e) => return e,
    };
    match nfs_setattr(d, &fh, &sattr) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn clamp_time(sec: i64) -> u32 {
    if sec < 0 {
        0
    } else if sec > u32::MAX as i64 {
        u32::MAX
    } else {
        sec as u32
    }
}

fn clamp_nsec(nsec: u64) -> u32 {
    if nsec > 999_999_999 {
        0
    } else {
        nsec as u32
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
    /* NFSv3 没有扩展属性过程。 */
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ---------------- 离线 XDR 自测 ---------------- */

fn expect_bytes(tag: &str, got: &[u8], want: &[u8]) -> bool {
    if got == want {
        return true;
    }
    crate::klog!(
        "[nfs] encode self-test: {} len {} != {}",
        tag,
        got.len(),
        want.len()
    );
    let n = min(got.len(), want.len());
    for i in 0..n {
        if got[i] != want[i] {
            crate::klog!(
                "[nfs] encode self-test: {} byte {} = {:#04x} want {:#04x}",
                tag,
                i,
                got[i],
                want[i]
            );
            break;
        }
    }
    false
}

/// 一条目录的 `fattr3` 已知字节串（type=DIR, mode=0755, nlink=3, size=used=4096,
/// fsid=7, fileid=42, atime=1000.5e8, mtime=2000, ctime=3000.7）。
const FIXTURE_FATTR_DIR: [u8; 84] = [
    0x00, 0x00, 0x00, 0x02, /* type  = NF3DIR */
    0x00, 0x00, 0x41, 0xED, /* mode  = 040755 */
    0x00, 0x00, 0x00, 0x03, /* nlink = 3 */
    0x00, 0x00, 0x00, 0x00, /* uid   = 0 */
    0x00, 0x00, 0x00, 0x00, /* gid   = 0 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, /* size = 4096 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, /* used = 4096 */
    0x00, 0x00, 0x00, 0x00, /* rdev.lo */
    0x00, 0x00, 0x00, 0x00, /* rdev.hi */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, /* fsid = 7 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A, /* fileid = 42 */
    0x00, 0x00, 0x03, 0xE8, 0x1D, 0xCD, 0x65, 0x00, /* atime 1000 / 500000000 */
    0x00, 0x00, 0x07, 0xD0, 0x00, 0x00, 0x00, 0x00, /* mtime 2000 / 0 */
    0x00, 0x00, 0x0B, 0xB8, 0x00, 0x00, 0x00, 0x07, /* ctime 3000 / 7 */
];

/// 纯编解码断言：不碰网络，纯报文比对。
///
/// `pub` 是为了让宿主侧的单元测试（`target-nfs/nfscheck/tests/xdr.rs`）能直接跑同一套
/// 断言；内核里只有 [`wenkernel_nfs_selftest`] 调它。
pub fn xdr_selftest() -> bool {
    let mut ok = true;

    /* 1. 完整 RPC CALL 头 + GETATTR 参数（AUTH_UNIX 凭据布局）。 */
    let mut args: Vec<u8> = Vec::new();
    put_opaque(&mut args, &[0x01, 0x23, 0x45, 0x67]);
    let req = build_call(
        0x1122_3344,
        NFS_PROG,
        NFS_VERS,
        NFSPROC3_GETATTR,
        &args,
    );
    let want_call: [u8; 80] = [
        0x11, 0x22, 0x33, 0x44, /* xid */
        0x00, 0x00, 0x00, 0x00, /* msg_type = CALL */
        0x00, 0x00, 0x00, 0x02, /* rpcvers = 2 */
        0x00, 0x01, 0x86, 0xA3, /* prog = 100003 */
        0x00, 0x00, 0x00, 0x03, /* vers = 3 */
        0x00, 0x00, 0x00, 0x01, /* proc = GETATTR */
        0x00, 0x00, 0x00, 0x01, /* cred flavor = AUTH_UNIX */
        0x00, 0x00, 0x00, 0x20, /* cred body = 32 字节 */
        0x57, 0x45, 0x4E, 0x4F, /* stamp 'WENO' */
        0x00, 0x00, 0x00, 0x09, /* machine 长度 9 */
        0x77, 0x65, 0x6E, 0x6B, /* "wenk" */
        0x65, 0x72, 0x6E, 0x65, /* "erne" */
        0x6C, 0x00, 0x00, 0x00, /* "l" + XDR 补齐 */
        0x00, 0x00, 0x00, 0x00, /* uid = 0 */
        0x00, 0x00, 0x00, 0x00, /* gid = 0 */
        0x00, 0x00, 0x00, 0x00, /* gids 个数 = 0 */
        0x00, 0x00, 0x00, 0x00, /* verf flavor = AUTH_NULL */
        0x00, 0x00, 0x00, 0x00, /* verf 长度 = 0 */
        0x00, 0x00, 0x00, 0x04, /* fh 长度 = 4 */
        0x01, 0x23, 0x45, 0x67, /* fh */
    ];
    ok &= expect_bytes("rpc_call+getattr", &req, &want_call);

    /* 2. LOOKUP3args = diropargs{fh, name}。 */
    let mut look: Vec<u8> = Vec::new();
    put_opaque(&mut look, &[0xDE, 0xAD, 0xBE, 0xEF]);
    put_opaque(&mut look, b"abc");
    let want_look: [u8; 16] = [
        0x00, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x03, 0x61, 0x62, 0x63,
        0x00,
    ];
    ok &= expect_bytes("lookup", &look, &want_look);

    /* 3. READDIRPLUS3args = fh + cookie:u64 + cookieverf[8] + dircount + maxcount。 */
    let fh4 = [0xDEu8, 0xAD, 0xBE, 0xEF];
    let verf = [0xA1u8, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8];
    let mut dp: Vec<u8> = Vec::new();
    put_opaque(&mut dp, &fh4);
    put_u64(&mut dp, 0x0102_0304_0506_0708);
    put_bytes(&mut dp, &verf[..]);
    put_u32(&mut dp, DIRCOUNT);
    put_u32(&mut dp, MAXCOUNT);
    let want_dp: [u8; 32] = [
        0x00, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, /* fh */
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, /* cookie */
        0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, /* cookieverf */
        0x00, 0x00, 0x02, 0x00, /* dircount = 512 */
        0x00, 0x00, 0x04, 0x00, /* maxcount = 1024 */
    ];
    ok &= expect_bytes("readdirplus", &dp, &want_dp);

    /* 4. WRITE3args 前缀 = fh + offset:u64 + count + stable + data:opaque。 */
    let mut wr: Vec<u8> = Vec::new();
    put_opaque(&mut wr, &fh4);
    put_u64(&mut wr, 0x1000);
    put_u32(&mut wr, 3);
    put_u32(&mut wr, FILE_SYNC);
    put_opaque(&mut wr, b"xyz");
    let want_wr: [u8; 32] = [
        0x00, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, /* fh */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, /* offset = 0x1000 */
        0x00, 0x00, 0x00, 0x03, /* count = 3 */
        0x00, 0x00, 0x00, 0x02, /* stable = FILE_SYNC */
        0x00, 0x00, 0x00, 0x03, 0x78, 0x79, 0x7A, 0x00, /* data "xyz" + 补齐 */
    ];
    ok &= expect_bytes("write", &wr, &want_wr);

    /* 5. SETATTR3args = fh + sattr3 + guard(0)。XDR union 判别式在前：
     *    set_mode3{set_it,mode} set_uid3{set_it,uid} set_gid3{set_it,gid}
     *    set_size3{set_it,size:u64} set_atime{how} set_mtime{how}。 */
    let s = Sattr {
        mode: Some(0o755),
        uid: Some(7),
        gid: Some(9),
        size: Some(4096),
        atime: None,
        mtime: None,
    };
    let sa = setattr_args(&fh4, &s);
    let want_sa: [u8; 56] = [
        0x00, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, /* fh */
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0xED, /* set_it, mode = 0755 */
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x07, /* set_it, uid = 7 */
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x09, /* set_it, gid = 9 */
        0x00, 0x00, 0x00, 0x01, /* set_it = SET */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, /* size = 4096 */
        0x00, 0x00, 0x00, 0x00, /* atime set_atime = DONT_CHANGE */
        0x00, 0x00, 0x00, 0x00, /* mtime set_mtime = DONT_CHANGE */
        0x00, 0x00, 0x00, 0x00, /* sattrguard3.check = FALSE */
    ];
    ok &= expect_bytes("setattr", &sa, &want_sa);

    /* 6. Portmapper GETPORT3args。 */
    let mut pm: Vec<u8> = Vec::new();
    put_u32(&mut pm, NFS_PROG);
    put_u32(&mut pm, NFS_VERS);
    put_u32(&mut pm, IPPROTO_UDP);
    put_u32(&mut pm, 0);
    let want_pm: [u8; 16] = [
        0x00, 0x01, 0x86, 0xA3, /* 100003 */
        0x00, 0x00, 0x00, 0x03, /* 3 */
        0x00, 0x00, 0x00, 0x11, /* 17 = UDP */
        0x00, 0x00, 0x00, 0x00, /* 0 */
    ];
    ok &= expect_bytes("pmap_getport", &pm, &want_pm);

    /* 7. fattr3 解析：84 字节正好吃完，字段逐项对。 */
    match fattr3(&mut Rd::new(&FIXTURE_FATTR_DIR)) {
        Ok(f) => {
            ok &= f.typ == NF3DIR;
            ok &= f.mode == 0o040755;
            ok &= f.nlink == 3;
            ok &= f.size == 4096;
            ok &= f.used == 4096;
            ok &= f.fsid == 7;
            ok &= f.fileid == 42;
            ok &= f.atime.sec == 1000 && f.atime.nsec == 500_000_000;
            ok &= f.mtime.sec == 2000 && f.mtime.nsec == 0;
            ok &= f.ctime.sec == 3000 && f.ctime.nsec == 7;
            if ok {
                crate::klog!("[nfs] fattr3 ok");
            }
        }
        Err(_) => {
            crate::klog!("[nfs] encode self-test: fattr3 parse failed");
            ok = false;
        }
    }
    /* 解析器必须正好吃掉 84 字节（多一字节少一字节都是布局错）。 */
    {
        let mut rd = Rd::new(&FIXTURE_FATTR_DIR);
        let r = fattr3(&mut rd);
        ok &= r.is_ok() && rd.left() == 0;
        if rd.left() != 0 {
            crate::klog!("[nfs] encode self-test: fattr3 consumed {} bytes", 84 - rd.left());
        }
    }

    /* 8. fill_attr：类型/权限/rdev 编码。 */
    {
        let mut a: Attr = unsafe { core::mem::zeroed() };
        let f = Fattr {
            typ: NF3BLK,
            mode: 0o060644,
            nlink: 1,
            uid: 3,
            gid: 4,
            size: 512,
            used: 512,
            spec_major: 8,
            spec_minor: 1,
            fsid: 1,
            fileid: 2,
            atime: NfTime { sec: 11, nsec: 12 },
            mtime: NfTime { sec: 13, nsec: 14 },
            ctime: NfTime { sec: 15, nsec: 16 },
        };
        unsafe { fill_attr(&mut a as *mut Attr, 0x1234, &f) };
        ok &= a.ino == 0x1234;
        ok &= a.typ == NODE_BLOCKDEV;
        ok &= a.mode == 0o644;
        ok &= a.rdev == ((8u64 << 8) | 1);
        ok &= a.size == 512;
        ok &= a.nlink == 1;
        ok &= a.uid == 3 && a.gid == 4;
        ok &= a.atime_sec == 11 && a.atime_nsec == 12;
        ok &= a.mtime_sec == 13 && a.mtime_nsec == 14;
        ok &= a.ctime_sec == 15 && a.ctime_nsec == 16;
        /* 符号链接/套接字必须是 RFC 编号，不是草案里的错号。 */
        let mut link = f;
        link.typ = NF3LNK;
        unsafe { fill_attr(&mut a as *mut Attr, 1, &link) };
        ok &= a.typ == NODE_SYMLINK;
        link.typ = NF3SOCK;
        unsafe { fill_attr(&mut a as *mut Attr, 1, &link) };
        ok &= a.typ == NODE_SOCKET;
    }

    /* 9. READDIRPLUS 应答体：变长链表 + 属性 + 句柄跳过。 */
    {
        let mut p: Vec<u8> = Vec::new();
        put_u32(&mut p, 0); /* status OK */
        put_u32(&mut p, 0); /* dir_attributes: 无 */
        put_bytes(&mut p, &verf[..]); /* cookieverf */
        /* entry 1：有属性、有句柄 */
        put_u32(&mut p, 1);
        put_u64(&mut p, 11); /* fileid */
        put_opaque(&mut p, b"abc");
        put_u64(&mut p, 5); /* cookie */
        put_u32(&mut p, 1); /* name_attributes 跟随 */
        p.extend_from_slice(&FIXTURE_FATTR_DIR);
        put_u32(&mut p, 1); /* name_handle 跟随 */
        put_opaque(&mut p, &[0x11, 0x22, 0x33, 0x44]);
        /* entry 2：都不跟随 */
        put_u32(&mut p, 1);
        put_u64(&mut p, 12);
        put_opaque(&mut p, b"d");
        put_u64(&mut p, 6);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0); /* 链表结束 */
        put_u32(&mut p, 1); /* eof */
        match parse_dir_page(&p) {
            Ok(page) => {
                ok &= page.entries.len() == 2;
                ok &= page.eof;
                ok &= page.next_cookie == 6;
                ok &= page.entries[0].name.as_slice() == &b"abc"[..];
                ok &= page.entries[0].typ == NODE_DIR;
                ok &= page.entries[0].fh.as_deref() == Some(&[0x11u8, 0x22, 0x33, 0x44][..]);
                ok &= page.entries[1].name.as_slice() == &b"d"[..];
                ok &= page.entries[1].typ == NODE_FILE;
                ok &= page.entries[1].fh.is_none();
            }
            Err(_) => {
                crate::klog!("[nfs] encode self-test: readdirplus body parse failed");
                ok = false;
            }
        }
        /* 截断一个字节必须失败（-EIO），不能读出越界数据。 */
        let short = &p[..p.len() - 1];
        ok &= parse_dir_page(short).is_err();
    }

    /* 10. RPC 应答头解析：xid/reply/verf/accept_stat 逐层剥。 */
    {
        let mut r: Vec<u8> = Vec::new();
        put_u32(&mut r, 0xCAFE_BABE);
        put_u32(&mut r, RPC_REPLY);
        put_u32(&mut r, MSG_ACCEPTED);
        put_u32(&mut r, AUTH_NULL);
        put_u32(&mut r, 0);
        put_u32(&mut r, 0); /* accept_stat OK */
        put_u32(&mut r, 0xDEAD_BEEF); /* 载荷 */
        match parse_reply(0xCAFE_BABE, &r) {
            Ok(hdr) => {
                ok &= hdr == 24;
                ok &= r[hdr..] == [0xDE, 0xAD, 0xBE, 0xEF];
            }
            Err(_) => {
                crate::klog!("[nfs] encode self-test: reply header rejected");
                ok = false;
            }
        }
        /* xid 不符必须拒绝。 */
        ok &= parse_reply(0xCAFE_BABF, &r).is_err();
        /* PROG_MISMATCH 带两个附加 u32，必须读掉后拒绝（不能当载荷用）。 */
        let mut m: Vec<u8> = Vec::new();
        put_u32(&mut m, 0xCAFE_BABE);
        put_u32(&mut m, RPC_REPLY);
        put_u32(&mut m, MSG_ACCEPTED);
        put_u32(&mut m, AUTH_NULL);
        put_u32(&mut m, 0);
        put_u32(&mut m, ACCEPT_PROG_MISMATCH);
        put_u32(&mut m, 2);
        put_u32(&mut m, 3);
        ok &= parse_reply(0xCAFE_BABE, &m).is_err();
    }

    /* 11. 状态码映射。 */
    ok &= nfs_status(0) == 0;
    ok &= nfs_status(2) == ENOENT;
    ok &= nfs_status(5) == EIO;
    ok &= nfs_status(13) == EACCES;
    ok &= nfs_status(17) == EEXIST;
    ok &= nfs_status(18) == EXDEV;
    ok &= nfs_status(20) == ENOTDIR;
    ok &= nfs_status(21) == EISDIR;
    ok &= nfs_status(22) == EINVAL;
    ok &= nfs_status(27) == EFBIG;
    ok &= nfs_status(28) == ENOSPC;
    ok &= nfs_status(30) == EROFS;
    ok &= nfs_status(63) == ENAMETOOLONG;
    ok &= nfs_status(66) == ENOTEMPTY;
    ok &= nfs_status(70) == EIO;
    ok &= nfs_status(10001) == EIO;
    ok &= nfs_status(10003) == EINVAL;
    ok &= nfs_status(10004) == EOPNOTSUPP;

    /* 12. ino 派生：稳定、避开 0/1、不同句柄不同 ino。 */
    {
        let a = ino_of(&[1, 2, 3]);
        let b = ino_of(&[1, 2, 3]);
        let c = ino_of(&[1, 2, 4]);
        ok &= a == b;
        ok &= a != c;
        ok &= a > 1 && c > 1;
        /* 空句柄也得给一个合法 ino。 */
        ok &= ino_of(&[]) > 1;
        ok &= hinted_ino(1, b"x") == hinted_ino(1, b"x");
        ok &= hinted_ino(1, b"x") != hinted_ino(2, b"x");
    }

    /* 13. opaque 往返 + 对齐。 */
    {
        let mut b: Vec<u8> = Vec::new();
        put_opaque(&mut b, b"abc");
        put_u32(&mut b, 0x0102_0304);
        ok &= b.len() == 12;
        let mut rd = Rd::new(&b);
        let mut good = false;
        if let Ok(s) = rd.opaque() {
            good = s == b"abc";
        }
        ok &= good;
        ok &= rd.u32() == Ok(0x0102_0304);
        ok &= rd.left() == 0;
        /* 长度谎报必须被拦下，不能读越界。 */
        let mut bad: Vec<u8> = Vec::new();
        put_u32(&mut bad, 0xFF);
        ok &= Rd::new(&bad).opaque().is_err();
    }

    /* 14. 服务器地址解析。 */
    ok &= parse_ipv4(b"127.0.0.1") == Some(0x7F00_0001);
    ok &= parse_ipv4(b"10.0.2.2") == Some(0x0A00_0202);
    ok &= parse_ipv4(b"255.255.255.255") == Some(0xFFFF_FFFF);
    ok &= parse_ipv4(b"0.0.0.0") == Some(0);
    ok &= parse_ipv4(b"1.2.3") == None;
    ok &= parse_ipv4(b"1.2.3.4.5") == None;
    ok &= parse_ipv4(b"256.0.0.1") == None;
    ok &= parse_ipv4(b"1..0.1") == None;
    ok &= parse_ipv4(b"a.b.c.d") == None;
    ok &= parse_ipv4(b"") == None;

    ok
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
pub extern "C" fn wenkernel_nfs_mount_path(out: *mut u8, cap: i32) -> i32 {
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

/// MOUNT v3 `MNT`：dirpath → 根文件句柄。
fn mount_mnt(server: u32, port: u16, export: &[u8]) -> Result<Vec<u8>, i32> {
    let mut args: Vec<u8> = Vec::with_capacity(8 + export.len() + 4);
    put_opaque(&mut args, export);
    let mut resp: Vec<u8> = Vec::new();
    rpc_call_port(
        server,
        port,
        MOUNT_PROG,
        MOUNT_VERS,
        MOUNT_MNT,
        &args,
        &mut resp,
        RETRANSMITS,
        POLLS_PER_ATTEMPT,
    )?;
    let mut rd = Rd::new(&resp);
    let st = rd.u32()?;
    if st != 0 {
        crate::klog!("[nfs] mountd status {}", st);
        /* mount 的状态码是 0/1/2/13/22/63，语义同 errno 子集。 */
        return Err(match st {
            2 => ENOENT,
            13 => EACCES,
            22 => EINVAL,
            63 => ENAMETOOLONG,
            _ => EIO,
        });
    }
    let fh = rd.opaque()?;
    if fh.is_empty() || fh.len() > 64 {
        crate::klog!("[nfs] mountd returned unusable fhandle ({} bytes)", fh.len());
        return Err(EIO);
    }
    Ok(fh.to_vec())
}

/// 解析 `<server>:<export>` 形态的 `-o` 值？不需要——VFS 侧已拆分，这里只
/// 收两个独立串。本函数把缺省值补齐。
fn mount_target(server: &[u8], export: &[u8]) -> Result<(u32, Vec<u8>), i32> {
    let ip = if server.is_empty() {
        DEFAULT_SERVER
    } else {
        match parse_ipv4(server) {
            Some(v) => v,
            None => {
                crate::klog!("[nfs] bad server address");
                return Err(EINVAL);
            }
        }
    };
    let exp: Vec<u8> = if export.is_empty() {
        let mut v: Vec<u8> = Vec::with_capacity(1);
        v.push(b'/');
        v
    } else {
        export.to_vec()
    };
    Ok((ip, exp))
}

/// C ABI：把 `server:export` 挂到 `path`。
///
/// - `server` 为空 → 127.0.0.1；点分十进制自解析成 host 序 u32。
/// - `export` 为空 → "/"。
/// - 成功 0；失败返回负 errno（`-EINVAL` 参数、`-ENOENT` 导出不存在、
///   `-EACCES` 拒绝、`-ETIMEDOUT` 对端无响应、`-EIO` 协议/网络错误）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_nfs_mount_at(
    server: *const u8,
    export: *const u8,
    path: *const u8,
) -> i32 {
    /* 单会话门禁：一个后端只允许挂一次。判据必须与 `wenkernel_nfs_release()`
     * 一致——`G_SB` 非空即已占用（mount 失败时不会写入 `G_SB`，所以不会把
     * 「上次失败」误判成占用）。 */
    if !G_SB.load(Ordering::Acquire).is_null() {
        crate::klog!("[nfs] already mounted; one session per backend");
        return -EBUSY;
    }
    if path.is_null() {
        return EINVAL;
    }
    let srv = match unsafe { read_cstr(server, 63) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let exp = match unsafe { read_cstr(export, 255) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (ip, exp) = match mount_target(&srv, &exp) {
        Ok(v) => v,
        Err(e) => return e,
    };
    crate::klog!(
        "[nfs] mounting {:#x}:{}",
        ip,
        core::str::from_utf8(&exp).unwrap_or("?")
    );

    /* 第一步：端口。Portmapper 不通就按惯例回退。 */
    let nfs_port = match pmap_getport(ip, NFS_PROG, NFS_VERS, RETRANSMITS, POLLS_PER_ATTEMPT) {
        Ok(p) => p,
        Err(e) => {
            crate::klog!(
                "[nfs] portmapper gave no nfs port ({}); assuming {}",
                e,
                NFS_PORT_DEFAULT
            );
            NFS_PORT_DEFAULT
        }
    };
    let mut mount_ports: Vec<u16> = Vec::with_capacity(3);
    match pmap_getport(ip, MOUNT_PROG, MOUNT_VERS, RETRANSMITS, POLLS_PER_ATTEMPT) {
        Ok(p) => mount_ports.push(p),
        Err(e) => crate::klog!("[nfs] portmapper gave no mountd port ({})", e),
    }
    for p in [MOUNT_PORT_DEFAULT, NFS_PORT_DEFAULT] {
        if !mount_ports.contains(&p) {
            mount_ports.push(p);
        }
    }

    let d = NfsData::new(ip, nfs_port);

    /* 第二步：NFS 端口连通性。pmap 结果不可信时换 2049 再试一次。 */
    match nfs_null(&d) {
        Ok(()) => {}
        Err(e) => {
            if d.nfs_port.get() != NFS_PORT_DEFAULT {
                crate::klog!("[nfs] nfs port {} silent ({}), retry {}", d.nfs_port.get(), e, NFS_PORT_DEFAULT);
                d.nfs_port.set(NFS_PORT_DEFAULT);
                if let Err(e2) = nfs_null(&d) {
                    return e2;
                }
            } else {
                return e;
            }
        }
    }

    /* 第三步：MOUNT 拿根句柄（端口候选依次试）。 */
    let mut root_fh: Option<Vec<u8>> = None;
    let mut last_err = EIO;
    for port in mount_ports.iter() {
        match mount_mnt(ip, *port, &exp) {
            Ok(fh) => {
                crate::klog!("[nfs] mountd ok on port {}", port);
                root_fh = Some(fh);
                break;
            }
            Err(e) => {
                last_err = e;
                if e == ENOENT || e == EACCES {
                    /* 导出名被明确拒绝：不必再换端口。 */
                    break;
                }
            }
        }
    }
    let root_fh = match root_fh {
        Some(f) => f,
        None => return last_err,
    };
    crate::klog!("[nfs] root fhandle {} bytes", root_fh.len());

    /* 第四步：根属性（必须是目录）+ 能力协商。 */
    let root = match nfs_getattr(&d, &root_fh) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if root.typ != NF3DIR {
        crate::klog!("[nfs] export root is not a directory (ftype {})", root.typ);
        return ENOTDIR;
    }
    match nfs_fsinfo(&d, &root_fh) {
        Ok((rtmax, wtmax, dtpref, maxfile)) => {
            if rtmax > 0 {
                d.read_max.set(min(rtmax, READ_CHUNK_MAX));
            }
            if wtmax > 0 {
                d.write_max.set(min(wtmax, WRITE_CHUNK_MAX));
            }
            crate::klog!(
                "[nfs] fsinfo rtmax={} wtmax={} dtpref={} maxfile={}",
                rtmax,
                wtmax,
                dtpref,
                maxfile
            );
        }
        Err(e) => {
            /* FSINFO 失败不致命：按保守块长继续。 */
            crate::klog!("[nfs] fsinfo failed {}; using defaults", e);
        }
    }
    match nfs_pathconf(&d, &root_fh) {
        Ok((linkmax, name_max)) => {
            crate::klog!("[nfs] pathconf linkmax={} name_max={}", linkmax, name_max);
            if name_max > 0 && (name_max as usize) < VFS_NAME_MAX {
                /* 服务端名字比 VFS 更短：只告警，写入时由服务端兜底拒绝。 */
                crate::klog!("[nfs] server name limit {} < VFS {}", name_max, VFS_NAME_MAX - 1);
            }
        }
        Err(e) => crate::klog!("[nfs] pathconf failed {}", e),
    }
    match nfs_access(&d, &root_fh, ACCESS3_READ | ACCESS3_LOOKUP) {
        Ok(mask) => {
            crate::klog!("[nfs] root access mask {:#x}", mask);
            if mask & (ACCESS3_READ | ACCESS3_LOOKUP) != (ACCESS3_READ | ACCESS3_LOOKUP) {
                crate::klog!("[nfs] warning: server did not grant read+lookup on root");
            }
        }
        Err(e) => crate::klog!("[nfs] access check failed {}", e),
    }
    match nfs_fsstat(&d, &root_fh) {
        Ok((tbytes, fbytes, tfiles, ffiles)) => crate::klog!(
            "[nfs] fsstat total={}KiB free={}KiB files={} free_files={}",
            tbytes / 1024,
            fbytes / 1024,
            tfiles,
            ffiles
        ),
        Err(e) => crate::klog!("[nfs] fsstat failed {}", e),
    }

    /* 第五步：登记根句柄（根 ino 固定为 1）并挂载。 */
    d.fh_map.borrow_mut().insert(1, root_fh.clone());
    remember_type(&d, 1, NODE_DIR);
    remember_fh(&d, &root_fh);
    crate::klog!(
        "[nfs] root dir mode={:o} nlink={} uid={} gid={}",
        root.mode & 0o7777,
        root.nlink,
        root.uid,
        root.gid
    );

    let data = Box::leak(Box::new(d));
    let data_ptr: *mut NfsData = data;
    let sb: *mut Superblock = Box::into_raw(Box::new(Superblock {
        magic: NFS_MAGIC,
        fs_data: data_ptr as *mut c_void,
        ops: &OPS,
        root_ino: 1,
    }));

    /* 挂载点目录不存在时补建（与 ninep/fuse 同一套做法）。 */
    unsafe {
        let _ = wenkernel_vfs_mkdir(path);
    }
    let rc = unsafe { wenkernel_vfs_mount(path, sb as *mut c_void) };
    if rc != 0 {
        crate::klog!("[nfs] vfs_mount failed {}", rc);
        /* 挂载失败：VFS 没登记过这个 sb，两侧都由本函数回收。 */
        unsafe {
            drop(Box::from_raw(sb));
            drop(Box::from_raw(data_ptr));
        }
        return rc;
    }
    mount_path_store(path);
    G_SB.store(sb, Ordering::Release);
    crate::klog!("[nfs] mounted (root ino 1)");
    0
}

/// 卸载后清理：把 UNSTABLE 写过的 inode 统一 COMMIT 掉。
/// VFS 的 umount 没有后端回调钩子，调用方在 `wenkernel_vfs_umount()` 之后调本函数。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_nfs_release() -> i32 {
    let sb = G_SB.swap(ptr::null_mut(), Ordering::AcqRel);
    mount_path_clear();
    if sb.is_null() {
        return 0;
    }
    if let Some(d) = data_of(sb) {
        let pending: Vec<u64> = d.dirty.borrow().clone();
        for ino in pending {
            match fh_for(d, ino) {
                Ok(fh) => match nfs_commit(d, &fh) {
                    Ok(()) => crate::klog!("[nfs] committed ino {}", ino),
                    Err(e) => crate::klog!("[nfs] commit ino {} failed {}", ino, e),
                },
                Err(e) => crate::klog!("[nfs] commit skipped ino {} ({})", ino, e),
            }
        }
        d.dirty.borrow_mut().clear();
    }
    0
}

/// 自测：先跑纯 XDR 编解码断言，再尽力做一次 127.0.0.1 的真机探路。
///
/// 返回值只由离线断言决定：全过 1，挂 0。网络部分（本机没有 NFS 服务器）只打
/// 日志不改返回值——`-1` 保留给「模块未接线/符号缺失」这种在当前形态下不可能
/// 发生的情形，故实际不会返回 -1。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_nfs_selftest() -> i32 {
    if !xdr_selftest() {
        crate::klog!("[nfs] self-test: xdr layer FAILED");
        return 0;
    }
    crate::klog!("[nfs] self-test: xdr layer PASSED");

    /* 网络探路：没有任何服务器在听时用短预算，别拖慢启动。 */
    match pmap_getport(DEFAULT_SERVER, NFS_PROG, NFS_VERS, PROBE_RETRANSMITS, PROBE_POLLS) {
        Ok(port) => {
            crate::klog!("[nfs] portmapper reports nfs on port {}", port);
            nfs_probe_mount(port);
        }
        Err(e) => crate::klog!(
            "[nfs] no nfs server at 127.0.0.1 ({}); network part skipped",
            e
        ),
    }
    1
}

/// 自测里的真机段：经真实 VFS 挂到 `/nfs_t`，stat / getdents / read 各验一遍再卸掉。
/// 失败只打日志，不影响 selftest 返回值。
fn nfs_probe_mount(nfs_port: u16) {
    const PROBE_MOUNT_PATH: &[u8] = b"/nfs_t\0";
    const VFS_O_DIRECTORY: u64 = 0o200000;

    /* 先做一轮纯协议探路（不碰挂载命名空间），把端口/导出信息打进日志。 */
    crate::klog!("[nfs] probe: nfs port {}", nfs_port);
    let mut mount_ports: Vec<u16> = Vec::with_capacity(3);
    if let Ok(p) = pmap_getport(
        DEFAULT_SERVER,
        MOUNT_PROG,
        MOUNT_VERS,
        PROBE_RETRANSMITS,
        PROBE_POLLS,
    ) {
        mount_ports.push(p);
    }
    for p in [MOUNT_PORT_DEFAULT, NFS_PORT_DEFAULT] {
        if !mount_ports.contains(&p) {
            mount_ports.push(p);
        }
    }
    for p in mount_ports.iter() {
        if mount_mnt(DEFAULT_SERVER, *p, b"/").is_ok() {
            crate::klog!("[nfs] probe: exported \"/\" served by mount port {}", p);
            break;
        }
    }
    /* 端口探路失败也继续走 VFS：mount_at 内部有同样的回退链。 */

    let rc = wenkernel_nfs_mount_at(ptr::null(), ptr::null(), PROBE_MOUNT_PATH.as_ptr());
    if rc != 0 {
        crate::klog!("[nfs] probe: vfs mount failed {}", rc);
        return;
    }
    let mut ok = true;

    let mut a: Attr = unsafe { core::mem::zeroed() };
    let rc = unsafe { wenkernel_vfs_stat(PROBE_MOUNT_PATH.as_ptr(), &mut a) };
    if rc != 0 {
        crate::klog!("[nfs] probe: stat root failed {}", rc);
        ok = false;
    } else if a.typ != NODE_DIR || a.ino != 1 {
        crate::klog!("[nfs] probe: root typ={} ino={} (want dir/1)", a.typ, a.ino);
        ok = false;
    } else {
        crate::klog!(
            "[nfs] probe: root mode={:o} size={} nlink={}",
            a.mode & 0o7777,
            a.size,
            a.nlink
        );
    }

    let fd = unsafe { wenkernel_vfs_open(PROBE_MOUNT_PATH.as_ptr(), VFS_O_DIRECTORY, 0) };
    if fd < 0 {
        crate::klog!("[nfs] probe: open root failed {}", fd);
        ok = false;
    } else {
        let mut index: u64 = 0;
        let mut count: u32 = 0;
        let mut dot_seen = false;
        let mut file_name: Option<Vec<u8>> = None;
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
            if index == 0 && name_buf[0] == b'.' && name_buf[1] == 0 {
                dot_seen = true;
            }
            if typ == NODE_FILE && file_name.is_none() {
                let mut v = Vec::new();
                for &c in name_buf.iter() {
                    if c == 0 {
                        break;
                    }
                    v.push(c);
                }
                file_name = Some(v);
            }
            count += 1;
            index += 1;
            if index > 4096 {
                crate::klog!("[nfs] probe: readdir did not terminate");
                ok = false;
                break;
            }
        }
        if !dot_seen {
            crate::klog!("[nfs] probe: getdents did not synthesize '.'");
            ok = false;
        }
        crate::klog!("[nfs] probe: getdents entries={}", count);
        let _ = unsafe { wenkernel_vfs_close(fd) };

        /* 有普通文件就读 64 字节，验证 READ 通路（含短读循环）。 */
        if let Some(name) = file_name {
            let mut p: Vec<u8> = Vec::with_capacity(PROBE_MOUNT_PATH.len() + name.len());
            p.extend_from_slice(&PROBE_MOUNT_PATH[..PROBE_MOUNT_PATH.len() - 1]);
            p.push(b'/');
            p.extend_from_slice(&name);
            p.push(0);
            let ffd = unsafe { wenkernel_vfs_open(p.as_ptr(), 0, 0) };
            if ffd < 0 {
                crate::klog!(
                    "[nfs] probe: open {} failed {}",
                    core::str::from_utf8(&name).unwrap_or("?"),
                    ffd
                );
                ok = false;
            } else {
                let mut buf = [0u8; 64];
                let n = unsafe { wenkernel_vfs_read(ffd, buf.as_mut_ptr(), 64) };
                crate::klog!("[nfs] probe: read returned {}", n);
                if n < 0 {
                    ok = false;
                }
                let _ = unsafe { wenkernel_vfs_close(ffd) };
            }
        }
    }

    let rc = unsafe { wenkernel_vfs_umount(PROBE_MOUNT_PATH.as_ptr()) };
    if rc != 0 {
        crate::klog!("[nfs] probe: umount failed {}", rc);
        ok = false;
    }
    let _ = wenkernel_nfs_release();
    crate::klog!("[nfs] probe: {} via VFS", if ok { "PASS" } else { "FAIL" });
}

