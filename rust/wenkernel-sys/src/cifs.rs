// SPDX-License-Identifier: GPL-3.0-or-later
//! CIFS/SMB2 客户端文件系统后端（SMB 2.1 / 3.0.2 子集，NTLMv2 认证）。
//!
//! 契约见 `docs/storage_backends.md`：14 个 `InodeOps` 回调、`Attr` 96 字节、
//! 网络后端复用 `net/socket.h` 的 TCP ABI 与 `wenkernel_net_poll_once()` 驱动轮询。
//! 传输层 = TCP:445 + 4 字节 NetBIOS Session 头（`0x00` + 大端 24 位长度），
//! 单请求停等、自增 `MessageId`、`CreditCharge=1/CreditRequest=1`、
//! 单次读写上限 64 KiB（超出切块）。密码学件全部走 `crate::crypto`
//! （md4 / hmac_md5），本文件不自己实现任何原语。
//!
//! ## 与任务书描述/常规实现的偏差（按影响排序，必读）
//!
//! 1. **ino 的「父 FileId」改用父 ino 的 8 字节小端编码**。任务书要求
//!    「父 FileId + 名字」做 FNV-1a，但 SMB2 的 FileId 是每次 CREATE 新分配、
//!    CLOSE 后立即失效的句柄值，而 VFS 回调无状态、必须「开-用-关」（不缓存
//!    FileId 才不会泄漏句柄），因此父 FileId 不可能在两次回调之间复用。
//!    这里把父标识换成父 ino 的小端 8 字节（稳定、可跨请求），哈希仍是
//!    `FNV-1a(父标识 ‖ 名字)`；`BTreeMap<u64, (Vec<u8>, String)>` 的形态照任务书
//!    保留（键 = ino，值 = (父标识, 名字)）。另挂一张 `(父 ino, 名字) → ino`
//!    的索引表：一是让同名多次 lookup 恒得同一 ino，二是哈希碰撞与 rename
//!    保 ino 时能把 ino 与「父 + 名字」解耦。
//! 2. **rename 保留 ino**（Linux 语义）：就地改写索引项与 nodes 表里的
//!    父标识/名字，不重新哈希，已打开的 fd 不会因为改名而指向不存在的 ino。
//! 3. **NTLMv2 的 FILETIME 用真实时间**（`crate::time::unix_now()`），不是
//!    固定的 0；只有无 RTC（boot epoch = 0）时才退化为固定的 0。
//! 4. **client challenge 用 `crate::rand::fill`**（全局 xorshift，非密码学安全）。
//! 5. **不做签名**：服务端在 NEGOTIATE 里把 SecurityMode 置 `REQUIRED(0x2)` 时
//!    直接返 `-EOPNOTSUPP`；只置 `ENABLED(0x1)` 时打一行日志继续（不校验服务端
//!    签名，也不给请求签名）。
//! 6. **裸 NTLMSSP，不套 SPNEGO**（不发 NegTokenInit、不解析 NegTokenResp）：
//!    只认 SecurityBuffer 以 `"NTLMSSP\0"` 开头的服务端应答。只接受 SPNEGO 的
//!    Windows 服务端会失败，Samba 一类直接吃裸 NTLMSSP 的可以。
//! 7. **NTLMv2 blob 在 TargetInfo 之后再补 4 字节 0**（任务书要求）。MS-NLMP
//!    的 `temp` 以 AV 对的 EOL(4 字节 0) 收尾，而服务端自己的 TargetInfo 已经
//!    带 EOL，所以线上 blob 尾部会比规范例子多 4 个 0；解析方遇 EOL 即停，兼容。
//! 8. **无符号链接 / mknod / xattr**：`link` 恒 `-EOPNOTSUPP`，四个 xattr 回调
//!    置 NULL，`create` 只支持 `NODE_DIR` 与 `NODE_FILE`。
//! 9. **chmod/chown 返 `-EOPNOTSUPP`**：SMB 没有 POSIX 权限位；getattr 的 mode
//!    由属性推导（目录 `0755`、文件 `0644`），uid/gid 恒 0。
//! 10. **readdir 每次从目录头顺序扫到 index**（O(n)，与 `ninep.rs` 同款做法）：
//!    每次回调新开目录句柄，服务端的枚举位置因此天然从 0 开始。
//! 11. **单连接单挂载**：一次 `mount` 建一条 TCP 连接，全局只记最后一个 sb
//!     （`wenkernel_cifs_release()` 断开并清理）。多挂载需要改成 per-sb 连接池。
//! 12. **未实现**：消息签名/校验、SMB3 加密与压缩、DFS 引用、多通道、
//!     大 MTU（只用 64 KiB 上限切块）、代理对（非 BMP 名字打日志跳过）、
//!     QUERY_DIRECTORY 的 FileIdFull/FileNames 类、硬链接、重连（会话过期只报错）。
//!
//! 日志一律 `[cifs] ...` 前缀，只出现在错误与一次性告警路径上。

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::cmp::min;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

use crate::crypto::{hmac_md5, md4};
use crate::fsabi::{
    Attr, InodeOps, Setattr, Superblock, ATTR_ATIME, ATTR_GID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE,
    ATTR_UID, NODE_DIR, NODE_FILE,
};

unsafe extern "C" {
    /* net/socket.h —— IPv4 地址是 host 字节序，超时是「poll 次数」预算。 */
    fn wenkernel_net_socket(domain: i64, typ: i64, protocol: i64) -> i64;
    fn wenkernel_net_connect(id: i64, address: u32, port: u16, timeout_polls: u32) -> i64;
    fn wenkernel_net_send(id: i64, data: *const u8, length: u32, timeout_polls: u32) -> i64;
    fn wenkernel_net_recv(
        id: i64,
        buffer: *mut u8,
        capacity: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_close(id: i64) -> i64;
    fn wenkernel_net_poll_once();
    /* kernel/fs/vfs.h */
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
}

/* ---------------- 错误码（负） ---------------- */

const ENOENT: i32 = -2;
const EIO: i32 = -5;
const EAGAIN: i32 = -11;
const EACCES: i32 = -13;
const EEXIST: i32 = -17;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const EROFS: i32 = -30;
const ENAMETOOLONG: i32 = -36;
const ENOTEMPTY: i32 = -39;
const EPROTO: i32 = -71;
const EOPNOTSUPP: i32 = -95;
const ETIMEDOUT: i32 = -110;
/// 重挂门禁用的正值常量（调用点写 `-EBUSY`），与 VFS 的 errno 数值一致。
const EBUSY: i32 = 16;

/* ---------------- 常量 ---------------- */

/// 超级块 magic（VFS 只当后端标识，不参与分派）。
const CIFS_MAGIC: u64 = 0x4349_4653_0000_0001;
/// 根 ino 对应 share 根（路径为空串）。
const ROOT_INO: u64 = 1;
/// VFS 名字上限（含 NUL），与 `fsabi` 侧 `WENKERNEL_NAME_MAX` 对齐。
const VFS_NAME_MAX: usize = 256;
/// ino 链的最大深度（防御畸形索引表成环）。
const MAX_DEPTH: usize = 64;

/// 单条 SMB2 消息（含头）的硬上限，超过视为协议错误（防一条报文吃光堆）。
const MAX_FRAME: usize = 1 << 20;
/// 单次读/写/查询的数据上限：任务书要求 64 KiB 切块。
const MAX_IO: u32 = 64 * 1024;
/// QUERY_DIRECTORY 的输出缓冲（一次拿多条目录项）。
const DIR_BUF: u32 = 8 * 1024;
/// 连接阶段的 poll 预算（与 syscall 层 socket 超时同量级）。
const CONNECT_POLLS: u32 = 5_000_000;
/// 单次 send/recv 的 poll 预算。
const IO_POLLS: u32 = 2_000_000;
/// `-EAGAIN` 重试上限（正常情况下 C 层阻塞语义不会返回它）。
const MAX_SPINS: u32 = 8;

const SMB2_HEADER_LEN: usize = 64;
const SMB2_SIG: [u8; 4] = [0xFE, b'S', b'M', b'B'];
const SMB2_DIALECT_210: u16 = 0x0210;
const SMB2_DIALECT_302: u16 = 0x0302;
/// NEGOTIATE 的 SecurityMode：签名可用但不要求。
const SMB2_SECMODE_ENABLED: u16 = 0x0001;
const SMB2_SECMODE_REQUIRED: u16 = 0x0002;

/* SMB2 命令号 */
const CMD_NEGOTIATE: u16 = 0x0000;
const CMD_SESSION_SETUP: u16 = 0x0001;
const CMD_TREE_CONNECT: u16 = 0x0003;
const CMD_CREATE: u16 = 0x0005;
const CMD_CLOSE: u16 = 0x0006;
const CMD_FLUSH: u16 = 0x0007;
const CMD_READ: u16 = 0x0008;
const CMD_WRITE: u16 = 0x0009;
const CMD_QUERY_DIRECTORY: u16 = 0x000E;
const CMD_QUERY_INFO: u16 = 0x0010;
const CMD_SET_INFO: u16 = 0x0011;

/* NTSTATUS */
const STATUS_SUCCESS: u32 = 0x0000_0000;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;
const STATUS_WRONG_PASSWORD: u32 = 0xC000_006A;
const STATUS_ACCOUNT_RESTRICTION: u32 = 0xC000_006F;
const STATUS_PASSWORD_EXPIRED: u32 = 0xC000_0071;
const STATUS_ACCOUNT_DISABLED: u32 = 0xC000_0072;
const STATUS_DISK_FULL: u32 = 0xC000_007F;
const STATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;
const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
const STATUS_USER_SESSION_DELETED: u32 = 0xC000_0203;
const STATUS_ACCOUNT_LOCKED_OUT: u32 = 0xC000_0234;
const STATUS_NETWORK_SESSION_EXPIRED: u32 = 0xC000_035C;
const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;

/* CreateDisposition（MS-SMB2 2.2.13.1.1）。当前只用 FILE_OPEN（打开既有）与
 * FILE_CREATE（新建，撞名 EEXIST）；其余三个保留为完整枚举，日后要支持
 * 「打开或创建 / 覆盖」时直接可用，故标注 dead_code。 */
#[allow(dead_code)]
const FILE_SUPERSEDE: u32 = 0;
const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
#[allow(dead_code)]
const FILE_OPEN_IF: u32 = 3;
#[allow(dead_code)]
const FILE_OVERWRITE: u32 = 4;
#[allow(dead_code)]
const FILE_OVERWRITE_IF: u32 = 5;

/* CreateOptions */
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;

/* DesiredAccess（MS-SMB2 2.2.13.1.1 的取值组合） */
const ACC_READ_DATA: u32 = 0x0000_0001;
const ACC_WRITE_DATA: u32 = 0x0000_0002;
const ACC_APPEND_DATA: u32 = 0x0000_0004;
const ACC_READ_EA: u32 = 0x0000_0008;
const ACC_READ_ATTRIBUTES: u32 = 0x0000_0080;
const ACC_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const ACC_DELETE: u32 = 0x0001_0000;
const ACC_READ_CONTROL: u32 = 0x0002_0000;
const ACC_SYNCHRONIZE: u32 = 0x0010_0000;
/// 只读属性 + 只读句柄（stat / lookup 用）。
const ACCESS_STAT: u32 =
    ACC_SYNCHRONIZE | ACC_READ_ATTRIBUTES | ACC_READ_CONTROL;
const ACCESS_READ: u32 = ACCESS_STAT | ACC_READ_DATA | ACC_READ_EA;
const ACCESS_WRITE: u32 = ACC_SYNCHRONIZE
    | ACC_READ_ATTRIBUTES
    | ACC_WRITE_ATTRIBUTES
    | ACC_WRITE_DATA
    | ACC_APPEND_DATA
    | ACC_READ_CONTROL;
const ACCESS_DELETE: u32 = ACC_SYNCHRONIZE | ACC_DELETE | ACC_READ_ATTRIBUTES | ACC_READ_CONTROL;
const SHARE_ALL: u32 = 0x0000_0007;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

/* QUERY_INFO / SET_INFO 的 InfoType 字段（SMB2_0_INFO_*）。 */
const INFO_FILE: u8 = 0x01;

/* FileInformationClass */
const FILE_BASIC_INFORMATION: u8 = 0x04;
const FILE_STANDARD_INFORMATION: u8 = 0x05;
const FILE_RENAME_INFORMATION: u8 = 0x0A;
const FILE_DISPOSITION_INFORMATION: u8 = 0x0D;
const FILE_END_OF_FILE_INFORMATION: u8 = 0x14;
const FILE_ID_BOTH_DIRECTORY_INFORMATION: u8 = 0x25;

/* FSCC 里 FileIdBothDirectoryInformation 的布局（单位：字节）：
 * 0 NextEntryOffset / 4 FileIndex / 8..56 四个时间戳与两个大小 /
 * 56 FileAttributes / 60 FileNameLength / 64 EaSize / 68 ShortNameLength /
 * 69 Reserved / 70..94 ShortName(24) / 94..102 FileId / 102.. FileName。
 * 注意文件名**不在** 94，而是跨过 8 字节 FileId 之后。 */
const DIR_ENTRY_FIXED: usize = 94;
const DIR_ENTRY_NAME_OFF: usize = 102;

/* NTLMSSP */
const NTLM_SIG: [u8; 8] = *b"NTLMSSP\0";
const NTLM_TYPE1: u32 = 1;
const NTLM_TYPE2: u32 = 2;
const NTLM_TYPE3: u32 = 3;
/// NEGOTIATE_UNICODE | REQUEST_TARGET | NEGOTIATE_NTLM |
/// NEGOTIATE_EXTENDED_SESSIONSECURITY。
///
/// 不置 `NEGOTIATE_OEM_DOMAIN_SUPPLIED`/`NEGOTIATE_OEM_WORKSTATION_SUPPLIED`：
/// 那两个位声明 domain/workstation 是 OEM 字节串，与 UNICODE 位互相矛盾
/// （本后端一律发 UTF-16LE）。
const NTLM_FLAGS_TYPE1: u32 = 0x0008_0205;
const NTLM_FLAG_UNICODE: u32 = 0x0000_0001;
const NTLM_FLAG_NTLM: u32 = 0x0000_0200;
const NTLM_FLAG_EXTENDED_SESS: u32 = 0x0008_0000;
/// Type3 只沿袭「Unicode + NTLM + 扩展会话安全」，不带 SIGN/KEY_EXCH
/// （否则必须塞 session key 与 MIC，超出本后端范围）。
const NTLM_FLAGS_TYPE3: u32 = NTLM_FLAG_UNICODE | NTLM_FLAG_NTLM | NTLM_FLAG_EXTENDED_SESS;
const NTLM_WORKSTATION: &str = "wenkernel";
/// 1601-01-01 到 1970-01-01 的秒数（FILETIME ↔ Unix 偏移）。
const FILETIME_UNIX_DIFF: i64 = 11_644_473_600;

/* ---------------- 小工具：小端编解码 ---------------- */

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
/// 绝对偏移取小端值（越界返 0；调用方对长度已做过检查）。
fn le16(b: &[u8], off: usize) -> u16 {
    if off + 2 > b.len() {
        return 0;
    }
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le32(b: &[u8], off: usize) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn le64(b: &[u8], off: usize) -> u64 {
    if off + 8 > b.len() {
        return 0;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(t)
}

/// 有界读器：所有解析都从这里过，越界一律 `[cifs]` 日志 + `-EIO`。
struct Rd<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Rd { b, o: 0 }
    }
    fn need(&self, n: usize) -> Result<(), i32> {
        if self.o.saturating_add(n) > self.b.len() {
            crate::klog!(
                "[cifs] short reply: need {} at {} of {}",
                n,
                self.o,
                self.b.len()
            );
            return Err(EIO);
        }
        Ok(())
    }
    fn u8(&mut self) -> Result<u8, i32> {
        self.need(1)?;
        let v = self.b[self.o];
        self.o += 1;
        Ok(v)
    }
    fn u16(&mut self) -> Result<u16, i32> {
        self.need(2)?;
        let v = u16::from_le_bytes([self.b[self.o], self.b[self.o + 1]]);
        self.o += 2;
        Ok(v)
    }
    fn u32(&mut self) -> Result<u32, i32> {
        self.need(4)?;
        let mut t = [0u8; 4];
        t.copy_from_slice(&self.b[self.o..self.o + 4]);
        self.o += 4;
        Ok(u32::from_le_bytes(t))
    }
    fn u64(&mut self) -> Result<u64, i32> {
        self.need(8)?;
        let mut t = [0u8; 8];
        t.copy_from_slice(&self.b[self.o..self.o + 8]);
        self.o += 8;
        Ok(u64::from_le_bytes(t))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        self.need(n)?;
        let s = &self.b[self.o..self.o + n];
        self.o += n;
        Ok(s)
    }
}

/// 从响应帧里按「相对 SMB2 头基址」的偏移取一段（DataOffset 等字段的语义）。
fn frame_at(frame: &[u8], off: usize, len: usize) -> Result<&[u8], i32> {
    let end = off.saturating_add(len);
    if end > frame.len() || end < off {
        crate::klog!("[cifs] frame slice {}..{} out of {}", off, end, frame.len());
        return Err(EIO);
    }
    Ok(&frame[off..end])
}

/* ---------------- 传输层：TCP + NetBIOS Session 头 ---------------- */

/// 加 4 字节 NetBIOS Session 头（`0x00` + 大端 24 位长度）。
fn wrap_frame(body: &[u8]) -> Result<Vec<u8>, i32> {
    let n = body.len();
    if n == 0 || n > 0x00FF_FFFF {
        crate::klog!("[cifs] bad frame length {}", n);
        return Err(EINVAL);
    }
    let mut out = Vec::with_capacity(4 + n);
    out.push(0x00);
    out.push(((n >> 16) & 0xFF) as u8);
    out.push(((n >> 8) & 0xFF) as u8);
    out.push((n & 0xFF) as u8);
    out.extend_from_slice(body);
    Ok(out)
}

/// 解析 4 字节 NetBIOS Session 头里的长度（类型必须是 0x00）。
fn parse_frame_len(hdr: &[u8; 4]) -> Result<usize, i32> {
    if hdr[0] != 0x00 {
        crate::klog!("[cifs] netbios header type {:#x}", hdr[0]);
        return Err(EPROTO);
    }
    let n = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
    if n < SMB2_HEADER_LEN || n > MAX_FRAME {
        crate::klog!("[cifs] netbios length {} rejected", n);
        return Err(EPROTO);
    }
    Ok(n)
}

/// 解析点分十进制 IPv4（host 字节序）；`localhost` 与空串走 127.0.0.1。
fn parse_ipv4(s: &str) -> Option<u32> {
    if s.is_empty() || s == "localhost" {
        return Some(0x7F00_0001);
    }
    let bytes = s.as_bytes();
    let mut parts = [0u32; 4];
    let mut idx = 0usize;
    let mut cur: u32 = 0;
    let mut digits = 0u32;
    for &c in bytes {
        if c == b'.' {
            if digits == 0 || idx >= 3 {
                return None;
            }
            parts[idx] = cur;
            idx += 1;
            cur = 0;
            digits = 0;
        } else if c.is_ascii_digit() {
            cur = cur * 10 + (c - b'0') as u32;
            digits += 1;
            if cur > 255 || digits > 3 {
                return None;
            }
        } else {
            return None;
        }
    }
    if idx != 3 || digits == 0 {
        return None;
    }
    parts[3] = cur;
    let mut ip: u32 = 0;
    for p in parts {
        ip = (ip << 8) | (p & 0xFF);
    }
    Some(ip)
}

/// 建 TCP 连接（host 字节序地址）。失败返回负 errno（-ENETDOWN/-ETIMEDOUT 等）。
fn tcp_open(ip: u32, port: u16) -> Result<i64, i32> {
    /* AF_INET = 2、SOCK_STREAM = 1、protocol = 0（Linux 取值，socket.cpp 直取）。 */
    let sock = unsafe { wenkernel_net_socket(2, 1, 0) };
    if sock < 0 {
        crate::klog!("[cifs] socket() failed: {}", sock);
        return Err(sock as i32);
    }
    let rc = unsafe { wenkernel_net_connect(sock, ip, port, CONNECT_POLLS) };
    if rc < 0 {
        crate::klog!("[cifs] connect {:#x}:{} failed: {}", ip, port, rc);
        unsafe {
            wenkernel_net_close(sock);
        }
        return Err(rc as i32);
    }
    Ok(sock)
}

/// 把 `buf` 全部发出（C 层阻塞语义，短写续传）。
fn tcp_send_all(sock: i64, buf: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    let mut spins = 0u32;
    while off < buf.len() {
        let rest = &buf[off..];
        let want = min(rest.len(), MAX_FRAME) as u32;
        let rc = unsafe { wenkernel_net_send(sock, rest.as_ptr(), want, IO_POLLS) };
        if rc > 0 {
            off += rc as usize;
            spins = 0;
            continue;
        }
        if rc < 0 && (rc as i32) == EAGAIN {
            spins += 1;
            if spins > MAX_SPINS {
                crate::klog!("[cifs] send stalled (EAGAIN)");
                return Err(ETIMEDOUT);
            }
            unsafe { wenkernel_net_poll_once() };
            continue;
        }
        if rc == 0 {
            crate::klog!("[cifs] send returned 0");
            return Err(EIO);
        }
        crate::klog!("[cifs] send failed: {}", rc);
        return Err(rc as i32);
    }
    Ok(())
}

/// 读满 `buf`（短读循环）；对端关闭或报错一律失败。
fn tcp_recv_exact(sock: i64, buf: &mut [u8]) -> Result<(), i32> {
    let mut off = 0usize;
    let mut spins = 0u32;
    while off < buf.len() {
        let want = min(buf.len() - off, MAX_FRAME) as u32;
        let mut got: u32 = 0;
        let rc = unsafe {
            wenkernel_net_recv(
                sock,
                buf.as_mut_ptr().add(off),
                want,
                &mut got as *mut u32,
                IO_POLLS,
            )
        };
        if rc < 0 {
            if (rc as i32) == EAGAIN {
                spins += 1;
                if spins > MAX_SPINS {
                    crate::klog!("[cifs] recv stalled (EAGAIN)");
                    return Err(ETIMEDOUT);
                }
                unsafe { wenkernel_net_poll_once() };
                continue;
            }
            crate::klog!("[cifs] recv failed: {}", rc);
            return Err(rc as i32);
        }
        if got == 0 {
            crate::klog!("[cifs] peer closed the smb connection");
            return Err(EIO);
        }
        off += got as usize;
        spins = 0;
    }
    Ok(())
}

/// 读一条 SMB2 消息（先 4 字节 NetBIOS 头，再读满长度）。
fn recv_frame(sock: i64) -> Result<Vec<u8>, i32> {
    let mut hdr = [0u8; 4];
    tcp_recv_exact(sock, &mut hdr)?;
    let n = parse_frame_len(&hdr)?;
    let mut body = Vec::new();
    body.resize(n, 0u8);
    tcp_recv_exact(sock, &mut body)?;
    Ok(body)
}

/* ---------------- 会话状态 ---------------- */

/// 一个挂载点的全部运行时状态。VFS 回调无状态，一切都在这里。
struct CifsData {
    /// TCP socket 句柄（-1 = 已断开）。
    sock: Cell<i64>,
    /// 自增 MessageId。
    msg_id: Cell<u64>,
    /// SESSION_SETUP 成功的 SessionId。
    session_id: Cell<u64>,
    /// TREE_CONNECT 成功的 TreeId。
    tree_id: Cell<u32>,
    /// 服务端协商出的单次读/写上限（已按 64 KiB 截断）。
    max_read: Cell<u32>,
    max_write: Cell<u32>,
    /// ino → (父标识, 名字)：任务书要求的定位表。
    nodes: RefCell<BTreeMap<u64, (Vec<u8>, String)>>,
    /// (父 ino, 名字) → ino：O(log n) 反查，保证同名恒得同一 ino。
    index: RefCell<BTreeMap<(u64, String), u64>>,
    /// 一次性告警位掩码（避免刷屏）。
    warned: Cell<u32>,
}

const WARN_SURROGATE: u32 = 1 << 0;
const WARN_LONG_NAME: u32 = 1 << 1;
const WARN_SIGNING: u32 = 1 << 2;
const WARN_SESSION: u32 = 1 << 3;

impl CifsData {
    fn new(sock: i64) -> Self {
        CifsData {
            sock: Cell::new(sock),
            msg_id: Cell::new(0),
            session_id: Cell::new(0),
            tree_id: Cell::new(0),
            max_read: Cell::new(MAX_IO),
            max_write: Cell::new(MAX_IO),
            nodes: RefCell::new(BTreeMap::new()),
            index: RefCell::new(BTreeMap::new()),
            warned: Cell::new(0),
        }
    }

    fn warn_once(&self, bit: u32, msg: &str) {
        if self.warned.get() & bit == 0 {
            self.warned.set(self.warned.get() | bit);
            crate::klog!("[cifs] {}", msg);
        }
    }

    fn close(&self) {
        let sock = self.sock.get();
        if sock >= 0 {
            self.sock.set(-1);
            unsafe {
                wenkernel_net_close(sock);
            }
        }
    }
}

/// 状态到 errno 的映射（任务书表 + 几个常见登录失败）。
fn map_status(s: u32) -> i32 {
    match s {
        STATUS_SUCCESS => 0,
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => ENOENT,
        STATUS_OBJECT_NAME_COLLISION => EEXIST,
        STATUS_ACCESS_DENIED
        | STATUS_LOGON_FAILURE
        | STATUS_WRONG_PASSWORD
        | STATUS_ACCOUNT_RESTRICTION
        | STATUS_PASSWORD_EXPIRED
        | STATUS_ACCOUNT_DISABLED
        | STATUS_ACCOUNT_LOCKED_OUT => EACCES,
        STATUS_NOT_A_DIRECTORY => ENOTDIR,
        STATUS_FILE_IS_A_DIRECTORY => EISDIR,
        STATUS_DIRECTORY_NOT_EMPTY => ENOTEMPTY,
        STATUS_DISK_FULL => ENOSPC,
        STATUS_MEDIA_WRITE_PROTECTED => EROFS,
        STATUS_NOT_SUPPORTED => EOPNOTSUPP,
        STATUS_INVALID_PARAMETER => EINVAL,
        _ => EIO,
    }
}

/// 一条已收到的响应：`status` 与整帧（含 64 字节头）。
struct Reply {
    status: u32,
    frame: Vec<u8>,
}

impl Reply {
    /// 响应体（头之后的全部字节）。
    fn body(&self) -> &[u8] {
        &self.frame[SMB2_HEADER_LEN..]
    }
    fn tree_id(&self) -> u32 {
        le32(&self.frame, 36)
    }
    fn session_id(&self) -> u64 {
        le64(&self.frame, 40)
    }
}

/// 组装 64 字节 SMB2 头。
fn smb2_header(out: &mut Vec<u8>, cmd: u16, mid: u64, tree: u32, session: u64) {
    out.extend_from_slice(&SMB2_SIG);
    put_u16(out, SMB2_HEADER_LEN as u16); /* StructureSize */
    put_u16(out, 1); /* CreditCharge */
    put_u32(out, 0); /* Status / ChannelSequence */
    put_u16(out, cmd);
    put_u16(out, 1); /* CreditRequest */
    put_u32(out, 0); /* Flags：请求方不置 SERVER_TO_REDIR/SIGNED */
    put_u32(out, 0); /* NextCommand */
    put_u64(out, mid);
    put_u32(out, 0); /* Reserved / ProcessId */
    put_u32(out, tree);
    put_u64(out, session);
    out.extend_from_slice(&[0u8; 16]); /* Signature：不签名 */
}

const _: () = assert!(SMB2_HEADER_LEN == 64);

/// 发一条请求并收一条响应。**不做 status 判定**（SESSION_SETUP 要读
/// `STATUS_MORE_PROCESSING_REQUIRED`、QUERY_DIRECTORY 要读
/// `STATUS_NO_MORE_FILES`），只在传输/协议层面失败时返回 `Err`。
fn exchange(d: &CifsData, cmd: u16, body: &[u8], tree: u32, session: u64) -> Result<Reply, i32> {
    let sock = d.sock.get();
    if sock < 0 {
        return Err(EIO);
    }
    let mid = d.msg_id.get().wrapping_add(1);
    d.msg_id.set(mid);
    let mut msg = Vec::with_capacity(SMB2_HEADER_LEN + body.len());
    smb2_header(&mut msg, cmd, mid, tree, session);
    msg.extend_from_slice(body);
    let framed = wrap_frame(&msg)?;
    tcp_send_all(sock, &framed)?;
    let frame = recv_frame(sock)?;
    if frame.len() < SMB2_HEADER_LEN {
        crate::klog!("[cifs] reply shorter than header: {}", frame.len());
        return Err(EPROTO);
    }
    if frame[0..4] != SMB2_SIG {
        crate::klog!("[cifs] bad reply signature");
        return Err(EPROTO);
    }
    let rcmd = le16(&frame, 12);
    if rcmd != cmd {
        crate::klog!("[cifs] reply command {:#x} != {:#x}", rcmd, cmd);
        return Err(EPROTO);
    }
    let rmid = le64(&frame, 24);
    if rmid != mid {
        crate::klog!("[cifs] reply message id {} != {}", rmid, mid);
        return Err(EPROTO);
    }
    let status = le32(&frame, 8);
    if status != STATUS_SUCCESS
        && status != STATUS_NO_MORE_FILES
        && status != STATUS_MORE_PROCESSING_REQUIRED
        && status != STATUS_OBJECT_NAME_NOT_FOUND
        && status != STATUS_OBJECT_PATH_NOT_FOUND
        && status != STATUS_OBJECT_NAME_COLLISION
    {
        crate::klog!("[cifs] cmd {:#x} status {:#010x}", cmd, status);
    }
    if status == STATUS_NETWORK_SESSION_EXPIRED || status == STATUS_USER_SESSION_DELETED {
        d.warn_once(WARN_SESSION, "session expired; remount required");
    }
    Ok(Reply { status, frame })
}

/// `status == 0` 才算成功，其余走 errno 映射。
fn require_ok(r: &Reply) -> Result<(), i32> {
    if r.status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(map_status(r.status))
    }
}

/* ---------------- 名字编解码（UTF-8 ↔ UTF-16LE） ---------------- */

/// UTF-8 → UTF-16LE。ASCII 快路径 + BMP 三字节；**代理对（4 字节序列）打日志
/// 跳过**（SMB 侧文件名理论上可用，本后端只做 BMP，见文件头偏差 12）。
fn utf16le_of(s: &[u8], d: &CifsData) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        let cp: u32;
        let adv: usize;
        if b < 0x80 {
            cp = b as u32;
            adv = 1;
        } else if b & 0xE0 == 0xC0 && i + 1 < s.len() && (s[i + 1] & 0xC0) == 0x80 {
            cp = (((b & 0x1F) as u32) << 6) | ((s[i + 1] & 0x3F) as u32);
            adv = 2;
        } else if b & 0xF0 == 0xE0
            && i + 2 < s.len()
            && (s[i + 1] & 0xC0) == 0x80
            && (s[i + 2] & 0xC0) == 0x80
        {
            cp = (((b & 0x0F) as u32) << 12)
                | (((s[i + 1] & 0x3F) as u32) << 6)
                | ((s[i + 2] & 0x3F) as u32);
            adv = 3;
        } else if b & 0xF8 == 0xF0 {
            /* 代理对：日志跳过（每个文件名只告警一次足够，这里直接丢码点）。 */
            d.warn_once(WARN_SURROGATE, "non-BMP name skipped (surrogate pair)");
            i += 4;
            continue;
        } else {
            /* 非法字节：当单字节处理，不 panic。 */
            cp = b as u32;
            adv = 1;
        }
        out.extend_from_slice(&(cp as u16).to_le_bytes());
        i += adv;
    }
    out
}

/// UTF-16LE → UTF-8。BMP 之外（代理对）跳过并告警一次。
fn utf8_of_utf16le(b: &[u8], d: &CifsData) -> String {
    let mut out = String::with_capacity(b.len() / 2);
    let mut i = 0usize;
    while i + 1 < b.len() {
        let u = u16::from_le_bytes([b[i], b[i + 1]]);
        i += 2;
        if (0xD800..=0xDBFF).contains(&u) {
            d.warn_once(WARN_SURROGATE, "non-BMP name skipped (surrogate pair)");
            i += 2; /* 丢掉低代理项 */
            continue;
        }
        if (0xDC00..=0xDFFF).contains(&u) {
            continue;
        }
        if let Some(c) = core::char::from_u32(u as u32) {
            out.push(c);
        }
    }
    out
}

/* ---------------- FILETIME ↔ Unix ---------------- */

/// Unix (sec, nsec) → FILETIME（100ns 粒度，1601 起算）。sec <= 0（无 RTC）返 0。
fn filetime_from_unix(sec: i64, nsec: u64) -> u64 {
    if sec <= 0 {
        return 0;
    }
    (sec as u64 + FILETIME_UNIX_DIFF as u64)
        .saturating_mul(10_000_000)
        .saturating_add(nsec / 100)
}

/// FILETIME → Unix (sec, nsec)；0 视为「未设置」，返 (0, 0)。
fn unix_from_filetime(ft: u64) -> (i64, u64) {
    if ft == 0 {
        return (0, 0);
    }
    let secs = (ft / 10_000_000) as i64 - FILETIME_UNIX_DIFF;
    let nsec = (ft % 10_000_000) * 100;
    (secs, nsec)
}

/// 当前 FILETIME：优先真实时间（RTC boot epoch + uptime），无 RTC 时退化 0。
fn filetime_now() -> u64 {
    let (sec, nsec) = crate::time::unix_now();
    filetime_from_unix(sec, nsec)
}

/* ---------------- NTLMSSP（依据 MS-NLMP 公开规范） ---------------- */

/// 服务端 Type2 里本后端要用的三项。
struct NtlmType2 {
    flags: u32,
    server_challenge: [u8; 8],
    target_info: Vec<u8>,
}

/// Type1（NEGOTIATE_MESSAGE）：32 字节固定头 + domain/workstation（UTF-16LE）。
fn ntlmssp_type1(domain: &str, workstation: &str) -> Vec<u8> {
    /* Type1 不做字面量检查的编解码件，用一次性的哑数据避免多传参数。 */
    let dummy = CifsData::new(-1);
    let dom = utf16le_of(domain.as_bytes(), &dummy);
    let ws = utf16le_of(workstation.as_bytes(), &dummy);
    let mut b = Vec::with_capacity(32 + dom.len() + ws.len());
    b.extend_from_slice(&NTLM_SIG);
    put_u32(&mut b, NTLM_TYPE1);
    put_u32(&mut b, NTLM_FLAGS_TYPE1);
    put_u16(&mut b, dom.len() as u16);
    put_u16(&mut b, dom.len() as u16);
    put_u32(&mut b, 32);
    put_u16(&mut b, ws.len() as u16);
    put_u16(&mut b, ws.len() as u16);
    put_u32(&mut b, 32 + dom.len() as u32);
    b.extend_from_slice(&dom);
    b.extend_from_slice(&ws);
    b
}

/// 解析 Type2（CHALLENGE_MESSAGE）：取 ServerChallenge 与 TargetInfo。
///
/// 固定头 48 字节（sig 8 + type 4 + TargetNameFields 8 + Flags 4 +
/// ServerChallenge 8 + Reserved 8 + TargetInfoFields 8），Version/MIC 是否
/// 存在由各 Field 自带的 offset 决定，所以直接按 offset 取值，不猜版本。
fn parse_type2(buf: &[u8]) -> Result<NtlmType2, i32> {
    if buf.len() < 48 {
        crate::klog!("[cifs] ntlm type2 too short: {}", buf.len());
        return Err(EPROTO);
    }
    if buf[0..8] != NTLM_SIG {
        crate::klog!("[cifs] ntlm type2 bad signature");
        return Err(EPROTO);
    }
    if le32(buf, 8) != NTLM_TYPE2 {
        crate::klog!("[cifs] ntlm message type {} != 2", le32(buf, 8));
        return Err(EPROTO);
    }
    let flags = le32(buf, 20);
    if flags & NTLM_FLAG_NTLM == 0 {
        crate::klog!("[cifs] server does not offer NTLM; unsupported");
        return Err(EOPNOTSUPP);
    }
    let mut sc = [0u8; 8];
    sc.copy_from_slice(&buf[24..32]);
    let ti_len = le16(buf, 40) as usize;
    let ti_off = le32(buf, 44) as usize;
    let ti = if ti_len == 0 {
        Vec::new()
    } else {
        match frame_at(buf, ti_off, ti_len) {
            Ok(s) => s.to_vec(),
            Err(_) => {
                crate::klog!("[cifs] ntlm type2 target info out of range");
                return Err(EIO);
            }
        }
    };
    Ok(NtlmType2 {
        flags,
        server_challenge: sc,
        target_info: ti,
    })
}

/// 从 TargetInfo（AV 对链）里取 `MsvAvNbDomainName`（id = 2）的 UTF-16LE 值。
fn target_info_domain(ti: &[u8]) -> Option<String> {
    let dummy = CifsData::new(-1);
    let mut off = 0usize;
    while off + 4 <= ti.len() {
        let id = le16(ti, off);
        let len = le16(ti, off + 2) as usize;
        if id == 0 {
            break; /* EOL */
        }
        let val = frame_at(ti, off + 4, len).ok()?;
        if id == 2 {
            return Some(utf8_of_utf16le(val, &dummy));
        }
        off += 4 + len;
    }
    None
}

/// NTLMv2 的 `temp`（blob）：`01 01 0000 | 00000000 | ts | cc | 00000000 |
/// TargetInfo | 00000000`。末尾那 4 个 0 是任务书要求（见文件头偏差 7）。
fn ntlmv2_blob(target_info: &[u8], ts: u64, cc: &[u8; 8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + target_info.len());
    b.push(0x01); /* RespType */
    b.push(0x01); /* HiRespType */
    put_u16(&mut b, 0); /* Reserved1 */
    put_u32(&mut b, 0); /* Reserved2 */
    put_u64(&mut b, ts);
    b.extend_from_slice(cc);
    put_u32(&mut b, 0); /* Reserved3 */
    b.extend_from_slice(target_info);
    put_u32(&mut b, 0); /* 终止符 */
    b
}

/// Type3（AUTHENTICATE_MESSAGE）的字段三元组（len, maxlen, offset）。
fn put_secbuf(b: &mut Vec<u8>, len: usize, off: usize) {
    put_u16(b, len as u16);
    put_u16(b, len as u16);
    put_u32(b, off as u32);
}

/// Type3（NTLMv2 响应）。
///
/// `cc`/`ts` 由调用方给，便于离线自测用固定值复算；正常运行传
/// `rand::fill` 出来的挑战与 `filetime_now()`。
fn ntlmssp_type3(
    user: &str,
    pass: &str,
    domain: &str,
    t2: &NtlmType2,
    cc: [u8; 8],
    ts: u64,
) -> Vec<u8> {
    let dummy = CifsData::new(-1);
    /* nt_hash = MD4(UTF-16LE(pass))；v2_hash = HMAC_MD5(nt_hash,
     * UTF-16LE(Upper(user) + domain))。 */
    let nt_hash = md4(&utf16le_of(pass.as_bytes(), &dummy));
    let mut upper = String::from(user);
    upper.make_ascii_uppercase();
    let mut key_src = utf16le_of(upper.as_bytes(), &dummy);
    key_src.extend_from_slice(&utf16le_of(domain.as_bytes(), &dummy));
    let v2_hash = hmac_md5(&nt_hash, &key_src);

    let blob = ntlmv2_blob(&t2.target_info, ts, &cc);
    let mut nt_in = Vec::with_capacity(8 + blob.len());
    nt_in.extend_from_slice(&t2.server_challenge);
    nt_in.extend_from_slice(&blob);
    let proof = hmac_md5(&v2_hash, &nt_in);
    let mut nt_resp = Vec::with_capacity(16 + blob.len());
    nt_resp.extend_from_slice(&proof);
    nt_resp.extend_from_slice(&blob);

    let mut lm_in = Vec::with_capacity(16);
    lm_in.extend_from_slice(&t2.server_challenge);
    lm_in.extend_from_slice(&cc);
    let mut lm_resp = Vec::with_capacity(24);
    lm_resp.extend_from_slice(&hmac_md5(&v2_hash, &lm_in));
    lm_resp.extend_from_slice(&cc);

    let dom = utf16le_of(domain.as_bytes(), &dummy);
    let usr = utf16le_of(user.as_bytes(), &dummy);
    let ws = utf16le_of(NTLM_WORKSTATION.as_bytes(), &dummy);

    /* 固定头 64 字节：sig 8 + type 4 + 6×Field(8) + Flags 4。 */
    const HDR: usize = 64;
    let lm_off = HDR;
    let nt_off = lm_off + lm_resp.len();
    let dom_off = nt_off + nt_resp.len();
    let usr_off = dom_off + dom.len();
    let ws_off = usr_off + usr.len();

    let mut b = Vec::with_capacity(ws_off + ws.len());
    b.extend_from_slice(&NTLM_SIG);
    put_u32(&mut b, NTLM_TYPE3);
    put_secbuf(&mut b, lm_resp.len(), lm_off);
    put_secbuf(&mut b, nt_resp.len(), nt_off);
    put_secbuf(&mut b, dom.len(), dom_off);
    put_secbuf(&mut b, usr.len(), usr_off);
    put_secbuf(&mut b, ws.len(), ws_off);
    put_secbuf(&mut b, 0, ws_off + ws.len()); /* EncryptedRandomSessionKey */
    put_u32(&mut b, NTLM_FLAGS_TYPE3);
    b.extend_from_slice(&lm_resp);
    b.extend_from_slice(&nt_resp);
    b.extend_from_slice(&dom);
    b.extend_from_slice(&usr);
    b.extend_from_slice(&ws);
    b
}

/* ---------------- SMB2 命令实现 ---------------- */

/// NEGOTIATE：offer 2.1 与 3.0.2，返回服务端选中的方言。
fn negotiate(d: &CifsData) -> Result<u16, i32> {
    let mut b = Vec::with_capacity(40);
    put_u16(&mut b, 36); /* StructureSize */
    put_u16(&mut b, 2); /* DialectCount */
    put_u16(&mut b, 1); /* SecurityMode：签名可用 */
    put_u16(&mut b, 0); /* Reserved */
    put_u32(&mut b, 0); /* Capabilities */
    b.extend_from_slice(&[0u8; 16]); /* ClientGuid */
    put_u64(&mut b, 0); /* ClientStartTime / NegotiateContextOffset */
    put_u16(&mut b, SMB2_DIALECT_210);
    put_u16(&mut b, SMB2_DIALECT_302);
    let r = exchange(d, CMD_NEGOTIATE, &b, 0, 0)?;
    if r.status != STATUS_SUCCESS {
        crate::klog!("[cifs] negotiate failed: {:#010x}", r.status);
        return Err(map_status(r.status));
    }
    let body = r.body();
    let mut rd = Rd::new(body);
    let ssize = rd.u16()?;
    if ssize < 65 {
        crate::klog!("[cifs] negotiate resp size {}", ssize);
        return Err(EPROTO);
    }
    let sec_mode = rd.u16()?;
    let dialect = rd.u16()?;
    if dialect != SMB2_DIALECT_210 && dialect != SMB2_DIALECT_302 {
        crate::klog!("[cifs] unexpected dialect {:#06x}", dialect);
        return Err(EOPNOTSUPP);
    }
    if sec_mode & SMB2_SECMODE_REQUIRED != 0 {
        crate::klog!("[cifs] server requires signing; unsupported");
        return Err(EOPNOTSUPP);
    }
    if sec_mode & SMB2_SECMODE_ENABLED != 0 {
        d.warn_once(WARN_SIGNING, "server allows signing; not signing requests");
    }
    /* MaxReadSize 在方言之后：32 @32、MaxWriteSize @36、SystemTime @40。 */
    let max_read = le32(body, 32);
    let max_write = le32(body, 36);
    if max_read > 0 {
        d.max_read.set(min(max_read, MAX_IO));
    }
    if max_write > 0 {
        d.max_write.set(min(max_write, MAX_IO));
    }
    Ok(dialect)
}

/// SESSION_SETUP 请求体：24 字节固定头 + SecurityBuffer（NTLMSSP 消息）。
fn session_setup_body(sec: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(24 + sec.len());
    put_u16(&mut b, 25); /* StructureSize */
    b.push(0); /* Flags */
    b.push(1); /* SecurityMode：签名可用（不强制） */
    put_u32(&mut b, 0); /* Capabilities */
    put_u32(&mut b, 0); /* Channel */
    put_u16(&mut b, 88); /* SecurityBufferOffset（相对 SMB2 头） */
    put_u16(&mut b, sec.len() as u16); /* SecurityBufferLength */
    put_u64(&mut b, 0); /* PreviousSessionId */
    b.extend_from_slice(sec);
    b
}

/// SESSION_SETUP 响应体：StructureSize(2) SessionFlags(2) SecurityBufferOffset(2)
/// SecurityBufferLength(2)。返回 (SecurityBuffer 绝对偏移, 长度)。
fn parse_session_setup_resp(body: &[u8]) -> Result<(usize, usize), i32> {
    let mut rd = Rd::new(body);
    let ssize = rd.u16()?;
    if ssize < 9 {
        crate::klog!("[cifs] session setup resp size {}", ssize);
        return Err(EPROTO);
    }
    let _flags = rd.u16()?;
    let off = rd.u16()? as usize;
    let len = rd.u16()? as usize;
    Ok((off, len))
}

/// SESSION_SETUP：Type1 → (MORE_PROCESSING) → Type3，NTLMv2。
///
/// 域（NTLMv2 键的一部分）不从调用方来：先发空的 Type1，等 Type2 的
/// TargetInfo 给出 `MsvAvNbDomainName` 再算键（见 `target_info_domain`）。
fn session_setup(d: &CifsData, user: &str, pass: &str) -> Result<(), i32> {
    let mut sec = ntlmssp_type1("", NTLM_WORKSTATION);
    let mut session: u64 = 0;
    let mut round = 0u32;
    loop {
        let body = session_setup_body(&sec);
        let r = exchange(d, CMD_SESSION_SETUP, &body, 0, session)?;
        let (off, len) = parse_session_setup_resp(r.body())?;
        if r.status == STATUS_MORE_PROCESSING_REQUIRED {
            if round != 0 {
                crate::klog!("[cifs] session setup still processing after type3");
                return Err(EACCES);
            }
            round = 1;
            session = r.session_id();
            let challenge = frame_at(&r.frame, off, len)?.to_vec();
            let t2 = parse_type2(&challenge)?;
            if t2.flags & NTLM_FLAG_UNICODE == 0 {
                crate::klog!("[cifs] server refuses unicode strings; unsupported");
                return Err(EOPNOTSUPP);
            }
            /* NTLMv2 的键是 HMAC 输入，必须用服务端认可的域：优先取 Type2
             * TargetInfo 里的 MsvAvNbDomainName，拿不到才退回调用方给的域。 */
            let dom = match target_info_domain(&t2.target_info) {
                Some(v) if !v.is_empty() => v,
                _ => String::new(),
            };
            let mut cc = [0u8; 8];
            crate::rand::fill(&mut cc);
            sec = ntlmssp_type3(user, pass, &dom, &t2, cc, filetime_now());
            continue;
        }
        if r.status == STATUS_SUCCESS {
            d.session_id.set(r.session_id());
            return Ok(());
        }
        crate::klog!("[cifs] session setup denied: {:#010x}", r.status);
        return Err(map_status(r.status));
    }
}

/// TREE_CONNECT：UNC `\\host\share`（UTF-16LE）。
fn tree_connect(d: &CifsData, host: &str, share: &str) -> Result<(), i32> {
    let mut unc = String::from("\\\\");
    unc.push_str(host);
    unc.push('\\');
    unc.push_str(share);
    let path = utf16le_of(unc.as_bytes(), d);
    let mut b = Vec::with_capacity(8 + path.len());
    put_u16(&mut b, 9); /* StructureSize */
    put_u16(&mut b, 0); /* Reserved */
    put_u16(&mut b, 72); /* PathOffset（相对 SMB2 头） */
    put_u16(&mut b, path.len() as u16); /* PathLength */
    b.extend_from_slice(&path);
    let r = exchange(d, CMD_TREE_CONNECT, &b, 0, d.session_id.get())?;
    require_ok(&r)?;
    /* 响应体：StructureSize(2) ShareType(1) Reserved(1) ShareFlags(4)
     * Capabilities(4) MaximalAccess(4)。ShareType != 1 表示不是磁盘共享。 */
    let body = r.body();
    if body.len() < 8 {
        crate::klog!("[cifs] tree connect resp too short");
        return Err(EIO);
    }
    if body[2] != 1 {
        crate::klog!("[cifs] share is not a disk share (type {})", body[2]);
        return Err(EOPNOTSUPP);
    }
    let tree = r.tree_id();
    if tree == 0 {
        crate::klog!("[cifs] tree connect returned tree id 0");
        return Err(EIO);
    }
    d.tree_id.set(tree);
    Ok(())
}

/// 已打开句柄的快照（只在一次回调内部存活，用完立刻 CLOSE）。
struct Open {
    fid: [u8; 16],
    attrs: u32,
    size: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
}

impl Open {
    fn is_dir(&self) -> bool {
        self.attrs & FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

/// CREATE 请求体（56 字节固定头 + 名字，名字从绝对偏移 120 起）。
fn create_body(name: &[u8], access: u32, options: u32, disposition: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(56 + name.len());
    put_u16(&mut b, 57); /* StructureSize */
    b.push(0); /* SecurityFlags */
    b.push(0); /* RequestedOplockLevel：不做 oplock */
    put_u32(&mut b, 2); /* ImpersonationLevel = Impersonation */
    put_u64(&mut b, 0); /* SmbCreateFlags */
    put_u64(&mut b, 0); /* Reserved */
    put_u32(&mut b, access); /* DesiredAccess */
    put_u32(&mut b, FILE_ATTRIBUTE_NORMAL); /* FileAttributes */
    put_u32(&mut b, SHARE_ALL); /* ShareAccess */
    put_u32(&mut b, disposition); /* CreateDisposition */
    put_u32(&mut b, options); /* CreateOptions */
    put_u16(&mut b, 120); /* NameOffset（相对 SMB2 头） */
    put_u16(&mut b, name.len() as u16); /* NameLength */
    put_u32(&mut b, 0); /* CreateContextsOffset */
    put_u32(&mut b, 0); /* CreateContextsLength */
    b.extend_from_slice(name);
    b
}

/// 解析 CREATE 响应（StructureSize 89），拿 16 字节 FileId 与基本信息。
fn parse_create_resp(frame: &[u8]) -> Result<Open, i32> {
    let body = frame_at(frame, SMB2_HEADER_LEN, frame.len() - SMB2_HEADER_LEN)?;
    let mut rd = Rd::new(body);
    let ssize = rd.u16()?;
    if ssize != 89 {
        crate::klog!("[cifs] create resp size {}", ssize);
        return Err(EPROTO);
    }
    let _oplock = rd.u8()?;
    let _flags = rd.u8()?;
    let _action = rd.u32()?;
    let _creation = rd.u64()?;
    let atime = rd.u64()?;
    let mtime = rd.u64()?;
    let ctime = rd.u64()?;
    let _alloc = rd.u64()?;
    let size = rd.u64()?;
    let attrs = rd.u32()?;
    let _reserved = rd.u32()?;
    let mut fid = [0u8; 16];
    fid.copy_from_slice(rd.take(16)?);
    Ok(Open {
        fid,
        attrs,
        size,
        atime,
        mtime,
        ctime,
    })
}

/// CREATE + 解析。`path` 是相对 share 根的 `a/b/c`（空串 = 根）。
fn create_open(
    d: &CifsData,
    path: &str,
    access: u32,
    options: u32,
    disposition: u32,
) -> Result<Open, i32> {
    let name = utf16le_of(path.as_bytes(), d);
    let body = create_body(&name, access, options, disposition);
    let r = exchange(
        d,
        CMD_CREATE,
        &body,
        d.tree_id.get(),
        d.session_id.get(),
    )?;
    if r.status != STATUS_SUCCESS {
        return Err(map_status(r.status));
    }
    parse_create_resp(&r.frame)
}

/// CLOSE 请求体（StructureSize 24）。
fn close_body(fid: &[u8; 16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(24);
    put_u16(&mut b, 24);
    put_u16(&mut b, 0); /* Flags */
    put_u32(&mut b, 0); /* Reserved */
    b.extend_from_slice(fid);
    b
}

/// CLOSE（尽力而为：失败只打日志，不影响回调返回值）。
fn close_handle(d: &CifsData, fid: &[u8; 16]) {
    let body = close_body(fid);
    match exchange(d, CMD_CLOSE, &body, d.tree_id.get(), d.session_id.get()) {
        Ok(r) => {
            if r.status != STATUS_SUCCESS {
                crate::klog!("[cifs] close status {:#010x}", r.status);
            }
        }
        Err(_) => crate::klog!("[cifs] close failed"),
    }
}

/// FLUSH 请求体（StructureSize 24）。
fn flush_body(fid: &[u8; 16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(24);
    put_u16(&mut b, 24);
    put_u16(&mut b, 0); /* Reserved1 */
    put_u32(&mut b, 0); /* Reserved2 */
    b.extend_from_slice(fid);
    b
}

/// FLUSH：写完之后刷一次，尽量贴近 WENKERNEL 的 write 语义（失败不影响结果）。
fn flush_handle(d: &CifsData, fid: &[u8; 16]) {
    let body = flush_body(fid);
    if let Ok(r) = exchange(d, CMD_FLUSH, &body, d.tree_id.get(), d.session_id.get()) {
        if r.status != STATUS_SUCCESS {
            crate::klog!("[cifs] flush status {:#010x}", r.status);
        }
    }
}

/// READ 请求体（StructureSize 49）。
fn read_body(fid: &[u8; 16], len: u32, off: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(49);
    put_u16(&mut b, 49);
    b.push(0); /* Padding */
    b.push(0); /* Flags */
    put_u32(&mut b, len); /* Length */
    put_u64(&mut b, off); /* Offset */
    b.extend_from_slice(fid);
    put_u32(&mut b, 0); /* MinimumCount */
    put_u32(&mut b, 0); /* Channel */
    put_u32(&mut b, 0); /* RemainingBytes */
    put_u16(&mut b, 0); /* ReadChannelInfoOffset */
    put_u16(&mut b, 0); /* ReadChannelInfoLength */
    b.push(0); /* Buffer */
    b
}

/// FileStandardInformation 响应体解析 → (EndOfFile, NumberOfLinks, is_dir)。
///
/// 首字段是 `StructureSize(2)=24`（MS-FSCC 2.4.47 + MS-SMB2 的 QUERY_INFO 输出），
/// 个别服务端会省略它，于是按「首 2 字节是否等于 24」判别：AllocationSize 是簇大小
/// 的整数倍，低 16 位取不到 24，所以这个判别不会误判。
fn parse_standard_info(b: &[u8]) -> Result<(u64, u32, bool), i32> {
    let base = if b.len() >= 2 && le16(b, 0) == 24 { 2 } else { 0 };
    if b.len() < base + 22 {
        crate::klog!("[cifs] std info short: {}", b.len());
        return Err(EIO);
    }
    Ok((
        le64(b, base + 8),
        le32(b, base + 16),
        b[base + 21] != 0,
    ))
}

/// 用 QUERY_INFO(FileStandardInformation) 刷新 `Attr` 的大小/链接数/类型。
/// 失败由调用方忽略（CREATE 响应里已有一份可信值）。
fn query_standard(d: &CifsData, fid: &[u8; 16], a: &mut Attr) -> Result<(), i32> {
    let b = query_info(d, fid, FILE_STANDARD_INFORMATION, 24)?;
    let (eof, links, is_dir) = parse_standard_info(&b)?;
    a.typ = if is_dir { NODE_DIR } else { NODE_FILE };
    a.mode = if is_dir { 0o040755 } else { 0o100644 };
    a.size = if is_dir { 0 } else { eof };
    if links > 0 {
        a.nlink = links as u64;
    }
    Ok(())
}

/// READ 响应头解析：返回 (DataOffset, DataLength)，两者都相对 SMB2 头。
fn parse_read_resp_meta(body: &[u8]) -> Result<(usize, usize), i32> {
    let mut rd = Rd::new(body);
    let ssize = rd.u16()?;
    if ssize < 17 {
        crate::klog!("[cifs] read resp size {}", ssize);
        return Err(EPROTO);
    }
    /* StructureSize(2) DataOffset(1) Reserved(1) DataLength(4)
     * DataRemaining(4) Reserved2(4) Buffer */
    let off = rd.u8()? as usize;
    let _reserved = rd.u8()?;
    let len = rd.u32()? as usize;
    let _remaining = rd.u32()?;
    Ok((off, len))
}

/// 读一块（≤ 64 KiB）。返回实际读到的字节（可能短于请求）。
fn read_chunk(d: &CifsData, fid: &[u8; 16], off: u64, len: u32) -> Result<Vec<u8>, i32> {
    let body = read_body(fid, len, off);
    let r = exchange(d, CMD_READ, &body, d.tree_id.get(), d.session_id.get())?;
    if r.status != STATUS_SUCCESS {
        return Err(map_status(r.status));
    }
    let (data_off, data_len) = parse_read_resp_meta(r.body())?;
    /* DataOffset 相对 SMB2 头；为 0 时按规范回退到 Buffer 的固定位置。 */
    let abs = if data_off == 0 {
        SMB2_HEADER_LEN + 16
    } else {
        data_off
    };
    let data = frame_at(&r.frame, abs, data_len)?;
    Ok(data.to_vec())
}

/// WRITE 请求体（固定 48 字节，数据从绝对偏移 112 起）。
fn write_body(fid: &[u8; 16], data: &[u8], off: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(48 + data.len());
    put_u16(&mut b, 49); /* StructureSize */
    put_u16(&mut b, 112); /* DataOffset（相对 SMB2 头） */
    put_u32(&mut b, data.len() as u32); /* Length */
    put_u64(&mut b, off); /* Offset */
    b.extend_from_slice(fid);
    put_u32(&mut b, 0); /* Channel */
    put_u32(&mut b, 0); /* RemainingBytes */
    put_u16(&mut b, 0); /* WriteChannelInfoOffset */
    put_u16(&mut b, 0); /* WriteChannelInfoLength */
    put_u32(&mut b, 0); /* Flags */
    b.extend_from_slice(data);
    b
}

/// 写一块（≤ 64 KiB），返回服务端确认写入的字节数。
fn write_chunk(d: &CifsData, fid: &[u8; 16], data: &[u8], off: u64) -> Result<usize, i32> {
    let body = write_body(fid, data, off);
    let r = exchange(d, CMD_WRITE, &body, d.tree_id.get(), d.session_id.get())?;
    if r.status != STATUS_SUCCESS {
        return Err(map_status(r.status));
    }
    let hdr = r.body();
    let count = le32(hdr, 4) as usize;
    Ok(min(count, data.len()))
}

/// QUERY_DIRECTORY 请求体（StructureSize 33）。
fn query_dir_body(fid: &[u8; 16], out_len: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    put_u16(&mut b, 33);
    b.push(FILE_ID_BOTH_DIRECTORY_INFORMATION); /* FileInformationClass */
    b.push(0); /* Flags：重启枚举 */
    put_u32(&mut b, 0); /* FileIndex */
    b.extend_from_slice(fid);
    put_u16(&mut b, 0); /* FileNameOffset */
    put_u16(&mut b, 0); /* FileNameLength */
    put_u32(&mut b, out_len); /* OutputBufferLength */
    b
}

/// 一条目录项。
struct DirEntry {
    name: String,
    attrs: u32,
}

/// 解析 `FileIdBothDirectoryInformation` 链（按 NextEntryOffset 走）。
fn parse_dir_entries(body: &[u8], d: &CifsData) -> Result<Vec<DirEntry>, i32> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + DIR_ENTRY_FIXED <= body.len() {
        let next = le32(body, off) as usize;
        let attrs = le32(body, off + 56);
        let nlen = le32(body, off + 60) as usize;
        if nlen == 0 || off + DIR_ENTRY_NAME_OFF + nlen > body.len() {
            crate::klog!("[cifs] dir entry name len {} out of range", nlen);
            break;
        }
        let raw = frame_at(body, off + DIR_ENTRY_NAME_OFF, nlen)?;
        let name = utf8_of_utf16le(raw, d);
        if !name.is_empty() && name != "." && name != ".." {
            out.push(DirEntry { name, attrs });
        }
        if next == 0 {
            break;
        }
        if next < DIR_ENTRY_FIXED {
            crate::klog!("[cifs] dir entry next offset {} too small", next);
            return Err(EIO);
        }
        off += next;
    }
    Ok(out)
}

/// 一趟 QUERY_DIRECTORY：`more == false` 表示服务端已给出全部条目。
struct DirBatch {
    entries: Vec<DirEntry>,
    more: bool,
}

fn query_directory(d: &CifsData, fid: &[u8; 16]) -> Result<DirBatch, i32> {
    let body = query_dir_body(fid, DIR_BUF);
    let r = exchange(
        d,
        CMD_QUERY_DIRECTORY,
        &body,
        d.tree_id.get(),
        d.session_id.get(),
    )?;
    if r.status == STATUS_NO_MORE_FILES {
        return Ok(DirBatch {
            entries: Vec::new(),
            more: false,
        });
    }
    if r.status != STATUS_SUCCESS {
        return Err(map_status(r.status));
    }
    let (off, len) = parse_buf_resp_meta(r.body())?;
    let abs = if off == 0 { SMB2_HEADER_LEN + 8 } else { off };
    let buf = frame_at(&r.frame, abs, len)?;
    let entries = parse_dir_entries(buf, d)?;
    Ok(DirBatch {
        entries,
        more: true,
    })
}

/// QUERY_INFO 请求体（StructureSize 41）。
fn query_info_body(fid: &[u8; 16], class: u8, out_len: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(40);
    put_u16(&mut b, 41);
    b.push(INFO_FILE); /* InfoType = SMB2_0_INFO_FILE */
    b.push(class); /* FileInformationClass */
    put_u32(&mut b, out_len); /* OutputBufferLength */
    put_u16(&mut b, 0); /* InputBufferOffset */
    put_u16(&mut b, 0); /* Reserved */
    put_u32(&mut b, 0); /* InputBufferLength */
    put_u32(&mut b, 0); /* AdditionalInformation */
    put_u32(&mut b, 0); /* Flags */
    b.extend_from_slice(fid); /* FileId 在固定区最后 */
    b
}

/// QUERY_INFO / QUERY_DIRECTORY 响应头共用形状：
/// StructureSize(2) OutputBufferOffset(2) OutputBufferLength(4)。
fn parse_buf_resp_meta(body: &[u8]) -> Result<(usize, usize), i32> {
    let mut rd = Rd::new(body);
    let ssize = rd.u16()?;
    if ssize < 9 {
        crate::klog!("[cifs] buffer resp size {}", ssize);
        return Err(EPROTO);
    }
    let off = rd.u16()? as usize;
    let len = rd.u32()? as usize;
    Ok((off, len))
}

/// QUERY_INFO：返回 OutputBuffer 的拷贝。
fn query_info(d: &CifsData, fid: &[u8; 16], class: u8, out_len: u32) -> Result<Vec<u8>, i32> {
    let body = query_info_body(fid, class, out_len);
    let r = exchange(d, CMD_QUERY_INFO, &body, d.tree_id.get(), d.session_id.get())?;
    if r.status != STATUS_SUCCESS {
        return Err(map_status(r.status));
    }
    let (off, len) = parse_buf_resp_meta(r.body())?;
    let abs = if off == 0 { SMB2_HEADER_LEN + 8 } else { off };
    Ok(frame_at(&r.frame, abs, len)?.to_vec())
}

/// SET_INFO 请求体（固定 32 字节，数据从绝对偏移 96 起）。
fn set_info_body(fid: &[u8; 16], class: u8, data: &[u8], additional: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + data.len());
    put_u16(&mut b, 33);
    b.push(INFO_FILE); /* InfoType = SMB2_0_INFO_FILE */
    b.push(class); /* FileInformationClass */
    put_u32(&mut b, data.len() as u32); /* BufferLength */
    put_u16(&mut b, 96); /* BufferOffset（相对 SMB2 头） */
    put_u16(&mut b, 0); /* Reserved */
    put_u32(&mut b, additional); /* AdditionalInformation */
    b.extend_from_slice(fid); /* FileId 在固定区最后 */
    b.extend_from_slice(data);
    b
}

/// SET_INFO（rename / delete / truncate / 时间）。
fn set_info(
    d: &CifsData,
    fid: &[u8; 16],
    class: u8,
    data: &[u8],
    additional: u32,
) -> Result<(), i32> {
    let body = set_info_body(fid, class, data, additional);
    let r = exchange(d, CMD_SET_INFO, &body, d.tree_id.get(), d.session_id.get())?;
    require_ok(&r)
}

/* ---------------- ino 与定位信息 ---------------- */

/// FNV-1a（64 位）：逐字节滚一遍。
fn fnv1a64(seed: u64, data: &[u8]) -> u64 {
    let mut h = seed;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// `FNV-1a(父标识 ‖ 名字)` 再截 62 位（避开 VFS 的保留 ino 区间）。
fn hash_ino(parent: u64, name: &str, salt: u64) -> u64 {
    let mut h = fnv1a64(0xCBF2_9CE4_8422_2325, &parent.to_le_bytes());
    if salt != 0 {
        h = fnv1a64(h, &salt.to_le_bytes());
    }
    h = fnv1a64(h, name.as_bytes());
    let mut ino = h & 0x3FFF_FFFF_FFFF_FFFF;
    if ino <= 32 {
        ino = ino.wrapping_add(33);
    }
    ino
}

/// 父 ino 从定位信息里反解（8 字节小端；根为空向量）。
fn parent_of(loc: &(Vec<u8>, String)) -> u64 {
    if loc.0.len() != 8 {
        return ROOT_INO;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&loc.0);
    u64::from_le_bytes(t)
}

/// 给 (父 ino, 名字) 分一个稳定的 ino：已有的直接复用，否则按哈希分配。
fn bind_ino(d: &CifsData, parent: u64, name: &str) -> u64 {
    let key = (parent, String::from(name));
    if let Some(&ino) = d.index.borrow().get(&key) {
        return ino;
    }
    let mut salt = 0u64;
    let mut ino = hash_ino(parent, name, 0);
    {
        let mut nodes = d.nodes.borrow_mut();
        while ino == ROOT_INO || nodes.contains_key(&ino) {
            salt = salt.wrapping_add(1);
            ino = hash_ino(parent, name, salt);
        }
        nodes.insert(ino, (parent.to_le_bytes().to_vec(), String::from(name)));
    }
    d.index.borrow_mut().insert(key, ino);
    ino
}

/// rename 之后把 ino 的「父 + 名字」就地改写（**保留 ino**，已打开的 fd 不失效）。
fn rekey(d: &CifsData, old_parent: u64, old_name: &str, new_parent: u64, new_name: &str) {
    let key = (old_parent, String::from(old_name));
    let ino = match d.index.borrow_mut().remove(&key) {
        Some(v) => v,
        None => return,
    };
    if let Some(loc) = d.nodes.borrow_mut().get_mut(&ino) {
        loc.0 = new_parent.to_le_bytes().to_vec();
        loc.1 = String::from(new_name);
    }
    d.index
        .borrow_mut()
        .insert((new_parent, String::from(new_name)), ino);
}

/// 从 ino 表里摘掉一个条目（unlink 成功后调用）。
fn forget(d: &CifsData, parent: u64, name: &str) {
    let key = (parent, String::from(name));
    if let Some(ino) = d.index.borrow_mut().remove(&key) {
        d.nodes.borrow_mut().remove(&ino);
    }
}

/// ino → 相对 share 根的路径（`a/b/c`，根为空串）。
fn path_of(d: &CifsData, ino: u64) -> Result<String, i32> {
    if ino == ROOT_INO {
        return Ok(String::new());
    }
    let nodes = d.nodes.borrow();
    let mut names: Vec<&str> = Vec::new();
    let mut cur = ino;
    let mut depth = 0usize;
    while cur != ROOT_INO {
        let loc = match nodes.get(&cur) {
            Some(v) => v,
            None => {
                crate::klog!("[cifs] path: ino {} unknown", cur);
                return Err(ENOENT);
            }
        };
        names.push(loc.1.as_str());
        cur = parent_of(loc);
        depth += 1;
        if depth > MAX_DEPTH {
            crate::klog!("[cifs] path: depth limit at ino {}", ino);
            return Err(EIO);
        }
    }
    let mut s = String::new();
    for n in names.iter().rev() {
        s.push_str(n);
        s.push('/');
    }
    s.pop();
    Ok(s)
}

/// 父目录 + 名字 → 路径。
fn build_path(d: &CifsData, dir_ino: u64, name: &str) -> Result<String, i32> {
    let base = path_of(d, dir_ino)?;
    if base.is_empty() {
        return Ok(String::from(name));
    }
    let mut s = base;
    s.push('/');
    s.push_str(name);
    Ok(s)
}

/// 读 C 字符串（NUL 结尾）成 UTF-8；`NULL` 视为空串。
fn cstr(p: *const u8) -> Result<String, i32> {
    if p.is_null() {
        return Ok(String::new());
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut i = 0usize;
    loop {
        if i >= 1024 {
            crate::klog!("[cifs] cstring too long");
            return Err(EINVAL);
        }
        let c = unsafe { *p.add(i) };
        if c == 0 {
            break;
        }
        buf.push(c);
        i += 1;
    }
    match core::str::from_utf8(&buf) {
        Ok(s) => Ok(String::from(s)),
        Err(_) => {
            crate::klog!("[cifs] cstring is not utf-8");
            Err(EINVAL)
        }
    }
}

/// 单个路径分量（VFS 侧传来的一条名字）：拒绝空串、`/`、`\`（SMB 分隔符注入）、
/// `..`/`.`（VFS 已折叠，出现即异常）与超长名字。
fn name_arg(p: *const u8) -> Result<String, i32> {
    let s = cstr(p)?;
    if s.is_empty() {
        return Err(EINVAL);
    }
    if s.len() >= VFS_NAME_MAX {
        crate::klog!("[cifs] name too long: {}", s.len());
        return Err(ENAMETOOLONG);
    }
    if s.contains('/') || s.contains('\\') || s == "." || s == ".." {
        crate::klog!("[cifs] illegal name component");
        return Err(EINVAL);
    }
    Ok(s)
}

unsafe fn data_of(sb: *mut Superblock) -> Option<&'static CifsData> {
    if sb.is_null() {
        return None;
    }
    let p = unsafe { (*sb).fs_data as *const CifsData };
    if p.is_null() {
        None
    } else {
        Some(unsafe { &*p })
    }
}

/// 由一次 CREATE 的响应填出 `Attr`。
fn attr_from_open(ino: u64, open: &Open) -> Attr {
    let is_dir = open.is_dir();
    let (as_, ans) = unix_from_filetime(open.atime);
    let (ms, mn) = unix_from_filetime(open.mtime);
    let (cs, cn) = unix_from_filetime(open.ctime);
    Attr {
        ino,
        typ: if is_dir { NODE_DIR } else { NODE_FILE },
        mode: if is_dir { 0o040755 } else { 0o100644 },
        size: if is_dir { 0 } else { open.size },
        nlink: 1,
        uid: 0,
        gid: 0,
        rdev: 0,
        atime_sec: as_,
        atime_nsec: ans,
        mtime_sec: ms,
        mtime_nsec: mn,
        ctime_sec: cs,
        ctime_nsec: cn,
    }
}

/* ---------------- InodeOps 回调 ---------------- */

unsafe extern "C" fn op_lookup(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    if out_ino.is_null() || out_type.is_null() {
        return EINVAL;
    }
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL;
    };
    let nm = match name_arg(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let path = match build_path(d, dir_ino, &nm) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let open = match create_open(d, &path, ACCESS_STAT, 0, FILE_OPEN) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let is_dir = open.is_dir();
    close_handle(d, &open.fid);
    let ino = bind_ino(d, dir_ino, &nm);
    unsafe {
        *out_ino = ino;
        *out_type = if is_dir { NODE_DIR } else { NODE_FILE };
    }
    0
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL;
    };
    let path = match path_of(d, ino) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let open = match create_open(d, &path, ACCESS_STAT, 0, FILE_OPEN) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let mut attrs = attr_from_open(ino, &open);
    /* CREATE 响应已给出大小与三组时间；再用 QUERY_INFO 刷一遍大小/链接数/类型
     * （服务端可能只在 QUERY_INFO 里给准确值）。失败则保留 CREATE 的值。 */
    let _ = query_standard(d, &open.fid, &mut attrs);
    close_handle(d, &open.fid);
    unsafe { *out = attrs };
    0
}

unsafe extern "C" fn op_read(
    sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    offset: u64,
    len: u64,
) -> i64 {
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL as i64;
    };
    if buf.is_null() && len > 0 {
        return EINVAL as i64;
    }
    let path = match path_of(d, ino) {
        Ok(p) => p,
        Err(e) => return e as i64,
    };
    let open = match create_open(d, &path, ACCESS_READ, 0, FILE_OPEN) {
        Ok(o) => o,
        Err(e) => return e as i64,
    };
    if open.is_dir() {
        close_handle(d, &open.fid);
        return EISDIR as i64;
    }
    let mut done: u64 = 0;
    let cap = d.max_read.get() as u64;
    while done < len {
        let want = min(len - done, cap);
        if want == 0 {
            break;
        }
        let chunk = match read_chunk(d, &open.fid, offset + done, want as u32) {
            Ok(v) => v,
            Err(e) => {
                close_handle(d, &open.fid);
                return e as i64;
            }
        };
        if chunk.is_empty() {
            break;
        }
        /* 服务器可能回超过请求长度的数据（max_read 只是我们请求的上限，
         * 恶意/有 bug 的服务端不受它约束）。直接用 chunk.len() 拷贝会写
         * 到调用方缓冲区之外（堆越界写，踩坏空闲链表后表现为静默死转）。 */
        let n = if chunk.len() as u64 > len - done {
            (len - done) as usize
        } else {
            chunk.len()
        };
        unsafe {
            ptr::copy_nonoverlapping(chunk.as_ptr(), buf.add(done as usize), n);
        }
        done += n as u64;
        if (n as u64) < want {
            break;
        }
    }
    close_handle(d, &open.fid);
    done as i64
}

unsafe extern "C" fn op_write(
    sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    offset: u64,
    len: u64,
) -> i64 {
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL as i64;
    };
    if buf.is_null() && len > 0 {
        return EINVAL as i64;
    }
    let path = match path_of(d, ino) {
        Ok(p) => p,
        Err(e) => return e as i64,
    };
    let open = match create_open(d, &path, ACCESS_WRITE, 0, FILE_OPEN) {
        Ok(o) => o,
        Err(e) => return e as i64,
    };
    if open.is_dir() {
        close_handle(d, &open.fid);
        return EISDIR as i64;
    }
    let mut done: u64 = 0;
    let cap = d.max_write.get() as u64;
    while done < len {
        let want = min(len - done, cap);
        if want == 0 {
            break;
        }
        let part = unsafe { core::slice::from_raw_parts(buf.add(done as usize), want as usize) };
        match write_chunk(d, &open.fid, part, offset + done) {
            Ok(n) => {
                if n == 0 {
                    break;
                }
                done += n as u64;
                if (n as u64) < want {
                    break;
                }
            }
            Err(e) => {
                close_handle(d, &open.fid);
                return e as i64;
            }
        }
    }
    flush_handle(d, &open.fid);
    close_handle(d, &open.fid);
    done as i64
}

unsafe extern "C" fn op_readdir(
    sb: *mut Superblock,
    dir_ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    if name_out.is_null() || out_ino.is_null() || out_type.is_null() {
        return EINVAL;
    }
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL;
    };
    let path = match path_of(d, dir_ino) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let open = match create_open(d, &path, ACCESS_READ, FILE_DIRECTORY_FILE, FILE_OPEN) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if !open.is_dir() {
        close_handle(d, &open.fid);
        return ENOTDIR;
    }
    /* 服务端的枚举位置只跟句柄走，所以每次回调都从头扫到 index（O(n)）。 */
    let mut seen: u64 = 0;
    let mut found: Option<DirEntry> = None;
    'scan: loop {
        let batch = match query_directory(d, &open.fid) {
            Ok(v) => v,
            Err(e) => {
                close_handle(d, &open.fid);
                return e;
            }
        };
        if batch.entries.is_empty() {
            break;
        }
        let more = batch.more;
        for e in batch.entries {
            if e.name.len() >= VFS_NAME_MAX {
                /* VFS 名字上限装不下：跳过（否则会把名字截断成另一个文件）。 */
                d.warn_once(WARN_LONG_NAME, "dir entry name too long; skipped");
                continue;
            }
            if seen == index {
                found = Some(e);
                break 'scan;
            }
            seen += 1;
        }
        if !more {
            break;
        }
    }
    close_handle(d, &open.fid);
    let entry = match found {
        Some(e) => e,
        None => return 1, /* 目录结束 */
    };
    let bytes = entry.name.as_bytes();
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), name_out, bytes.len());
        *name_out.add(bytes.len()) = 0;
        *out_ino = bind_ino(d, dir_ino, &entry.name);
        *out_type = if entry.attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            NODE_DIR
        } else {
            NODE_FILE
        };
    }
    0
}

unsafe extern "C" fn op_create(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    node_type: u32,
    out_ino: *mut u64,
) -> i32 {
    if out_ino.is_null() {
        return EINVAL;
    }
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL;
    };
    let is_dir = match node_type {
        NODE_DIR => true,
        NODE_FILE => false,
        _ => {
            crate::klog!("[cifs] create: node type {} unsupported", node_type);
            return EOPNOTSUPP;
        }
    };
    let nm = match name_arg(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let path = match build_path(d, dir_ino, &nm) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let (access, options) = if is_dir {
        (ACCESS_STAT, FILE_DIRECTORY_FILE)
    } else {
        (ACCESS_WRITE, 0)
    };
    match create_open(d, &path, access, options, FILE_CREATE) {
        Ok(o) => close_handle(d, &o.fid),
        Err(e) => return e,
    }
    let ino = bind_ino(d, dir_ino, &nm);
    unsafe { *out_ino = ino };
    0
}

unsafe extern "C" fn op_unlink(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
) -> i32 {
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL;
    };
    let nm = match name_arg(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let path = match build_path(d, dir_ino, &nm) {
        Ok(p) => p,
        Err(e) => return e,
    };
    /* 不带 FILE_DIRECTORY_FILE：文件与（空）目录都能被这个句柄删除。
     * FileDispositionInformation 只是打标记，真正删除发生在 CLOSE 时，
     * 所以必须先 SET_INFO 成功、再 CLOSE。 */
    let open = match create_open(d, &path, ACCESS_DELETE, 0, FILE_OPEN) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let rc = set_info(d, &open.fid, FILE_DISPOSITION_INFORMATION, &[1u8], 0);
    close_handle(d, &open.fid);
    if rc.is_ok() {
        forget(d, dir_ino, &nm);
    }
    match rc {
        Ok(()) => 0,
        Err(e) => e,
    }
}

unsafe extern "C" fn op_link(_sb: *mut Superblock, _ino: u64, _name: *const u8, _target: u64) -> i32 {
    /* SMB2 没有 POSIX 硬链接原语（FileLinkInformation 只在部分服务端可用）。 */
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
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL;
    };
    let onm = match name_arg(old_name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let nnm = match name_arg(new_name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let old_path = match build_path(d, old_dir, &onm) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new_path = match build_path(d, new_dir, &nnm) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let noreplace = flags & 1 != 0;
    if noreplace {
        /* RENAME_NOREPLACE：先看目标在不在（打开成功即存在）。 */
        if let Ok(o) = create_open(d, &new_path, ACCESS_STAT, 0, FILE_OPEN) {
            close_handle(d, &o.fid);
            return EEXIST;
        }
    }
    let open = match create_open(d, &old_path, ACCESS_DELETE, 0, FILE_OPEN) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let target = utf16le_of(new_path.as_bytes(), d);
    let mut data = Vec::with_capacity(24 + target.len());
    data.push(if noreplace { 0 } else { 1 }); /* ReplaceIfExists */
    data.extend_from_slice(&[0u8; 7]); /* Reserved */
    data.extend_from_slice(&[0u8; 8]); /* RootDirectory：同卷，用 0 */
    put_u32(&mut data, target.len() as u32);
    data.extend_from_slice(&target);
    put_u16(&mut data, 0); /* 名字长度补齐到偶数 */
    let rc = set_info(d, &open.fid, FILE_RENAME_INFORMATION, &data, 0);
    close_handle(d, &open.fid);
    if rc.is_ok() {
        rekey(d, old_dir, &onm, new_dir, &nnm);
    }
    match rc {
        Ok(()) => 0,
        Err(e) => e,
    }
}

unsafe extern "C" fn op_setattr(sb: *mut Superblock, ino: u64, s: *const Setattr) -> i32 {
    if s.is_null() {
        return EINVAL;
    }
    let Some(d) = (unsafe { data_of(sb) }) else {
        return EINVAL;
    };
    let sa = unsafe { &*s };
    if sa.valid & (ATTR_MODE | ATTR_UID | ATTR_GID) != 0 {
        crate::klog!("[cifs] chmod/chown unsupported on smb");
        return EOPNOTSUPP;
    }
    let path = match path_of(d, ino) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if sa.valid & ATTR_SIZE != 0 {
        let open = match create_open(d, &path, ACCESS_WRITE, 0, FILE_OPEN) {
            Ok(o) => o,
            Err(e) => return e,
        };
        if open.is_dir() {
            close_handle(d, &open.fid);
            return EISDIR;
        }
        let mut data = Vec::with_capacity(8);
        put_u64(&mut data, sa.size);
        let rc = set_info(d, &open.fid, FILE_END_OF_FILE_INFORMATION, &data, 0);
        close_handle(d, &open.fid);
        if let Err(e) = rc {
            return e;
        }
    }
    if sa.valid & (ATTR_ATIME | ATTR_MTIME) != 0 {
        let open = match create_open(d, &path, ACC_WRITE_ATTRIBUTES | ACCESS_STAT, 0, FILE_OPEN) {
            Ok(o) => o,
            Err(e) => return e,
        };
        let at = if sa.valid & ATTR_ATIME != 0 {
            filetime_from_unix(sa.atime_sec, sa.atime_nsec)
        } else {
            0
        };
        let mt = if sa.valid & ATTR_MTIME != 0 {
            filetime_from_unix(sa.mtime_sec, sa.mtime_nsec)
        } else {
            0
        };
        let mut data = Vec::with_capacity(36);
        put_u64(&mut data, 0); /* CreationTime：不改 */
        put_u64(&mut data, at);
        put_u64(&mut data, mt);
        put_u64(&mut data, 0); /* ChangeTime：让服务端自己刷 */
        put_u32(&mut data, 0); /* FileAttributes：不改 */
        let rc = set_info(d, &open.fid, FILE_BASIC_INFORMATION, &data, 0);
        close_handle(d, &open.fid);
        if let Err(e) = rc {
            return e;
        }
    }
    0
}

/// 后端操作表。`link` 有实现（返 `-EOPNOTSUPP`），四个 xattr 回调留 NULL。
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
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ---------------- 对外入口 ---------------- */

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
pub extern "C" fn wenkernel_cifs_mount_path(out: *mut u8, cap: i32) -> i32 {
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

/// 挂载点转成 NUL 结尾的 C 串（`wenkernel_vfs_mount` 要求）。
fn mount_path_cstr(p: *const u8) -> Result<Vec<u8>, i32> {
    let s = cstr(p)?;
    if s.is_empty() {
        return Err(EINVAL);
    }
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    Ok(v)
}

/// 挂载 SMB2 共享到 `path`。
///
/// `host` 为空走 127.0.0.1，`user`/`pass` 为空走 `guest` / 空口令。
/// 返回 0 成功，其余为负 errno（网络错误原样透传，如 `-ENETDOWN`）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_cifs_mount_at(
    host: *const u8,
    share: *const u8,
    user: *const u8,
    pass: *const u8,
    path: *const u8,
) -> i32 {
    /* 单会话门禁：一个后端只允许挂一次。判据必须与 `wenkernel_cifs_release()`
     * 一致——`G_SB` 非空即已占用（mount 失败时不会写入 `G_SB`，所以不会把
     * 「上次失败」误判成占用）。 */
    if !G_SB.load(Ordering::Acquire).is_null() {
        crate::klog!("[cifs] already mounted; one session per backend");
        return -EBUSY;
    }
    let host_s = match cstr(host) {
        Ok(v) => {
            if v.is_empty() {
                String::from("127.0.0.1")
            } else {
                v
            }
        }
        Err(e) => return e,
    };
    let share_raw = match cstr(share) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let share_s = String::from(share_raw.trim_matches('\\'));
    if share_s.is_empty() {
        crate::klog!("[cifs] mount: empty share name");
        return EINVAL;
    }
    let user_s = match cstr(user) {
        Ok(v) => {
            if v.is_empty() {
                String::from("guest")
            } else {
                v
            }
        }
        Err(e) => return e,
    };
    let pass_s = match cstr(pass) {
        Ok(v) => v,
        Err(_) => String::new(),
    };
    let mp = match mount_path_cstr(path) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let ip = match parse_ipv4(&host_s) {
        Some(v) => v,
        None => {
            crate::klog!("[cifs] bad ipv4 literal (hostnames unsupported)");
            return EINVAL;
        }
    };
    let sock = match tcp_open(ip, 445) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let data = Box::into_raw(Box::new(CifsData::new(sock)));
    let d: &CifsData = unsafe { &*data };

    if let Err(e) = negotiate(d) {
        d.close();
        unsafe { drop(Box::from_raw(data)) };
        return e;
    }
    if let Err(e) = session_setup(d, &user_s, &pass_s) {
        d.close();
        unsafe { drop(Box::from_raw(data)) };
        return e;
    }
    if let Err(e) = tree_connect(d, &host_s, &share_s) {
        d.close();
        unsafe { drop(Box::from_raw(data)) };
        return e;
    }
    /* 根 ino 的定位信息是空向量（表示 share 根）。 */
    d.nodes
        .borrow_mut()
        .insert(ROOT_INO, (Vec::new(), String::new()));

    let sb = Box::into_raw(Box::new(Superblock {
        magic: CIFS_MAGIC,
        fs_data: data as *mut c_void,
        ops: &OPS,
        root_ino: ROOT_INO,
    }));
    unsafe {
        let _ = wenkernel_vfs_mkdir(mp.as_ptr());
    }
    let rc = unsafe { wenkernel_vfs_mount(mp.as_ptr(), sb as *mut c_void) };
    if rc < 0 {
        crate::klog!("[cifs] vfs mount failed: {}", rc);
        d.close();
        unsafe {
            drop(Box::from_raw(sb));
            drop(Box::from_raw(data));
        }
        return rc;
    }
    mount_path_store(mp.as_ptr());
    G_SB.store(sb, Ordering::Release);
    crate::klog!("[cifs] mounted {} on {}", host_s.as_str(), share_s.as_str());
    0
}

/// 断开并释放 cifs 状态（成功返回 0；没有挂载也返回 0）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_cifs_release() -> i32 {
    let sb = G_SB.swap(ptr::null_mut(), Ordering::AcqRel);
    mount_path_clear();
    if sb.is_null() {
        return 0;
    }
    unsafe {
        let data = (*sb).fs_data as *mut CifsData;
        if !data.is_null() {
            (*data).close();
            drop(Box::from_raw(data));
        }
        drop(Box::from_raw(sb));
    }
    0
}

/* ---------------- 自测 ---------------- */

/// 离线编解码断言。失败逐条打日志，返回 false。
fn encode_selftest() -> bool {
    let dummy = CifsData::new(-1);
    let mut ok = true;
    macro_rules! chk {
        ($name:literal, $cond:expr) => {
            if !$cond {
                ok = false;
                crate::klog!("[cifs] selftest {} FAIL", $name);
            }
        };
    }

    /* 1. NetBIOS 长度头。 */
    let body = [0xAAu8; 100];
    match wrap_frame(&body) {
        Ok(f) => {
            chk!("wrap-len", f.len() == 104);
            chk!("wrap-type", f[0] == 0x00);
            chk!("wrap-hdr", f[1] == 0 && f[2] == 0 && f[3] == 100);
            let mut hdr = [0u8; 4];
            hdr.copy_from_slice(&f[..4]);
            chk!("parse-len", parse_frame_len(&hdr) == Ok(100));
        }
        Err(_) => chk!("wrap-frame", false),
    }
    chk!("parse-type", parse_frame_len(&[1, 0, 0, 100]).is_err());
    chk!("parse-cap", parse_frame_len(&[0, 0x10, 0, 1]).is_err());
    chk!("wrap-empty", wrap_frame(&[]).is_err());

    /* 2. SMB2 头。 */
    let mid: u64 = 0x0102_0304_0506_0708;
    let tree: u32 = 0x1122_3344;
    let sess: u64 = 0x0A0B_0C0D_0E0F_1011;
    let mut h = Vec::new();
    smb2_header(&mut h, CMD_CREATE, mid, tree, sess);
    chk!("hdr-len", h.len() == 64);
    chk!("hdr-sig", h[0..4] == SMB2_SIG);
    chk!("hdr-size", le16(&h, 4) == 64);
    chk!("hdr-credit", le16(&h, 6) == 1);
    chk!("hdr-status", le32(&h, 8) == 0);
    chk!("hdr-cmd", le16(&h, 12) == CMD_CREATE);
    chk!("hdr-creq", le16(&h, 14) == 1);
    chk!("hdr-flags", le32(&h, 16) == 0);
    chk!("hdr-next", le32(&h, 20) == 0);
    chk!("hdr-mid", le64(&h, 24) == mid);
    chk!("hdr-tree", le32(&h, 36) == tree);
    chk!("hdr-sess", le64(&h, 40) == sess);
    chk!("hdr-sig-zero", h[48..64].iter().all(|&b| b == 0));

    /* 3. CREATE / READ / WRITE / SET_INFO / QUERY_INFO / QUERY_DIRECTORY 布局。 */
    let fid = [0x11u8; 16];
    let cb = create_body(&[0x41, 0x00], ACCESS_READ, FILE_DIRECTORY_FILE, FILE_OPEN);
    chk!("create-size", le16(&cb, 0) == 57);
    chk!("create-namelen", cb.len() == 58);
    chk!("create-nameoff", le16(&cb, 44) == 120);
    chk!("create-namelen-field", le16(&cb, 46) == 2);
    chk!("create-ctx", le32(&cb, 48) == 0 && le32(&cb, 52) == 0);
    chk!("create-payload", cb[56] == 0x41 && cb[57] == 0x00);

    let rb = read_body(&fid, 128, 4096);
    chk!("read-size", rb.len() == 49 && le16(&rb, 0) == 49);
    chk!("read-len", le32(&rb, 4) == 128);
    chk!("read-off", le64(&rb, 8) == 4096);
    chk!("read-fid", rb[16..32] == fid);

    let wb = write_body(&fid, b"xy", 5);
    chk!("write-size", le16(&wb, 0) == 49);
    chk!("write-dataoff", le16(&wb, 2) == 112);
    chk!("write-len", le32(&wb, 4) == 2);
    chk!("write-off", le64(&wb, 8) == 5);
    chk!("write-fid", wb[16..32] == fid);
    chk!("write-payload", wb[48] == b'x' && wb[49] == b'y' && wb.len() == 50);

    let si = set_info_body(&fid, FILE_RENAME_INFORMATION, b"zz", 0);
    chk!("setinfo-size", le16(&si, 0) == 33);
    chk!("setinfo-type", si[2] == INFO_FILE);
    chk!("setinfo-class", si[3] == FILE_RENAME_INFORMATION);
    chk!("setinfo-len", le32(&si, 4) == 2);
    chk!("setinfo-off", le16(&si, 8) == 96);
    chk!("setinfo-fid", si[16..32] == fid);
    chk!("setinfo-payload", si[32] == b'z' && si[33] == b'z' && si.len() == 34);

    let qi = query_info_body(&fid, FILE_STANDARD_INFORMATION, 24);
    chk!("qinfo-size", qi.len() == 40 && le16(&qi, 0) == 41);
    chk!("qinfo-type", qi[2] == INFO_FILE);
    chk!("qinfo-class", qi[3] == FILE_STANDARD_INFORMATION);
    chk!("qinfo-len", le32(&qi, 4) == 24);
    chk!("qinfo-fid", qi[24..40] == fid);

    let qd = query_dir_body(&fid, DIR_BUF);
    chk!("qdir-size", qd.len() == 32 && le16(&qd, 0) == 33);
    chk!("qdir-class", qd[2] == FILE_ID_BOTH_DIRECTORY_INFORMATION);
    chk!("qdir-len", le32(&qd, 28) == DIR_BUF);

    /* 3b. 响应头解析（这几处最容易把宽度/偏移读错位）。 */
    let mut rr = [0u8; 24];
    rr[0..2].copy_from_slice(&17u16.to_le_bytes());
    rr[2] = 80; /* DataOffset */
    rr[4..8].copy_from_slice(&7u32.to_le_bytes()); /* DataLength */
    chk!("rresp-meta", parse_read_resp_meta(&rr) == Ok((80, 7)));

    let mut br = [0u8; 16];
    br[0..2].copy_from_slice(&9u16.to_le_bytes());
    br[2..4].copy_from_slice(&72u16.to_le_bytes());
    br[4..8].copy_from_slice(&11u32.to_le_bytes());
    chk!("bresp-meta", parse_buf_resp_meta(&br) == Ok((72, 11)));

    let mut sr = [0u8; 8];
    sr[0..2].copy_from_slice(&9u16.to_le_bytes());
    sr[2..4].copy_from_slice(&1u16.to_le_bytes()); /* SessionFlags（2 字节） */
    sr[4..6].copy_from_slice(&88u16.to_le_bytes());
    sr[6..8].copy_from_slice(&120u16.to_le_bytes());
    chk!("sresp-meta", parse_session_setup_resp(&sr) == Ok((88, 120)));
    chk!("sresp-short", parse_session_setup_resp(&[9u8]).is_err());

    /* 3c. FileStandardInformation（带 / 不带 2 字节 StructureSize 两种约定）。 */
    let mut si = [0u8; 24];
    si[0..2].copy_from_slice(&24u16.to_le_bytes());
    si[10..18].copy_from_slice(&4096u64.to_le_bytes());
    si[18..22].copy_from_slice(&2u32.to_le_bytes());
    chk!("std-ss", parse_standard_info(&si) == Ok((4096, 2, false)));
    let mut si2 = [0u8; 22];
    si2[8..16].copy_from_slice(&777u64.to_le_bytes());
    si2[16..20].copy_from_slice(&1u32.to_le_bytes());
    si2[21] = 1;
    chk!("std-noss", parse_standard_info(&si2) == Ok((777, 1, true)));
    chk!("std-short", parse_standard_info(&[0u8; 8]).is_err());

    /* 4. 目录项链（NextEntryOffset 走链 + 名字 UTF-16LE，名字在 off+102）。 */
    let mut db = Vec::new();
    db.resize(220, 0u8);
    db[0..4].copy_from_slice(&112u32.to_le_bytes()); /* 第 1 条 next = 112（名字占 102..106） */
    db[56..60].copy_from_slice(&FILE_ATTRIBUTE_DIRECTORY.to_le_bytes());
    db[60..64].copy_from_slice(&4u32.to_le_bytes());
    db[102] = b'a';
    db[104] = b'b';
    db[112..116].copy_from_slice(&0u32.to_le_bytes()); /* 第 2 条 next = 0 */
    db[168..172].copy_from_slice(&FILE_ATTRIBUTE_NORMAL.to_le_bytes());
    db[172..176].copy_from_slice(&6u32.to_le_bytes());
    for (i, c) in b"dir".iter().enumerate() {
        db[214 + i * 2] = *c;
    }
    match parse_dir_entries(&db, &dummy) {
        Ok(v) => {
            chk!("dirent-count", v.len() == 2);
            chk!("dirent-name0", v[0].name == "ab");
            chk!("dirent-dir0", v[0].attrs & FILE_ATTRIBUTE_DIRECTORY != 0);
            chk!("dirent-name1", v[1].name == "dir");
            chk!("dirent-dir1", v[1].attrs & FILE_ATTRIBUTE_DIRECTORY == 0);
        }
        Err(_) => chk!("dirent-parse", false),
    }

    /* 5. NTLMSSP Type1 布局。 */
    let t1 = ntlmssp_type1("DOM", "WS");
    chk!("t1-sig", t1[0..8] == NTLM_SIG);
    chk!("t1-type", le32(&t1, 8) == NTLM_TYPE1);
    chk!("t1-flags", le32(&t1, 12) == NTLM_FLAGS_TYPE1);
    chk!("t1-wants-unicode", le32(&t1, 12) & NTLM_FLAG_UNICODE != 0);
    chk!("t1-wants-ext", le32(&t1, 12) & NTLM_FLAG_EXTENDED_SESS != 0);
    chk!("t1-domlen", le16(&t1, 16) == 6 && le16(&t1, 18) == 6);
    chk!("t1-domoff", le32(&t1, 20) == 32);
    chk!("t1-wslen", le16(&t1, 24) == 4 && le32(&t1, 28) == 38);
    chk!("t1-total", t1.len() == 42);
    chk!(
        "t1-payload",
        t1[32] == b'D' && t1[34] == b'O' && t1[36] == b'M' && t1[38] == b'W' && t1[40] == b'S'
    );

    /* 6. NTLMSSP Type2 解析（含 TargetInfo 越界拒绝）。 */
    let mut ti = Vec::new();
    put_u16(&mut ti, 2); /* MsvAvNbDomainName */
    put_u16(&mut ti, 12);
    ti.extend_from_slice(&utf16le_of(b"Domain", &dummy));
    put_u32(&mut ti, 0); /* EOL */
    let mut t2raw = Vec::new();
    t2raw.resize(48, 0u8);
    t2raw[0..8].copy_from_slice(&NTLM_SIG);
    t2raw[8..12].copy_from_slice(&NTLM_TYPE2.to_le_bytes());
    t2raw[20..24].copy_from_slice(&(NTLM_FLAGS_TYPE1 | NTLM_FLAG_NTLM).to_le_bytes());
    t2raw[24..32].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    t2raw[40..42].copy_from_slice(&(ti.len() as u16).to_le_bytes());
    t2raw[44..48].copy_from_slice(&48u32.to_le_bytes());
    t2raw.extend_from_slice(&ti);
    match parse_type2(&t2raw) {
        Ok(t2) => {
            chk!("t2-challenge", t2.server_challenge == [1, 2, 3, 4, 5, 6, 7, 8]);
            chk!("t2-ti", t2.target_info == ti);
            chk!("t2-unicode", t2.flags & NTLM_FLAG_UNICODE != 0);
            chk!("t2-domain", target_info_domain(&t2.target_info).as_deref() == Some("Domain"));
        }
        Err(_) => chk!("t2-parse", false),
    }
    chk!("t2-short", parse_type2(&[0u8; 10]).is_err());
    let mut bad = t2raw.clone();
    bad[44..48].copy_from_slice(&9999u32.to_le_bytes());
    chk!("t2-ti-range", parse_type2(&bad).is_err());

    /* 7. NTLMv2 blob 布局。 */
    let blob = ntlmv2_blob(&[1, 2, 3, 4], 0x1122_3344_5566_7788, &[0xAA; 8]);
    chk!("blob-len", blob.len() == 36);
    chk!("blob-hdr", blob[0] == 1 && blob[1] == 1 && blob[2..8].iter().all(|&b| b == 0));
    chk!("blob-ts", le64(&blob, 8) == 0x1122_3344_5566_7788);
    chk!("blob-cc", blob[16..24] == [0xAA; 8]);
    chk!("blob-rsv", le32(&blob, 24) == 0);
    chk!("blob-ti", blob[28..32] == [1, 2, 3, 4]);
    chk!("blob-eol", le32(&blob, 32) == 0);

    /* 8. NTLMv2 自洽校验：从自己产出的 Type3 里取 blob 再独立复算。
     *    注意这只验证「拼装正确」，原语正确性由 crypto.rs 的 RFC 向量负责。 */
    let t2 = NtlmType2 {
        flags: NTLM_FLAGS_TYPE1 | NTLM_FLAG_NTLM,
        server_challenge: [1, 2, 3, 4, 5, 6, 7, 8],
        target_info: ti.clone(),
    };
    let t3 = ntlmssp_type3("User", "password", "Domain", &t2, [0xAA; 8], 0x1122_3344_5566_7788);
    chk!("t3-sig", t3[0..8] == NTLM_SIG);
    chk!("t3-type", le32(&t3, 8) == NTLM_TYPE3);
    let nt_off = le32(&t3, 24) as usize;
    let nt_len = le16(&t3, 20) as usize;
    chk!("t3-nt-range", nt_off + nt_len <= t3.len() && nt_len > 16);
    if nt_off + nt_len <= t3.len() && nt_len > 16 {
        let nt_resp = &t3[nt_off..nt_off + nt_len];
        let blob = &nt_resp[16..];
        let nt_hash = md4(&utf16le_of(b"password", &dummy));
        chk!(
            "nt-hash",
            nt_hash
                == [
                    0x88, 0x46, 0xF7, 0xEA, 0xEE, 0x8F, 0xB1, 0x17, 0xAD, 0x06, 0xBD, 0xD8, 0x30,
                    0xB7, 0x58, 0x6C
                ]
        );
        let mut key_src = utf16le_of(b"USER", &dummy);
        key_src.extend_from_slice(&utf16le_of(b"Domain", &dummy));
        let v2 = hmac_md5(&nt_hash, &key_src);
        let mut buf = Vec::new();
        buf.extend_from_slice(&t2.server_challenge);
        buf.extend_from_slice(blob);
        let proof = hmac_md5(&v2, &buf);
        chk!("t3-proof", proof[..] == nt_resp[..16]);
        chk!("t3-blob-ts", le64(blob, 8) == 0x1122_3344_5566_7788);
        chk!("t3-blob-cc", blob[16..24] == [0xAA; 8]);
        chk!("t3-blob-eol", le32(blob, blob.len() - 4) == 0);
        /* 域名字段回读（Type3 里 Domain 是 UTF-16LE，字段在 28：len/maxlen/off）。 */
        let dom_off = le32(&t3, 32) as usize;
        let dom_len = le16(&t3, 28) as usize;
        chk!(
            "t3-domain",
            dom_len == 12
                && dom_off + dom_len <= t3.len()
                && utf8_of_utf16le(&t3[dom_off..dom_off + dom_len], &dummy) == "Domain"
        );
    }
    chk!("t3-lm-len", le16(&t3, 12) == 24);

    /* 9. FILETIME 换算。 */
    chk!("ft-zero", filetime_from_unix(0, 0) == 0);
    let ft = filetime_from_unix(1_000_000_000, 123_456_700);
    chk!("ft-value", ft == 126_444_736_001_234_567);
    chk!("ft-back", unix_from_filetime(ft) == (1_000_000_000, 123_456_700));
    chk!("ft-unset", unix_from_filetime(0) == (0, 0));

    /* 10. NTSTATUS 映射。 */
    chk!("map-ok", map_status(STATUS_SUCCESS) == 0);
    chk!("map-noent", map_status(STATUS_OBJECT_NAME_NOT_FOUND) == ENOENT);
    chk!("map-path", map_status(STATUS_OBJECT_PATH_NOT_FOUND) == ENOENT);
    chk!("map-exist", map_status(STATUS_OBJECT_NAME_COLLISION) == EEXIST);
    chk!("map-acces", map_status(STATUS_ACCESS_DENIED) == EACCES);
    chk!("map-logon", map_status(STATUS_LOGON_FAILURE) == EACCES);
    chk!("map-notdir", map_status(STATUS_NOT_A_DIRECTORY) == ENOTDIR);
    chk!("map-isdir", map_status(STATUS_FILE_IS_A_DIRECTORY) == EISDIR);
    chk!("map-notempty", map_status(STATUS_DIRECTORY_NOT_EMPTY) == ENOTEMPTY);
    chk!("map-nospc", map_status(STATUS_DISK_FULL) == ENOSPC);
    chk!("map-rofs", map_status(STATUS_MEDIA_WRITE_PROTECTED) == EROFS);
    chk!("map-unsup", map_status(STATUS_NOT_SUPPORTED) == EOPNOTSUPP);
    chk!("map-inval", map_status(STATUS_INVALID_PARAMETER) == EINVAL);
    chk!("map-other", map_status(0xDEAD_BEEF) == EIO);

    /* 11. 名字编解码。 */
    chk!("u16-ascii", utf16le_of(b"abc", &dummy) == [0x61, 0, 0x62, 0, 0x63, 0]);
    let cjk = "目录.txt";
    let enc = utf16le_of(cjk.as_bytes(), &dummy);
    chk!("u16-cjk-len", enc.len() == cjk.chars().count() * 2);
    chk!("u16-cjk-back", utf8_of_utf16le(&enc, &dummy) == cjk);
    /* 代理对（U+1F600 = F0 9F 98 80）被跳过。 */
    chk!("u16-surrogate", utf16le_of("\u{1F600}".as_bytes(), &dummy).is_empty());

    /* 12. ino binding 与定位表。 */
    let a = bind_ino(&dummy, ROOT_INO, "a.txt");
    let b = bind_ino(&dummy, ROOT_INO, "a.txt");
    let c = bind_ino(&dummy, ROOT_INO, "b.txt");
    chk!("ino-stable", a == b);
    chk!("ino-distinct", a != c);
    chk!("ino-not-root", a != ROOT_INO && a > 32);
    chk!("ino-path", path_of(&dummy, a).as_deref() == Ok("a.txt"));
    let child = bind_ino(&dummy, a, "inner");
    chk!("ino-path2", path_of(&dummy, child).as_deref() == Ok("a.txt/inner"));
    rekey(&dummy, ROOT_INO, "a.txt", ROOT_INO, "z.txt");
    chk!("ino-rekey", path_of(&dummy, a).as_deref() == Ok("z.txt"));
    forget(&dummy, ROOT_INO, "z.txt");
    chk!("ino-forget", path_of(&dummy, a).is_err());

    /* 13. 名字分量校验。 */
    chk!("name-ok", name_arg(b"ok\0".as_ptr()).as_deref() == Ok("ok"));
    chk!("name-empty", name_arg(b"\0".as_ptr()).is_err());
    chk!("name-dotdot", name_arg(b"..\0".as_ptr()).is_err());
    chk!("name-slash", name_arg(b"a/b\0".as_ptr()).is_err());
    chk!("name-backslash", name_arg(b"a\\b\0".as_ptr()).is_err());
    chk!("name-null", name_arg(ptr::null()).is_err());

    /* 14. IPv4 字面量。 */
    chk!("ip-loop", parse_ipv4("127.0.0.1") == Some(0x7F00_0001));
    chk!("ip-empty", parse_ipv4("") == Some(0x7F00_0001));
    chk!("ip-local", parse_ipv4("localhost") == Some(0x7F00_0001));
    chk!("ip-192", parse_ipv4("192.168.1.10") == Some(0xC0A8_010A));
    chk!("ip-bad", parse_ipv4("192.168.1").is_none());
    chk!("ip-range", parse_ipv4("300.1.1.1").is_none());
    chk!("ip-name", parse_ipv4("server").is_none());

    ok
}

/// 自测：离线编解码断言 + 连 127.0.0.1:445 探测。
///
/// 返回 1 PASS / 0 FAIL / -1 SKIP（本机没有 SMB 服务端）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_cifs_selftest() -> i32 {
    if !encode_selftest() {
        return 0;
    }
    let sock = match tcp_open(0x7F00_0001, 445) {
        Ok(s) => s,
        Err(_) => {
            crate::klog!("[cifs] no smb server on 127.0.0.1:445 -> SKIP");
            return -1;
        }
    };
    let data = Box::into_raw(Box::new(CifsData::new(sock)));
    let d: &CifsData = unsafe { &*data };
    let mut rc = 1;
    match negotiate(d) {
        Ok(dialect) => {
            crate::klog!("[cifs] negotiate ok, dialect {:#06x}", dialect);
            match session_setup(d, "guest", "") {
                Ok(()) => crate::klog!("[cifs] guest session established"),
                /* 服务端拒绝 guest 属正常（说明 SMB2 对话本身是通的）。 */
                Err(EACCES) => crate::klog!("[cifs] guest session denied (expected)"),
                Err(_) => rc = 0,
            }
        }
        Err(e) => {
            crate::klog!("[cifs] negotiate failed: {}", e);
            rc = 0;
        }
    }
    d.close();
    unsafe { drop(Box::from_raw(data)) };
    rc
}

