// SPDX-License-Identifier: GPL-3.0-or-later
//! WenKernel initramfs —— 解析 cpio "newc"(SVR4) 归档并填充 tmpfs 根（Rust）。


use alloc::vec::Vec;

use crate::tmpfs;

const CPIO_MAGIC: &[u8; 6] = b"070701";
const CPIO_MAGIC_CRC: &[u8; 6] = b"070702";
const HEADER_LEN: usize = 110;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// `wenkernel_vfs_attr` 的 Rust 镜像（96 字节）。
/// M10.4 起内核侧追加了 uid/gid/rdev 与三个时间戳，本结构必须同步扩展，
/// 否则 `wenkernel_vfs_stat` 会往调用方栈上多写 56 字节。
#[repr(C)]
struct StatAttr {
    ino: u64,
    typ: u32,
    mode: u32,
    size: u64,
    nlink: u64,
    uid: u32,
    gid: u32,
    rdev: u64,
    atime_sec: i64,
    atime_nsec: u64,
    mtime_sec: i64,
    mtime_nsec: u64,
    ctime_sec: i64,
    ctime_nsec: u64,
}

unsafe extern "C" {
    static _binary_initramfs_cpio_start: u8;
    static _binary_initramfs_cpio_end: u8;

    static _binary_alpine_boot_cpio_start: u8;
    static _binary_alpine_boot_cpio_end: u8;

    fn wenkernel_vfs_open(path: *const u8, flags: u64, mode: u64) -> i64;
    fn wenkernel_vfs_read(fd: i64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vfs_close(fd: i64) -> i64;
    fn wenkernel_vfs_stat(path: *const u8, out: *mut StatAttr) -> i32;
}

fn hex8(b: &[u8]) -> Option<u32> {
    if b.len() < 8 {
        return None;
    }
    let mut v: u32 = 0;
    for &c in &b[..8] {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'a'..=b'f' => (c - b'a') as u32 + 10,
            b'A'..=b'F' => (c - b'A') as u32 + 10,
            _ => return None,
        };
        v = (v << 4) | d;
    }
    Some(v)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// 把归档内的相对路径拆成规范分量（忽略空、`.`，`..` 回退一级）。
fn components(name: &[u8]) -> Vec<&[u8]> {
    let mut v: Vec<&[u8]> = Vec::new();
    for part in name.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            v.pop();
            continue;
        }
        v.push(part);
    }
    v
}

/// M10.4：cpio 头里的元数据。mode 已剥掉文件类型位，mtime 为 0（归档未记）
/// 时用 `None` 让 tmpfs 落到当前时间。
#[derive(Clone, Copy)]
struct Meta {
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
}

/// 逐级取得或创建 `name` 的父目录路径，返回末端目录 inode。
/// 中间目录用默认 0755 root:root——归档里只有叶条目带自己的元数据，
/// 父目录若真有独立条目，会在它自己被处理时套上正确的 mode/owner。
fn resolve_parent(name: &[u8]) -> Option<(u64, Vec<&[u8]>)> {
    let comps = components(name);
    if comps.is_empty() {
        return None;
    }
    let last = comps.len() - 1;
    let mut cur = 1u64;
    for &comp in &comps[..last] {
        match tmpfs::mkdir(cur, comp) {
            Some(i) => cur = i,
            None => return None,
        }
    }
    Some((cur, comps))
}

/// 创建目录（含中间路径），并把归档元数据套到叶目录上。
fn resolve_dir(name: &[u8], meta: Meta) -> Option<u64> {
    let mut cur = 1u64;
    let comps = components(name);
    let last = comps.len().checked_sub(1)?;
    for &comp in &comps[..last] {
        cur = tmpfs::mkdir(cur, comp)?;
    }
    tmpfs::mkdir_meta(cur, comps[last], meta.mode, meta.uid, meta.gid, meta.mtime)
}

/// 创建文件：先确保父目录存在，再写入叶节点并套上归档元数据。
fn resolve_file(name: &[u8], data: &[u8], meta: Meta) -> bool {
    let (parent, comps) = match resolve_parent(name) {
        Some(v) => v,
        None => return false,
    };
    let last = comps.len() - 1;
    tmpfs::mkfile_meta(parent, comps[last], data, meta.mode, meta.uid, meta.gid, meta.mtime)
        .is_some()
}

/// 创建符号链接：先确保父目录存在，再在叶上建链接。
/// cpio 归档里符号链接的 data 就是目标路径（不含 NUL）。权限位由 tmpfs 固定
/// 为 lrwxrwxrwx，这里只把 owner/mtime 带过去。
fn resolve_link(name: &[u8], target: &[u8], meta: Meta) -> bool {
    let (parent, comps) = match resolve_parent(name) {
        Some(v) => v,
        None => return false,
    };
    let last = comps.len() - 1;
    tmpfs::mklink_meta(parent, comps[last], target, meta.uid, meta.gid, meta.mtime).is_some()
}

/// 解析 cpio 归档并填充 tmpfs 根，返回成功创建的条目数。
pub fn unpack(archive: &[u8]) -> usize {
    let mut off = 0usize;
    let mut count = 0usize;
    while off + HEADER_LEN <= archive.len() {
        let hdr = &archive[off..off + HEADER_LEN];
        if &hdr[0..6] != CPIO_MAGIC && &hdr[0..6] != CPIO_MAGIC_CRC {
            break;
        }
        let mode = match hex8(&hdr[14..22]) {
            Some(m) => m,
            None => break,
        };
        /* M10.4：uid/gid/mtime（cpio newc 头偏移 22/30/46，各 8 位十六进制）。
         * 解析失败按 0 处理：归档元数据缺失不该让整个条目作废。mtime 为 0
         * 视作「未记录」，交给 tmpfs 落当前时间。 */
        let uid = hex8(&hdr[22..30]).unwrap_or(0);
        let gid = hex8(&hdr[30..38]).unwrap_or(0);
        let raw_mtime = hex8(&hdr[46..54]).unwrap_or(0);
        let filesize = match hex8(&hdr[54..62]) {
            Some(s) => s as usize,
            None => break,
        };
        let namesize = match hex8(&hdr[94..102]) {
            Some(s) => s as usize,
            None => break,
        };
        if namesize == 0 || off + HEADER_LEN + namesize > archive.len() {
            break;
        }
        let name_field = &archive[off + HEADER_LEN..off + HEADER_LEN + namesize];
        let name_len = name_field.iter().position(|&b| b == 0).unwrap_or(name_field.len());
        let name = &name_field[..name_len];

        let data_start = align4(off + HEADER_LEN + namesize);
        let data_end = match data_start.checked_add(filesize) {
            Some(e) if e <= archive.len() => e,
            _ => break,
        };
        let data = &archive[data_start..data_end];
        let next = align4(data_end);

        if name == b"TRAILER!!!" {
            break;
        }
        if !name.is_empty() {
            let ftype = mode & S_IFMT;
            let meta = Meta {
                mode: mode & 0o7777,
                uid,
                gid,
                mtime: if raw_mtime == 0 { None } else { Some(raw_mtime as i64) },
            };
            if ftype == S_IFDIR {
                if resolve_dir(name, meta).is_some() {
                    count += 1;
                }
            } else if ftype == S_IFREG || ftype == 0 {
                if resolve_file(name, data, meta) {
                    count += 1;
                }
            } else if ftype == S_IFLNK {
                // 归档里符号链接的 data 就是目标路径，不含结尾 0。
                if resolve_link(name, data, meta) {
                    count += 1;
                }
            }
            // 其他类型（设备节点/FIFO/socket）暂不建，直接跳过。
        }
        off = next;
    }
    count
}

fn selftest() -> bool {
    unsafe {
        let fd = wenkernel_vfs_open(b"/init\0".as_ptr(), 0, 0);
        if fd < 3 {
            return false;
        }
        let mut buf = [0u8; 128];
        let n = wenkernel_vfs_read(fd, buf.as_mut_ptr(), buf.len() as u64);
        wenkernel_vfs_close(fd);
        if n <= 0 {
            return false;
        }

        let mut st: StatAttr = core::mem::zeroed();
        if wenkernel_vfs_stat(b"/etc/motd\0".as_ptr(), &mut st) != 0 {
            return false;
        }
        if st.typ != 1 || st.size == 0 {
            return false;
        }
        true
    }
}

/// 解包内嵌 initramfs 并做自测，返回是否通过。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_initramfs_init() -> bool {
    let start = unsafe { &_binary_initramfs_cpio_start as *const u8 as usize };
    let end = unsafe { &_binary_initramfs_cpio_end as *const u8 as usize };
    if end <= start {
        return false;
    }
    let archive = unsafe { core::slice::from_raw_parts(start as *const u8, end - start) };
    let n = unpack(archive);
    n > 0 && selftest()
}

/// M10.9：解包 bootloader 传入的**外部 initrd**（GRUB `initrd` / QEMU `-initrd`）。
/// `buf` 是 C++ 侧经 `direct_map()` 转好的内核虚拟地址；长度与魔数校验由调用方
/// （kmain）完成。这里先接受未压缩 newc；否则按魔数尝试 gzip/xz/zstd/lz4-legacy
/// 解压（上限 [`crate::codec::MAX_INITRD_OUT`]），再走 newc 解析；解压失败返 0，
/// 调用方维持原来的 SKIP 语义。格式与限制见 `docs/codecs.md`。
/// 解包时机与语义同 `wenkernel_initramfs_alpine_boot_init()`：在主 initramfs 之后、
/// devfs/procfs 挂载之前调用；存在时由 kmain 用本函数**替代**嵌入 alpine 段。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_initramfs_unpack_external(buf: *const u8, len: u64) -> i64 {
    if buf.is_null() || len == 0 {
        return 0;
    }
    let archive = unsafe { core::slice::from_raw_parts(buf, len as usize) };
    if archive.len() >= HEADER_LEN && archive[..6] != *CPIO_MAGIC && archive[..6] != *CPIO_MAGIC_CRC {
        /* M11：外部 initrd 常是 gzip/xz/zstd/lz4 压缩的 cpio。
         * 先按魔数解压（上限 512 MiB），再走原有 newc 解析。 */
        let Some(unpacked) = crate::codec::decompress_initrd(archive, crate::codec::MAX_INITRD_OUT)
        else {
            return 0;
        };
        crate::klog!(
            "[initrd] decompressed external initrd: {} -> {} bytes",
            archive.len(),
            unpacked.len()
        );
        return unpack(&unpacked) as i64;
    }
    unpack(archive) as i64
}

/// M10.3：解包可选的第二段归档（Alpine rootfs 启动层）。
/// 必须在主 initramfs 之后、devfs/procfs 挂载之前调用：
/// 目录取-or-建并存，文件/符号链接按名覆盖（同名条目落成 alpine 树版本）。
/// 归档缺席（非 cpio 魔数的占位对象）时解出 0，返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_initramfs_alpine_boot_init() -> i64 {
    let start = unsafe { &_binary_alpine_boot_cpio_start as *const u8 as usize };
    let end = unsafe { &_binary_alpine_boot_cpio_end as *const u8 as usize };
    if end <= start {
        return 0;
    }
    let archive = unsafe { core::slice::from_raw_parts(start as *const u8, end - start) };
    unpack(archive) as i64
}
