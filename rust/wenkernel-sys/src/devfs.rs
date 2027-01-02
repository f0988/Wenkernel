// SPDX-License-Identifier: GPL-3.0-or-later
//! WenKernel devfs —— `/dev` 字符设备后端雏形（Rust）。
//!
//! 设备来自内核内静态表；设备 inode 号 = 表下标 + 2（inode 1 为根目录）。
//! 读写语义按设备分派：null/zero/full/console/tty。

use alloc::boxed::Box;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::fsabi::{
    Attr, InodeOps, Superblock, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_SOCKET,
    NODE_SYMLINK,
};

/* M36：Linux DEVTMPFS_MAGIC —— systemd 用 statfs("/dev") 判断 devtmpfs 是否
 * 已经挂好；自定义 magic 会让它重复挂载 /dev。 */
const DEVFS_MAGIC: u64 = 0x0000_1cd1;

const ROOT_INO: u64 = 1;
const FIRST_DEV: u64 = 2;
/// M11.2：/dev/dri 与 /dev/dri/card0 的 inode 号段（避开字符/块设备段）。
const DRI_DIR_INO: u64 = 0x300;
const CARD0_INO: u64 = 0x301;
/// M23：/dev/dri/renderD128（GBM 渲染节点，major 226 minor 128）。
const RENDERD128_INO: u64 = 0x308;
/// M11.7：/dev/input 与 /dev/input/eventN 的 inode 号段。
const INPUT_DIR_INO: u64 = 0x302;
const EVENT_INO_BASE: u64 = 0x310;
/// M11.9：/dev/uinput（Linux 约定 major 10 minor 223）。
const UINPUT_INO: u64 = 0x303;
/// M11.13：/dev/fuse（FUSE 文本协议守护进程入口，major 10 minor 229）。
const FUSE_INO: u64 = 0x304;
/// M22：/dev/shm —— POSIX 共享内存的 tmpfs 落点。devfs 是静态表，必须
/// 先有目录节点，`mount -t tmpfs -o mode=1777 tmpfs /dev/shm` 才能挂上。
const SHM_DIR_INO: u64 = 0x305;
/// M22：/dev/ptmx（POSIX 伪终端主设备；Linux 惯例 major 5 minor 2）。
const PTMX_INO: u64 = 0x306;
/// M22：/dev/pts 目录，以及 /dev/pts/N 从设备的 inode 号段。
const PTS_DIR_INO: u64 = 0x307;
const PTS_INO_BASE: u64 = 0x520;
/// 伪终端槽上限（与 kernel/tty/pty.cpp 的 kMaxPtys 一致）。
const MAX_PTYS: usize = 16;
/// evdev 设备槽上限（与 drivers/input/evdev.h 的 kMaxEvdevDevices 一致）。
const MAX_EVDEV: usize = 8;
/// 块设备 inode 号段：避开字符设备（2..=2+DEVICES.len()）。
const BLK_INO_BASE: u64 = 0x100;
/* M24：/dev/fd、标准流链接的 inode 号段。符号链接目标由 op_read 回放，
 * VFS 的符号链接跟随逻辑直接读目标字符串，无需额外 readlink 回调。 */
const SYMLINK_INO_BASE: u64 = 0x330;
/// M24：mdev -s 动态创建的节点号段（静态表 + 符号链接之后）。
const DYN_INO_BASE: u64 = 0x400;
const MAX_DYN: usize = 64;
const DYN_NAME_MAX: usize = 64;
/// 与 VFS_SYMLINK_MAX（512）一致，供 /dev 下动态创建的符号链接保存目标。
const DYN_TARGET_MAX: usize = 512;

const O_RDWR: u64 = 2;

unsafe extern "C" {
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
    fn wenkernel_vfs_open(path: *const u8, flags: u64, mode: u64) -> i64;
    fn wenkernel_vfs_read(fd: i64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vfs_write(fd: i64, buf: *const u8, len: u64) -> i64;
    fn wenkernel_vfs_close(fd: i64) -> i64;
    fn wenkernel_vfs_stat(path: *const u8, out: *mut Attr) -> i32;
    fn wenkernel_vfs_setattr(path: *const u8, req: *const crate::fsabi::Setattr, follow_last: u64) -> i32;
    fn serial_puts_line(s: *const u8);

    /* M10.11：/dev/ttyS0 与 /dev/console 的读写走行规程（阻塞读一行、
     * OPOST 输出），与 fd 0-2 的特判路径同源。extern 声明与 syscall.rs
     * 共用同一 C 符号，指针类型统一为 u8。 */
    /* M24：tty1..tty6 按 VT 分派。WENKERNEL_VT_ACTIVE=0xFFFF 表示当前显示终端。 */
    fn wenkernel_vt_read(vt: u32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vt_write(vt: u32, buf: *const u8, len: u64) -> i64;

    /* M24：/dev/kmsg 读内核日志环形缓冲、写回串口/环形缓冲。 */
    fn wenkernel_klog_ring_read(out: *mut u8, cap: u64, clear: i32) -> u64;
    fn wenkernel_klog_write_bytes(buf: *const u8, len: u64);

    /// M9.4：块设备层桥（kernel/blk/blkdev.h）。
    /* M11.2：DRM 后端就绪查询（drivers/drm/drm.cpp）。 */
    fn wenkernel_drm_present() -> i32;
    fn wenkernel_blk_count() -> u32;
    fn wenkernel_blk_info(index: u32, name: *mut u8, name_len: u32,
                      sector_count: *mut u64, sector_size: *mut u32) -> i32;
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_blk_write(index: u32, offset: u64, buf: *const u8, len: u64) -> i64;

    /// M11.7：evdev 输入事件设备桥（drivers/input/evdev.cpp）。
    fn wenkernel_evdev_info(index: i32, name: *mut u8, name_cap: u32, phys: *mut u8,
                        phys_cap: u32, bustype: *mut u16, vendor: *mut u16,
                        product: *mut u16, version: *mut u16) -> i32;
    fn wenkernel_evdev_read(index: i32, buf: *mut u8, len: u32) -> i64;
    fn wenkernel_evdev_poll(index: i32, events: u32) -> u32;

    /// M22：伪终端桥（kernel/tty/pty.cpp）。devfs 只负责在 `/dev/pts/N` 上
    /// 暴露节点；真正的读写、行规程与 termios 都在 C++ 侧。
    /// `wenkernel_pty_used` 返回 1 表示该槽已被分配（readdir 用它枚举）。
    fn wenkernel_pty_used(index: i32) -> i32;

    /* M36: /dev/fb0 linear framebuffer read/write. */
    fn wenkernel_fb_present() -> i32;
    fn wenkernel_fb_dev_read(buf: *mut u8, off: u64, len: u64) -> i64;
    fn wenkernel_fb_dev_write(buf: *const u8, off: u64, len: u64) -> i64;
}

#[derive(Clone, Copy)]
enum Dev {
    Null,
    Zero,
    Full,
    /// M10.3：/dev/urandom 与 /dev/random 共用（同一 PRNG，不区分熵等级）。
    Random,
    /// M24：tty1..tty6，每个 VT 一份独立行规程状态。
    Vt(u32),
    /// M24：/dev/console、/dev/ttyS0 指向当前显示的 VT。
    VtActive,
    /// M24：/dev/tty 指向调用任务自己的控制 VT（多会话下不能跟着显示切换）。
    VtCurrent,
    /// M24：内核日志（dmesg/klogd）。
    Kmsg,
    /// M24：syslog 兼容节点（字符设备形态，写入丢弃；syslogd 用 Unix socket 时另说）。
    Log,
    /// M24：物理内存节点（占位，读写返回 EIO，不暴露真实内存）。
    Mem,
    /// M24：CMOS RTC 节点（占位；时间 syscall 已由 rtc.ko 驱动提供）。
    Rtc,
    /// M36: /dev/fb0 linear framebuffer.
    Fb,
}

struct Entry {
    name: &'static [u8],
    dev: Dev,
    /// M10.4：`st_rdev`，沿用 Linux 的老式编码 (major << 8) | minor。取与
    /// Linux `devices.txt` 一致的号，`ls -l /dev` 一类工具才会显示正常。
    rdev: u64,
}

/// M10.4：virtio 块设备的主设备号（Linux 254 = virtblk）。
const BLK_MAJOR: u64 = 254;

/// M28：/dev/log 在 Linux 上是 AF_UNIX socket 节点（journald 自己 bind），
/// stat 必须报 S_IFSOCK；其余静态节点仍是字符设备。
fn dev_node_type(dev: Dev) -> u32 {
    match dev {
        Dev::Log => NODE_SOCKET,
        _ => NODE_CHARDEV,
    }
}

static DEVICES: &[Entry] = &[
    Entry {
        name: b"null",
        dev: Dev::Null,
        rdev: (1 << 8) | 3,
    },
    Entry {
        name: b"zero",
        dev: Dev::Zero,
        rdev: (1 << 8) | 5,
    },
    Entry {
        name: b"full",
        dev: Dev::Full,
        rdev: (1 << 8) | 7,
    },
    Entry {
        name: b"console",
        dev: Dev::VtActive,
        rdev: (5 << 8) | 1,
    },
    Entry {
        name: b"tty",
        dev: Dev::VtCurrent,
        rdev: (5 << 8) | 0,
    },
    /* M10.11：/dev/ttyS0 是串口控制台别名；M24 起与 console 一样指向当前
     * 显示的 VT，串口登录与图形登录共用同一行规程。 */
    Entry {
        name: b"ttyS0",
        dev: Dev::VtActive,
        rdev: (4 << 8) | 64,
    },
    /* M10.3：musl/apk/ssh 一类程序启动即打开 /dev/urandom；random 同源。 */
    Entry {
        name: b"urandom",
        dev: Dev::Random,
        rdev: (1 << 8) | 9,
    },
    Entry {
        name: b"random",
        dev: Dev::Random,
        rdev: (1 << 8) | 8,
    },
    /* M24：tty1..tty6 —— 发行版 inittab 各起一个 getty，Ctrl+Alt+F 切换。 */
    Entry { name: b"tty0", dev: Dev::VtActive, rdev: (4 << 8) | 0 },
    Entry { name: b"tty1", dev: Dev::Vt(0), rdev: (4 << 8) | 1 },
    Entry { name: b"tty2", dev: Dev::Vt(1), rdev: (4 << 8) | 2 },
    Entry { name: b"tty3", dev: Dev::Vt(2), rdev: (4 << 8) | 3 },
    Entry { name: b"tty4", dev: Dev::Vt(3), rdev: (4 << 8) | 4 },
    Entry { name: b"tty5", dev: Dev::Vt(4), rdev: (4 << 8) | 5 },
    Entry { name: b"tty6", dev: Dev::Vt(5), rdev: (4 << 8) | 6 },
    /* M24：dmesg/klogd、syslog、内存与 RTC 的兼容节点。 */
    Entry { name: b"kmsg", dev: Dev::Kmsg, rdev: (1 << 8) | 11 },
    Entry { name: b"log", dev: Dev::Log, rdev: (1 << 8) | 3 },
    Entry { name: b"mem", dev: Dev::Mem, rdev: (1 << 8) | 1 },
    Entry { name: b"rtc", dev: Dev::Rtc, rdev: (10 << 8) | 135 },
    Entry { name: b"fb0", dev: Dev::Fb, rdev: (29 << 8) | 0 },
];

/* M24：符号链接目标。fd/stdin/stdout/stderr 在发行版脚本和 libc 里广泛
 * 使用；目标指向 procfs 的 per-process fd，天然跟随当前任务。 */
static SYMLINKS: &[(&[u8], &[u8])] = &[
    (b"fd", b"/proc/self/fd"),
    (b"stdin", b"/proc/self/fd/0"),
    (b"stdout", b"/proc/self/fd/1"),
    (b"stderr", b"/proc/self/fd/2"),
];

/* M24：syscall.rs 从 fd 反查 VT 时用的哨兵：-2 = 当前显示终端。 */
pub const VT_ACTIVE: i32 = -2;
pub const VT_CURRENT: i32 = -3;
const VT_ACTIVE_U32: u32 = 0xFFFF;
const VT_CURRENT_U32: u32 = 0xFFFE;

fn symlink_index(name: *const u8) -> Option<usize> {
    SYMLINKS
        .iter()
        .position(|(n, _)| cstr_eq(n, name))
}

fn symlink_target(ino: u64) -> Option<&'static [u8]> {
    let i = ino.checked_sub(SYMLINK_INO_BASE)? as usize;
    SYMLINKS.get(i).map(|(_, target)| *target)
}

/// /dev 节点的 fd 属于哪个 VT：-2 = 当前显示终端，0..5 = tty1..tty6，
/// -1 = 不是 tty。console/tty/ttyS0 这类别名走「当前显示终端」。
pub fn vt_index(ino: u64) -> i32 {
    let i = match dev_index(ino) {
        Some(i) => i,
        None => return -1,
    };
    match DEVICES[i].dev {
        Dev::Vt(v) => v as i32,
        Dev::VtActive => VT_ACTIVE,
        Dev::VtCurrent => VT_CURRENT,
        _ => -1,
    }
}

pub fn fb_index(ino: u64) -> i32 {
    match dev_index(ino) {
        Some(i) => match DEVICES[i].dev {
            Dev::Fb => 1,
            _ => 0,
        },
        None => 0,
    }
}

#[derive(Clone, Copy)]
struct DynEntry {
    name: [u8; DYN_NAME_MAX],
    len: usize,
    typ: u32,
    mode: u32,
    rdev: u64,
    target: [u8; DYN_TARGET_MAX],
    target_len: usize,
}

const EMPTY_DYN: DynEntry = DynEntry {
    name: [0; DYN_NAME_MAX],
    len: 0,
    typ: 0,
    mode: 0,
    rdev: 0,
    target: [0; DYN_TARGET_MAX],
    target_len: 0,
};

struct DynTable(core::cell::UnsafeCell<[DynEntry; MAX_DYN]>);
unsafe impl Sync for DynTable {}

static DYN_ENTRIES: DynTable = DynTable(core::cell::UnsafeCell::new([EMPTY_DYN; MAX_DYN]));
static DYN_LOCK: AtomicBool = AtomicBool::new(false);

/* 所有调用点都在 DYN_LOCK 保护下；用 UnsafeCell 避开 Rust 2024 的
 * static_mut_refs 拒绝（devfs 在 no_std 下没有标准 Mutex）。 */
fn dyn_table() -> &'static mut [DynEntry; MAX_DYN] {
    unsafe { &mut *DYN_ENTRIES.0.get() }
}

fn dyn_lock() {
    while DYN_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
}

fn dyn_unlock() {
    DYN_LOCK.store(false, Ordering::Release);
}

fn cstr_len(s: *const u8) -> usize {
    let mut n = 0usize;
    if s.is_null() {
        return 0;
    }
    unsafe {
        while *s.add(n) != 0 && n < DYN_NAME_MAX {
            n += 1;
        }
    }
    n
}

fn name_matches(entry: &DynEntry, name: *const u8, len: usize) -> bool {
    if entry.len != len || name.is_null() {
        return false;
    }
    unsafe {
        for i in 0..len {
            if entry.name[i] != *name.add(i) {
                return false;
            }
        }
    }
    true
}

fn dyn_lookup(name: *const u8) -> Option<usize> {
    let len = cstr_len(name);
    if len == 0 || len >= DYN_NAME_MAX {
        return None;
    }
    dyn_lock();
    let mut found = None;
    let table = dyn_table();
    unsafe {
        for i in 0..MAX_DYN {
            if table[i].len != 0 && name_matches(&table[i], name, len) {
                found = Some(i);
                break;
            }
        }
    }
    dyn_unlock();
    found
}

fn dyn_add(name: *const u8, typ: u32) -> i32 {
    let len = cstr_len(name);
    if len == 0 || len >= DYN_NAME_MAX {
        return -22; // EINVAL
    }
    dyn_lock();
    let mut rc = -28; // ENOSPC
    let table = dyn_table();
    unsafe {
        for i in 0..MAX_DYN {
            if table[i].len != 0 {
                continue;
            }
            let mut e = EMPTY_DYN;
            for k in 0..len {
                e.name[k] = *name.add(k);
            }
            e.len = len;
            e.typ = typ;
            e.mode = if typ == NODE_DIR {
                0o755
            } else if typ == NODE_SYMLINK {
                0o777
            } else if typ == NODE_CHARDEV || typ == NODE_BLOCKDEV {
                0o666
            } else {
                0o644
            };
            table[i] = e;
            rc = 0;
            break;
        }
    }
    dyn_unlock();
    rc
}

fn dyn_remove(name: *const u8) -> i32 {
    let len = cstr_len(name);
    dyn_lock();
    let mut rc = -2; // ENOENT
    let table = dyn_table();
    for i in 0..MAX_DYN {
        if table[i].len != 0 && name_matches(&table[i], name, len) {
            table[i] = EMPTY_DYN;
            rc = 0;
            break;
        }
    }
    dyn_unlock();
    rc
}

fn static_name_exists(name: *const u8) -> bool {
    if name.is_null() {
        return false;
    }
    if DEVICES.iter().any(|e| cstr_eq(e.name, name)) {
        return true;
    }
    symlink_index(name).is_some()
}

fn cstr_eq(name: &[u8], s: *const u8) -> bool {
    let mut i = 0usize;
    loop {
        let c = unsafe { *s.add(i) };
        if c == 0 {
            return i == name.len();
        }
        if i >= name.len() || name[i] != c {
            return false;
        }
        i += 1;
    }
}

fn dev_index(ino: u64) -> Option<usize> {
    if ino < FIRST_DEV {
        return None;
    }
    let i = (ino - FIRST_DEV) as usize;
    if i < DEVICES.len() {
        Some(i)
    } else {
        None
    }
}

/// 去掉内核写入的名称缓冲的结尾 0。
fn trim_name(name: &[u8]) -> &[u8] {
    match name.iter().position(|&c| c == 0) {
        Some(n) => &name[..n],
        None => name,
    }
}

/// 块设备 inode -> 槽位下标（只认已注册的设备）。
fn blk_index(ino: u64) -> Option<u32> {
    if ino < BLK_INO_BASE {
        return None;
    }
    let i = (ino - BLK_INO_BASE) as u32;
    if i < unsafe { wenkernel_blk_count() } {
        Some(i)
    } else {
        None
    }
}

/// 块设备容量（字节）；查询失败返回 None。
fn blk_capacity(index: u32) -> Option<u64> {
    let mut sectors = 0u64;
    let mut sector_size = 0u32;
    let r = unsafe {
        wenkernel_blk_info(index, ptr::null_mut(), 0, &mut sectors, &mut sector_size)
    };
    if r != 0 {
        return None;
    }
    Some(sectors * sector_size as u64)
}

/// M11.7：evdev 槽是否已注册（name/phys 传空，只做存在性查询）。
fn evdev_used(index: usize) -> bool {
    if index >= MAX_EVDEV {
        return false;
    }
    unsafe {
        wenkernel_evdev_info(
            index as i32,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) == 0
    }
}

/// inode -> evdev 槽下标（仅号段内）。
fn event_index(ino: u64) -> Option<usize> {
    if ino < EVENT_INO_BASE || ino >= EVENT_INO_BASE + MAX_EVDEV as u64 {
        return None;
    }
    Some((ino - EVENT_INO_BASE) as usize)
}

/// M22：解析 `/dev/pts/<N>` 的从设备号（纯十进制，无前导约束）。
fn parse_pts_name(name: *const u8) -> Option<usize> {
    let mut pos = 0usize;
    let mut value = 0usize;
    let mut digits = 0usize;
    loop {
        let c = unsafe { *name.add(pos) };
        if c == 0 {
            break;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (c - b'0') as usize;
        digits += 1;
        pos += 1;
        if value >= MAX_PTYS || digits > 3 {
            return None;
        }
    }
    if digits == 0 { None } else { Some(value) }
}

/// 解析 "eventN"，返回 N；格式不符或超界返回 None。
fn parse_event_name(name: *const u8) -> Option<usize> {
    const PREFIX: &[u8] = b"event";
    for (i, &c) in PREFIX.iter().enumerate() {
        if unsafe { *name.add(i) } != c {
            return None;
        }
    }
    let mut pos = PREFIX.len();
    let mut value = 0usize;
    let mut digits = 0usize;
    loop {
        let c = unsafe { *name.add(pos) };
        if c == 0 {
            break;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (c - b'0') as usize;
        digits += 1;
        pos += 1;
        if value >= MAX_EVDEV || digits > 3 {
            return None;
        }
    }
    if digits == 0 { None } else { Some(value) }
}

/// 第 n 个已注册 evdev 设备的下标（readdir 用）。
fn nth_event(n: usize) -> Option<usize> {
    let mut seen = 0usize;
    for i in 0..MAX_EVDEV {
        if evdev_used(i) {
            if seen == n {
                return Some(i);
            }
            seen += 1;
        }
    }
    None
}

/// 生成 "eventN" 名称（写入定长缓冲，返回有效长度，不含结尾 NUL）。
fn event_name(slot: usize, out: &mut [u8; 12]) -> usize {
    let mut n = 0usize;
    for &c in b"event".iter() {
        out[n] = c;
        n += 1;
    }
    if slot == 0 {
        out[n] = b'0';
        n += 1;
    } else {
        let mut digits = [0u8; 4];
        let mut d = 0usize;
        let mut v = slot;
        while v > 0 {
            digits[d] = b'0' + (v % 10) as u8;
            v /= 10;
            d += 1;
        }
        while d > 0 {
            d -= 1;
            out[n] = digits[d];
            n += 1;
        }
    }
    n
}

unsafe extern "C" fn op_lookup(
    _sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    /* M11.2：/dev/dri（仅 DRM 后端就绪时可见）与 /dev/dri/card0。 */
    if dir_ino == DRI_DIR_INO {
        if unsafe { wenkernel_drm_present() } == 0 {
            return -2; // ENOENT
        }
        if cstr_eq(b"card0", name) {
            *out_ino = CARD0_INO;
            *out_type = NODE_CHARDEV;
            return 0;
        }
        if cstr_eq(b"renderD128", name) {
            *out_ino = RENDERD128_INO;
            *out_type = NODE_CHARDEV;
            return 0;
        }
        return -2; // ENOENT
    }
    if dir_ino != ROOT_INO {
        if dir_ino == INPUT_DIR_INO {
            /* M11.7：/dev/input/eventN，按已注册的 evdev 设备动态可见。 */
            return match parse_event_name(name) {
                Some(index) if evdev_used(index) => {
                    *out_ino = EVENT_INO_BASE + index as u64;
                    *out_type = NODE_CHARDEV;
                    0
                }
                _ => -2, // ENOENT
            };
        }
        /* M22：/dev/pts/N —— 只暴露已分配的槽（与 Linux devpts 一致，
         * 未分配的编号 lookup 不到）。 */
        if dir_ino == PTS_DIR_INO {
            return match parse_pts_name(name) {
                Some(n) if unsafe { wenkernel_pty_used(n as i32) } != 0 => {
                    *out_ino = PTS_INO_BASE + n as u64;
                    *out_type = NODE_CHARDEV;
                    0
                }
                _ => -2,
            };
        }
        return -20; // ENOTDIR
    }
    if unsafe { wenkernel_drm_present() } != 0 && cstr_eq(b"dri", name) {
        *out_ino = DRI_DIR_INO;
        *out_type = NODE_DIR;
        return 0;
    }
    /* M11.7：/dev/input 恒存在（无设备时为空目录）。 */
    if cstr_eq(b"input", name) {
        *out_ino = INPUT_DIR_INO;
        *out_type = NODE_DIR;
        return 0;
    }
    /* M11.9：/dev/uinput 恒存在（用户态创建虚拟输入设备）。 */
    if cstr_eq(b"uinput", name) {
        *out_ino = UINPUT_INO;
        *out_type = NODE_CHARDEV;
        return 0;
    }
    /* M11.13：/dev/fuse 恒存在（FUSE 守护进程从它收发协议报文）。 */
    if cstr_eq(b"fuse", name) {
        *out_ino = FUSE_INO;
        *out_type = NODE_CHARDEV;
        return 0;
    }
    /* M22：/dev/shm（tmpfs 挂载点）、/dev/ptmx（pty 主设备）、/dev/pts（目录）。 */
    if cstr_eq(b"shm", name) {
        *out_ino = SHM_DIR_INO;
        *out_type = NODE_DIR;
        return 0;
    }
    if cstr_eq(b"ptmx", name) {
        *out_ino = PTMX_INO;
        *out_type = NODE_CHARDEV;
        return 0;
    }
    if cstr_eq(b"pts", name) {
        *out_ino = PTS_DIR_INO;
        *out_type = NODE_DIR;
        return 0;
    }
    /* M24：标准流/fd 符号链接。 */
    if let Some(i) = symlink_index(name) {
        *out_ino = SYMLINK_INO_BASE + i as u64;
        *out_type = NODE_SYMLINK;
        return 0;
    }
    /* M24：mdev -s 动态创建的节点。 */
    if let Some(i) = dyn_lookup(name) {
        *out_ino = DYN_INO_BASE + i as u64;
        unsafe {
            *out_type = dyn_table()[i].typ;
        }
        return 0;
    }
    for (i, e) in DEVICES.iter().enumerate() {
        if cstr_eq(e.name, name) {
            *out_ino = FIRST_DEV + i as u64;
            *out_type = dev_node_type(e.dev);
            return 0;
        }
    }

    /* 块设备名由块设备层提供（如 "vda"）。 */
    let blocks = unsafe { wenkernel_blk_count() };
    for i in 0..blocks {
        let mut nbuf = [0u8; 24];
        let mut sectors = 0u64;
        let mut sector_size = 0u32;
        if unsafe { wenkernel_blk_info(i, nbuf.as_mut_ptr(), 24, &mut sectors, &mut sector_size) }
            != 0
        {
            continue;
        }
        if cstr_eq(trim_name(&nbuf), name) {
            *out_ino = BLK_INO_BASE + i as u64;
            *out_type = NODE_BLOCKDEV;
            return 0;
        }
    }
    -2 // ENOENT
}

unsafe extern "C" fn op_getattr(_sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    if out.is_null() {
        return -22;
    }
    /* M10.4：Attr 扩到 96 字节，先整体清零再填本 FS 关心的字段（uid/gid 恒
     * root、时间戳 0），避免把调用方栈上的垃圾报给用户态。 */
    ptr::write_bytes(out, 0, 1);
    if ino == ROOT_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o755;
        (*out).size = 0;
        (*out).nlink = 2 + DEVICES.len() as u64;
        return 0;
    }
    /* M11.2：/dev/dri 目录与 card0（DRM 主设备号 226，minor 0）。 */
    if ino == DRI_DIR_INO {
        if unsafe { wenkernel_drm_present() } == 0 {
            return -2;
        }
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o755;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if ino == CARD0_INO {
        if unsafe { wenkernel_drm_present() } == 0 {
            return -2;
        }
        (*out).ino = ino;
        (*out).typ = NODE_CHARDEV;
        (*out).mode = 0o666;
        (*out).size = 0;
        (*out).nlink = 1;
        (*out).rdev = (226 << 8) | 0;
        return 0;
    }
    if ino == RENDERD128_INO {
        if unsafe { wenkernel_drm_present() } == 0 {
            return -2;
        }
        (*out).ino = ino;
        (*out).typ = NODE_CHARDEV;
        /* render 节点惯例 0660（card 节点 0666）；本内核没有 render 组，
         * 用 0660 表达「比 card 更严格」的语义即可。 */
        (*out).mode = 0o660;
        (*out).size = 0;
        (*out).nlink = 1;
        (*out).rdev = (226 << 8) | 128;
        return 0;
    }
    if let Some(index) = event_index(ino) {
        if !evdev_used(index) {
            return -2;
        }
        (*out).ino = ino;
        (*out).typ = NODE_CHARDEV;
        (*out).mode = 0o666;
        (*out).size = 0;
        (*out).nlink = 1;
        (*out).rdev = (13u64 << 8) | (64 + index as u64);
        return 0;
    }
    if ino == INPUT_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o755;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    /* M11.9：/dev/uinput（input major 10，minor 223）。 */
    if ino == UINPUT_INO {
        (*out).ino = ino;
        (*out).typ = NODE_CHARDEV;
        (*out).mode = 0o666;
        (*out).size = 0;
        (*out).nlink = 1;
        (*out).rdev = (10u64 << 8) | 223;
        return 0;
    }
    /* M11.13：/dev/fuse（misc major 10，minor 229）。 */
    if ino == FUSE_INO {
        (*out).ino = ino;
        (*out).typ = NODE_CHARDEV;
        (*out).mode = 0o666;
        (*out).size = 0;
        (*out).nlink = 1;
        (*out).rdev = (10u64 << 8) | 229;
        return 0;
    }
    /* M22：/dev/shm 目录（1777，sticky；由 tmpfs 覆盖后以挂载点为准）。 */
    if ino == SHM_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o1777;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    /* M22：/dev/ptmx（major 5 minor 2，Linux devices.txt）。 */
    if ino == PTMX_INO {
        (*out).ino = ino;
        (*out).typ = NODE_CHARDEV;
        (*out).mode = 0o666;
        (*out).size = 0;
        (*out).nlink = 1;
        (*out).rdev = (5u64 << 8) | 2;
        return 0;
    }
    /* M22：/dev/pts 目录；/dev/pts/N 从设备（major 136..143，每 256 个一组）。 */
    if ino == PTS_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o755;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if ino >= PTS_INO_BASE && ino < PTS_INO_BASE + MAX_PTYS as u64 {
        let n = (ino - PTS_INO_BASE) as u32;
        if unsafe { wenkernel_pty_used(n as i32) } == 0 {
            return -2;
        }
        (*out).ino = ino;
        (*out).typ = NODE_CHARDEV;
        (*out).mode = 0o620;
        (*out).size = 0;
        (*out).nlink = 1;
        (*out).rdev = (136u64 << 8) | (n as u64 & 0xFF);
        return 0;
    }
    /* M24：符号链接（/dev/fd 等）。 */
    if let Some(target) = symlink_target(ino) {
        (*out).ino = ino;
        (*out).typ = NODE_SYMLINK;
        (*out).mode = 0o777;
        (*out).size = target.len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    /* M24：mdev 动态节点。 */
    if ino >= DYN_INO_BASE && ino < DYN_INO_BASE + MAX_DYN as u64 {
        let i = (ino - DYN_INO_BASE) as usize;
        unsafe {
            if dyn_table()[i].len == 0 {
                return -2;
            }
            (*out).ino = ino;
            (*out).typ = dyn_table()[i].typ;
            (*out).mode = dyn_table()[i].mode;
            (*out).size = if dyn_table()[i].typ == NODE_SYMLINK {
                dyn_table()[i].target_len as u64
            } else {
                0
            };
            (*out).nlink = 1;
            (*out).rdev = dyn_table()[i].rdev;
        }
        return 0;
    }
    match dev_index(ino) {
        Some(i) => {
            (*out).ino = ino;
            (*out).typ = if i < DEVICES.len() {
                dev_node_type(DEVICES[i].dev)
            } else {
                NODE_CHARDEV
            };
            (*out).mode = 0o666;
            (*out).size = 0;
            (*out).nlink = 1;
            if i < DEVICES.len() {
                (*out).rdev = DEVICES[i].rdev;
            }
            0
        }
        None => {
            if let Some(index) = blk_index(ino) {
                return match blk_capacity(index) {
                    Some(size) => {
                        (*out).ino = ino;
                        (*out).typ = NODE_BLOCKDEV;
                        (*out).mode = 0o666;
                        (*out).size = size;
                        (*out).nlink = 1;
                        (*out).rdev = (BLK_MAJOR << 8) | index as u64;
                        0
                    }
                    None => -5, // EIO：设备信息不可读
                };
            }
            -2
        }
    }
}

unsafe extern "C" fn op_read(
    _sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    off: u64,
    len: u64,
) -> i64 {
    if let Some(index) = event_index(ino) {
        let n = if len > u32::MAX as u64 { u32::MAX } else { len as u32 };
        return unsafe { wenkernel_evdev_read(index as i32, buf, n) };
    }
    if ino == INPUT_DIR_INO {
        return -21; // EISDIR
    }
    /* M24：符号链接目标（VFS 跟随链接时直接 read）。 */
    if let Some(target) = symlink_target(ino) {
        if off >= target.len() as u64 {
            return 0;
        }
        let start = off as usize;
        let n = core::cmp::min(len as usize, target.len() - start);
        ptr::copy_nonoverlapping(target.as_ptr().add(start), buf, n);
        return n as i64;
    }
    if let Some(index) = blk_index(ino) {
        return wenkernel_blk_read(index, off, buf, len);
    }
    /* M11.2：card0 读恒 EOF（无 drmEvent，docs/drm.md §1 非目标）。 */
    if ino == DRI_DIR_INO {
        return -21;
    }
    if ino == CARD0_INO || ino == RENDERD128_INO {
        return 0; /* card/render 节点无事件可读 */
    }
    /* M11.13：/dev/fuse 的 read 走 VFS 层按 token 分派到连接表，到不了这里。 */
    if ino == FUSE_INO {
        return -22;
    }
    /* M11.9：uinput 的 read 走 VFS 层按 token 分派（事件回灌队列），
     * 到不了这里；留 -22 说明该节点不支持通用读。 */
    if ino == UINPUT_INO {
        return -22;
    }
    /* M24：动态节点只读出 EOF；动态符号链接回放目标字符串。 */
    if ino >= DYN_INO_BASE && ino < DYN_INO_BASE + MAX_DYN as u64 {
        let i = (ino - DYN_INO_BASE) as usize;
        let e = &dyn_table()[i];
        if e.len == 0 {
            return -2;
        }
        if e.typ == NODE_SYMLINK {
            let tlen = e.target_len;
            if off >= tlen as u64 {
                return 0;
            }
            let start = off as usize;
            let n = core::cmp::min(len as usize, tlen - start);
            unsafe {
                ptr::copy_nonoverlapping(e.target.as_ptr().add(start), buf, n);
            }
            return n as i64;
        }
        return 0;
    }
    let i = match dev_index(ino) {
        Some(i) => i,
        None => return if ino == ROOT_INO { -21 } else { -2 },
    };
    match DEVICES[i].dev {
        Dev::Zero | Dev::Full => {
            ptr::write_bytes(buf, 0, len as usize);
            len as i64
        }
        Dev::Random => {
            crate::rand::fill(core::slice::from_raw_parts_mut(buf, len as usize));
            len as i64
        }
        /* M24：tty1..tty6 分 VT；console/tty/ttyS0 走当前显示终端。 */
        Dev::Vt(vt) => wenkernel_vt_read(vt, buf, len),
        Dev::VtActive => wenkernel_vt_read(VT_ACTIVE_U32, buf, len),
        Dev::VtCurrent => wenkernel_vt_read(VT_CURRENT_U32, buf, len),
        /* M36：/dev/kmsg 只交付一次启动日志。journald 以 O_NONBLOCK 打开后
         * 会反复 read 并靠 epoll 等待新记录；本内核的环形缓冲没有 per-fd
         * 游标，若每次 read 都返回同一段内容，journald 会永远重复解析同一条
         * 日志（占满 CPU、把 journal 刷满重复行）。返回 0 让它把该 source
         * 当作 EOF 关闭，内核日志仍可从 /proc/kmsg 与 dmesg 读取。 */
        Dev::Kmsg => {
            if off != 0 {
                0
            } else {
                wenkernel_klog_ring_read(buf, len, 0) as i64
            }
        }
        /* /dev/log 与 /dev/rtc 读为 EOF；/dev/mem 不暴露真实物理内存。 */
        Dev::Log | Dev::Rtc => 0,
        Dev::Mem => -5, // EIO
        Dev::Fb => wenkernel_fb_dev_read(buf, off, len),
        /* /dev/null 读为 EOF（0 字节）。 */
        Dev::Null => 0,
    }
}

unsafe extern "C" fn op_write(
    _sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    off: u64,
    len: u64,
) -> i64 {
    if let Some(index) = event_index(ino) {
        if !evdev_used(index) {
            return -19; // ENODEV
        }
        /* Linux evdev 不接受 write（个别 EVIOC 走 ioctl），返 -EINVAL。 */
        return -22;
    }
    if ino == INPUT_DIR_INO {
        return -21; // EISDIR
    }
    /* M24：标准流链接不可写；动态节点写丢弃，动态符号链接保存目标。 */
    if symlink_target(ino).is_some() {
        return -22; // EINVAL
    }
    if ino >= DYN_INO_BASE && ino < DYN_INO_BASE + MAX_DYN as u64 {
        let i = (ino - DYN_INO_BASE) as usize;
        dyn_lock();
        let mut rc = len as i64;
        let e = &mut dyn_table()[i];
        if e.len == 0 {
            rc = -2; // ENOENT
        } else if e.typ == NODE_SYMLINK {
            if off != 0 || len as usize > DYN_TARGET_MAX {
                rc = -22; // EINVAL
            } else {
                unsafe {
                    for k in 0..len as usize {
                        e.target[k] = *buf.add(k);
                    }
                }
                e.target_len = len as usize;
            }
        }
        dyn_unlock();
        return rc;
    }
    if let Some(index) = blk_index(ino) {
        return wenkernel_blk_write(index, off, buf, len);
    }
    /* M11.2：card0 写丢弃（DRM 走 ioctl，不走 read/write）。 */
    if ino == DRI_DIR_INO {
        return -21;
    }
    if ino == CARD0_INO || ino == RENDERD128_INO {
        return len as i64; /* card/render 节点写丢弃（DRM 走 ioctl） */
    }
    /* M11.13：/dev/fuse 的 write 走 VFS 层按 token 分派到连接表。 */
    if ino == FUSE_INO {
        return -22;
    }
    /* M11.9：uinput 的 write 走 VFS 层按 token 分派（事件注入），
     * 到不了这里。 */
    if ino == UINPUT_INO {
        return -22;
    }
    let i = match dev_index(ino) {
        Some(i) => i,
        None => return if ino == ROOT_INO { -21 } else { -2 },
    };
    match DEVICES[i].dev {
        Dev::Null | Dev::Zero => len as i64,
        Dev::Full => -28, // ENOSPC
        /* 写随机设备等同于丢弃（Linux 语义：/dev/urandom 写入不再回灌熵池）。 */
        Dev::Random => len as i64,
        /* M24：tty1..tty6 分 VT；console/tty/ttyS0 走当前显示终端。
         * 行规程负责 OPOST（'\n' -> "\r\n"），getty 提示符不会阶梯错位。 */
        Dev::Vt(vt) => wenkernel_vt_write(vt, buf, len),
        Dev::VtActive => wenkernel_vt_write(VT_ACTIVE_U32, buf, len),
        Dev::VtCurrent => wenkernel_vt_write(VT_CURRENT_U32, buf, len),
        Dev::Kmsg => {
            wenkernel_klog_write_bytes(buf, len);
            len as i64
        }
        Dev::Log => len as i64,   /* syslog 兼容：写入丢弃 */
        Dev::Rtc => len as i64,
        Dev::Mem => -5,           // EIO
        Dev::Fb => wenkernel_fb_dev_write(buf, off, len),
    }
}

unsafe extern "C" fn op_readdir(
    _sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    /* M11.2/M23：/dev/dri 目录枚举（card0 + renderD128）。 */
    if ino == DRI_DIR_INO {
        if unsafe { wenkernel_drm_present() } == 0 {
            return -20;
        }
        if index == 0 {
            *name_out.add(0) = b'c';
            *name_out.add(1) = b'a';
            *name_out.add(2) = b'r';
            *name_out.add(3) = b'd';
            *name_out.add(4) = b'0';
            *name_out.add(5) = 0;
            *out_ino = CARD0_INO;
            *out_type = NODE_CHARDEV;
            return 0;
        }
        if index == 1 {
            let name = b"renderD128\0";
            for (i, &c) in name.iter().enumerate() {
                *name_out.add(i) = c;
            }
            *out_ino = RENDERD128_INO;
            *out_type = NODE_CHARDEV;
            return 0;
        }
        return 1; // 结束
    }
    /* M11.7：/dev/input 目录枚举 eventN（仅已注册设备）。 */
    if ino == INPUT_DIR_INO {
        let slot = match nth_event(index as usize) {
            Some(s) => s,
            None => return 1, // 结束
        };
        let mut name = [0u8; 12];
        let n = event_name(slot, &mut name);
        for i in 0..n {
            *name_out.add(i) = name[i];
        }
        *name_out.add(n) = 0;
        *out_ino = EVENT_INO_BASE + slot as u64;
        *out_type = NODE_CHARDEV;
        return 0;
    }
    /* M22：/dev/pts 目录枚举已分配的 N（跳过空洞，与 devpts 一致）。 */
    if ino == PTS_DIR_INO {
        let mut seen = 0u64;
        for n in 0..MAX_PTYS {
            if unsafe { wenkernel_pty_used(n as i32) } == 0 {
                continue;
            }
            if seen == index {
                let mut digits = [0u8; 3];
                let mut d = 0usize;
                let mut v = n;
                if v == 0 {
                    digits[0] = b'0';
                    d = 1;
                } else {
                    let mut tmp = [0u8; 3];
                    let mut t = 0usize;
                    while v > 0 {
                        tmp[t] = b'0' + (v % 10) as u8;
                        v /= 10;
                        t += 1;
                    }
                    while t > 0 {
                        t -= 1;
                        digits[d] = tmp[t];
                        d += 1;
                    }
                }
                for i in 0..d {
                    *name_out.add(i) = digits[i];
                }
                *name_out.add(d) = 0;
                *out_ino = PTS_INO_BASE + n as u64;
                *out_type = NODE_CHARDEV;
                return 0;
            }
            seen += 1;
        }
        return 1; // 结束
    }
    if ino != ROOT_INO {
        return -20;
    }
    if index as usize >= DEVICES.len() {
        /* 根目录后半段：块设备（/dev/vda ...），随后 dri（DRM 就绪）与 input。 */
        let bi = (index - DEVICES.len() as u64) as u32;
        let blocks = unsafe { wenkernel_blk_count() };
        if bi < blocks {
            let mut nbuf = [0u8; 24];
            let mut sectors = 0u64;
            let mut sector_size = 0u32;
            if unsafe { wenkernel_blk_info(bi, nbuf.as_mut_ptr(), 24, &mut sectors, &mut sector_size) }
                != 0
            {
                return 1;
            }
            let name = trim_name(&nbuf);
            let mut n = 0usize;
            while n < name.len() {
                *name_out.add(n) = name[n];
                n += 1;
            }
            *name_out.add(n) = 0;
            *out_ino = BLK_INO_BASE + bi as u64;
            *out_type = NODE_BLOCKDEV;
            return 0;
        }
        let mut extra = (bi - blocks) as u64;
        if unsafe { wenkernel_drm_present() } != 0 {
            if extra == 0 {
                *name_out.add(0) = b'd';
                *name_out.add(1) = b'r';
                *name_out.add(2) = b'i';
                *name_out.add(3) = 0;
                *out_ino = DRI_DIR_INO;
                *out_type = NODE_DIR;
                return 0;
            }
            extra -= 1;
        }
        if extra == 0 {
            *name_out.add(0) = b'i';
            *name_out.add(1) = b'n';
            *name_out.add(2) = b'p';
            *name_out.add(3) = b'u';
            *name_out.add(4) = b't';
            *name_out.add(5) = 0;
            *out_ino = INPUT_DIR_INO;
            *out_type = NODE_DIR;
            return 0;
        }
        /* M11.9：/dev/uinput 跟在 input 之后。 */
        if extra == 1 {
            for (i, &c) in b"uinput".iter().enumerate() {
                *name_out.add(i) = c;
            }
            *name_out.add(6) = 0;
            *out_ino = UINPUT_INO;
            *out_type = NODE_CHARDEV;
            return 0;
        }
        /* M11.13：/dev/fuse 排在 uinput 之后。 */
        if extra == 2 {
            for (i, &c) in b"fuse".iter().enumerate() {
                *name_out.add(i) = c;
            }
            *name_out.add(4) = 0;
            *out_ino = FUSE_INO;
            *out_type = NODE_CHARDEV;
            return 0;
        }
        /* M22：/dev/shm、/dev/ptmx、/dev/pts 依次跟在 fuse 之后。 */
        if extra == 3 {
            for (i, &c) in b"shm".iter().enumerate() {
                *name_out.add(i) = c;
            }
            *name_out.add(3) = 0;
            *out_ino = SHM_DIR_INO;
            *out_type = NODE_DIR;
            return 0;
        }
        if extra == 4 {
            for (i, &c) in b"ptmx".iter().enumerate() {
                *name_out.add(i) = c;
            }
            *name_out.add(4) = 0;
            *out_ino = PTMX_INO;
            *out_type = NODE_CHARDEV;
            return 0;
        }
        if extra == 5 {
            for (i, &c) in b"pts".iter().enumerate() {
                *name_out.add(i) = c;
            }
            *name_out.add(3) = 0;
            *out_ino = PTS_DIR_INO;
            *out_type = NODE_DIR;
            return 0;
        }
        /* M24：标准流符号链接跟在 pts 之后。 */
        if extra >= 6 && extra < 6 + SYMLINKS.len() as u64 {
            let (name, _) = SYMLINKS[(extra - 6) as usize];
            for (i, &c) in name.iter().enumerate() {
                *name_out.add(i) = c;
            }
            *name_out.add(name.len()) = 0;
            *out_ino = SYMLINK_INO_BASE + (extra - 6);
            *out_type = NODE_SYMLINK;
            return 0;
        }
        /* M24：mdev 动态节点最后枚举。 */
        let di = extra - (6 + SYMLINKS.len() as u64);
        if di < MAX_DYN as u64 {
            dyn_lock();
            unsafe {
                let e = &dyn_table()[di as usize];
                if e.len == 0 {
                    dyn_unlock();
                    return 1;
                }
                for i in 0..e.len {
                    *name_out.add(i) = e.name[i];
                }
                *name_out.add(e.len) = 0;
                *out_ino = DYN_INO_BASE + di;
                *out_type = e.typ;
            }
            dyn_unlock();
            return 0;
        }
        return 1; // 结束
    }
    let e = &DEVICES[index as usize];
    let mut n = 0usize;
    while n < e.name.len() {
        *name_out.add(n) = e.name[n];
        n += 1;
    }
    *name_out.add(n) = 0;
    *out_ino = FIRST_DEV + index;
    *out_type = dev_node_type(e.dev);
    0
}

/* M24：devfs 从「全只读」改为「静态节点只读 + 动态节点表可增删」。
 * 新名字进动态表；已存在的静态/动态名字返回 -EEXIST。mdev -s 重放静态
 * 节点的幂等成功由 vfs_mknod 的同类型特判处理，避免遮蔽真实设备。 */
unsafe extern "C" fn op_create(
    _sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    typ: u32,
    out_ino: *mut u64,
) -> i32 {
    if dir_ino != ROOT_INO {
        return -20; // ENOTDIR：只支持 /dev 根下的动态节点
    }
    if static_name_exists(name) || dyn_lookup(name).is_some() {
        /* 已存在必须报 EEXIST。mdev 重放静态节点的幂等语义在 vfs_mknod
         * 里处理；这里若返回成功，vfs_symlink 会把已有只读节点当新节点写。 */
        return -17; // EEXIST
    }
    let rc = dyn_add(name, typ);
    if rc == 0 && !out_ino.is_null() {
        if let Some(i) = dyn_lookup(name) {
            *out_ino = DYN_INO_BASE + i as u64;
        }
    }
    rc
}

unsafe extern "C" fn op_unlink(
    _sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
) -> i32 {
    if dir_ino != ROOT_INO {
        return -20;
    }
    if static_name_exists(name) {
        return 0; /* 静态节点不可删除，但对 mdev 保持幂等成功 */
    }
    dyn_remove(name)
}

unsafe extern "C" fn op_rename(
    _sb: *mut Superblock,
    olddir_ino: u64,
    oldname: *const u8,
    newdir_ino: u64,
    newname: *const u8,
    _flags: u32,
) -> i32 {
    if olddir_ino != ROOT_INO || newdir_ino != ROOT_INO {
        return -20;
    }
    let Some(i) = dyn_lookup(oldname) else {
        if static_name_exists(oldname) {
            return 0; /* 静态节点保持幂等 */
        }
        return -2;
    };
    let (typ, mode, rdev) = unsafe {
        let e = dyn_table()[i];
        (e.typ, e.mode, e.rdev)
    };
    let _ = dyn_remove(oldname);
    let rc = dyn_add(newname, typ);
    if rc == 0 {
        if let Some(j) = dyn_lookup(newname) {
            unsafe {
                dyn_table()[j].mode = mode;
                dyn_table()[j].rdev = rdev;
            }
        }
    }
    rc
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
    /* M10.4：devfs 只读，chmod/chown/truncate/utimens 由 VFS 层统一回 -EROFS。 */
    setattr: None,
    /* M13：devfs 不支持扩展属性（设备节点上不谈 file caps）。 */
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/// 建立 devfs 并挂载到 "/dev"（目录不存在则先创建）。返回是否成功。
pub fn register() -> bool {
    unsafe {
        wenkernel_vfs_mkdir(b"/dev\0".as_ptr());
        let sb = make_sb_raw();
        wenkernel_vfs_mount(b"/dev\0".as_ptr(), sb) == 0
    }
}

/// M36：独立的 devfs 超级块工厂。systemd PID1 的 mount_setup() 会
/// `mount("devtmpfs", "/dev", "devtmpfs", ...)`；sys_mount 把 devtmpfs
/// 映射到这里。节点表是全局的，多次挂载共享同一份视图（devtmpfs 单实例）。
fn make_sb_raw() -> *mut c_void {
    let sb = Box::leak(Box::new(Superblock {
        magic: DEVFS_MAGIC,
        fs_data: ptr::null_mut(),
        ops: &OPS,
        root_ino: ROOT_INO,
    }));
    sb as *mut Superblock as *mut c_void
}

/// C ABI 入口：mount -t devtmpfs 的超级块。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_make_sb() -> *mut c_void {
    make_sb_raw()
}

fn selftest() -> bool {
    unsafe {
        let fd = wenkernel_vfs_open(b"/dev/null\0".as_ptr(), O_RDWR, 0);
        if fd < 3 {
            return false;
        }
        let w = wenkernel_vfs_write(fd, b"abc".as_ptr(), 3);
        let mut nb = [1u8; 8];
        let r = wenkernel_vfs_read(fd, nb.as_mut_ptr(), 8);
        wenkernel_vfs_close(fd);
        if w != 3 || r != 0 {
            return false;
        }

        let zfd = wenkernel_vfs_open(b"/dev/zero\0".as_ptr(), 0, 0);
        if zfd < 3 {
            return false;
        }
        let mut zb = [0xffu8; 16];
        let zr = wenkernel_vfs_read(zfd, zb.as_mut_ptr(), 16);
        wenkernel_vfs_close(zfd);
        if zr != 16 || zb.iter().any(|&b| b != 0) {
            return false;
        }

        let mut st: Attr = core::mem::zeroed();
        if wenkernel_vfs_stat(b"/dev/null\0".as_ptr(), &mut st) != 0 {
            return false;
        }
        if st.typ != NODE_CHARDEV {
            return false;
        }
        /* M10.4：rdev 按 Linux devices.txt 暴露（/dev/null = 1:3）；setattr 回调
         * 为 NULL，chmod 与 truncate 都必须由 VFS 统一回 -EROFS(30)。 */
        if st.rdev != ((1u64 << 8) | 3) {
            return false;
        }
        let mut req = crate::fsabi::Setattr {
            valid: crate::fsabi::ATTR_MODE,
            mode: 0o600,
            uid: 0,
            gid: 0,
            size: 0,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            rdev: 0,
        };
        const EROFS: i32 = -30;
        if wenkernel_vfs_setattr(b"/dev/null\0".as_ptr(), &req, 1) != EROFS {
            return false;
        }
        req.valid = crate::fsabi::ATTR_SIZE;
        if wenkernel_vfs_setattr(b"/dev/null\0".as_ptr(), &req, 1) != EROFS {
            return false;
        }

        /* 有块设备时验证 devfs 暴露的类型与容量。 */
        if wenkernel_blk_count() > 0 {
            let mut bst: Attr = core::mem::zeroed();
            if wenkernel_vfs_stat(b"/dev/vda\0".as_ptr(), &mut bst) != 0
                || bst.typ != NODE_BLOCKDEV
                || bst.size == 0
            {
                return false;
            }
        }
        true
    }
}

/// C ABI 入口：挂载 devfs 到 /dev。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_register() -> bool {
    let ok = register();
    if ok {
        unsafe {
            serial_puts_line(b"[devfs] mounted at /dev (null/zero/full/console/tty/urandom)\0".as_ptr())
        };
    }
    ok
}

/// C ABI 入口：devfs 后端的 poll 分派（kernel/fs/vfs.cpp 的 vfs_poll 调用）。
/// evdev 设备按事件队列是否非空报 POLLIN；其余 devfs 节点保持旧语义
/// （POLLIN|POLLOUT 恒就绪）。
/// M11.8：把 devfs inode 映射为 evdev 设备槽；非 evdev 节点返回 -1。
/// C 侧 VFS 在 open 时用它给 FileObj 打标签，读/轮询据此按打开文件描述
/// （token）分派到各自的队列，而不是无条件走 venos_devfs_poll。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_evdev_index(ino: u64) -> i32 {
    match event_index(ino) {
        Some(index) => index as i32,
        None => -1,
    }
}

/// C ABI 入口：devfs inode 对应的 VT 号。
/// 返回 0..5 = tty1..tty6；`VT_ACTIVE`/`VT_CURRENT` = 跟随语义；-1 = 非 tty 节点。
/// M24：C 侧 VFS 在 open 成功后直接用它绑定 `Task.console_ctx`。
/// 这一层刻意放在 C++ 的 vfs_open 里而不是 Rust 的 sys_openat 里——open 的
/// 调用点只有一个，而 sys_openat 之后还要经过「fd → inode → magic」反查，
/// 任何一环出错（fd 表、kind 判定、magic 比较）都会静默丢掉绑定，表现就是
/// 六个 getty 的输出全叠在 tty1 上。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_vt_index(ino: u64) -> i32 {
    vt_index(ino)
}

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_fb_index(ino: u64) -> i32 {
    fb_index(ino)
}

/// C ABI 入口：devfs inode 是否为 DRM card0（1 = 是，0 = 否）。
/// M11.2 续：C 侧 VFS 在 open 时用它给 FileObj 打上 `drm` 标记，之后
/// read/poll 按打开文件描述（token）分派到该描述自己的 vblank 事件队列。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_drm_card(ino: u64) -> i32 {
    if ino == CARD0_INO {
        1
    } else {
        0
    }
}

/// C ABI 入口：devfs inode 是否为 /dev/uinput（1 = 是，0 = 否）。
/// M11.9：C 侧 VFS 在 open 时用它给 FileObj 打上 `uinput` 标记，read/write/
/// poll 之后按打开文件描述（token）分派到该描述的 uinput 实例。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_uinput(ino: u64) -> i32 {
    if ino == UINPUT_INO {
        1
    } else {
        0
    }
}

/// C ABI 入口：devfs inode 是否为 /dev/fuse（1 = 是，0 = 否）。
/// C 侧 VFS 在 open 时据此给 FileObj 打 `fuse` 标记，并建立连接表槽位。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_fuse(ino: u64) -> i32 {
    if ino == FUSE_INO {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_poll(ino: u64, events: u64) -> i64 {    if let Some(index) = event_index(ino) {
        if !evdev_used(index) {
            return -19; // ENODEV
        }
        let mask = if events > u32::MAX as u64 {
            u32::MAX
        } else {
            events as u32
        };
        return unsafe { wenkernel_evdev_poll(index as i32, mask) } as i64;
    }
    (events & 0x05) as i64
}

/// C ABI 入口：devfs 自测（/dev/null 写丢弃、/dev/zero 读零、stat 类型）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_devfs_selftest() -> bool {
    selftest()
}
