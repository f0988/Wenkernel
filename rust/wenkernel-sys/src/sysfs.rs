// SPDX-License-Identifier: GPL-3.0-or-later



use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write as _;
use core::ptr;

use crate::fsabi::{Attr, InodeOps, Superblock, NODE_DIR, NODE_FILE, NODE_SYMLINK};

/* M36：Linux SYSFS_MAGIC —— systemd/udev 靠 statfs 认 /sys。 */
const SYSFS_MAGIC: u64 = 0x6265_6572;

/* 顶层目录。 */
const ROOT_INO: u64 = 1;
const DEVICES_DIR_INO: u64 = 2;
const CLASS_DIR_INO: u64 = 3;
const BLOCK_ALIAS_INO: u64 = 4;

/* M17：/sys/kernel/mm/transparent_hugepage（THP 调参面）。 */
const KERNEL_DIR_INO: u64 = 5;
const KERNEL_MM_DIR_INO: u64 = 6;
const THP_DIR_INO: u64 = 7;
const THP_ATTR_ENABLED: u64 = 8;
const THP_ATTR_DEFRAG: u64 = 9;

/* M36：systemd 需要的静态挂载点目录。systemd PID1 在 mount_setup() 里把
 * cgroup2 挂到 /sys/fs/cgroup；该目录必须存在于 sysfs 中，否则 mount(2)
 * 以 -ENOENT 失败，统一层级建不起来。Linux 的 sysfs 由内核创建这些空目录
 * （sysfs_create_mount_point），这里用静态 inode 复刻同一面。 */
const SYS_FS_DIR_INO: u64 = 0x20;
const SYS_FS_CGROUP_DIR_INO: u64 = 0x21;
const SYS_FS_BPF_DIR_INO: u64 = 0x22;
const SYS_FS_PSTORE_DIR_INO: u64 = 0x23;
const SYS_FS_FUSE_DIR_INO: u64 = 0x24;
const SYS_FS_FUSE_CONN_DIR_INO: u64 = 0x25;
const SYS_KERNEL_SECURITY_DIR_INO: u64 = 0x26;
const SYS_KERNEL_CONFIG_DIR_INO: u64 = 0x27;
/* M36：/sys/devices/virtual/<class>/<name>。udev 的 sd_device 只接受
 * /sys/devices/ 下的 syspath；DEVPATH 必须能在 sysfs 里真正解析到，
 * 否则 udev 收到 uevent 后读不到 uevent 文件，设备单元不会生成。 */
const DEVICES_VIRTUAL_DIR_INO: u64 = 0x28;
const DEVICES_VIRTUAL_TTY_DIR_INO: u64 = 0x29;
const DEVICES_VIRTUAL_BLOCK_DIR_INO: u64 = 0x2A;
const DEVICES_VIRTUAL_NET_DIR_INO: u64 = 0x2B;
const DEVICES_VIRTUAL_INPUT_DIR_INO: u64 = 0x2C;
/* fastfetch/Linux 兼容：/sys/devices/system/cpu。 */
const DEVICES_SYSTEM_DIR_INO: u64 = 0x2D;
const DEVICES_SYSTEM_CPU_DIR_INO: u64 = 0x2E;
const CPU_ONLINE_INO: u64 = 0x2F;
const CPU_PRESENT_INO: u64 = 0x30;
const CPU_POSSIBLE_INO: u64 = 0x31;
const CPU_KERNEL_MAX_INO: u64 = 0x32;
const CPU_ENTRY_BASE: u64 = 0x7000;
const CPU_ENTRY_STRIDE: u64 = 0x10;
const CPU_ATTR_ONLINE: u64 = 1;
const CPU_TOPOLOGY_DIR: u64 = 2;
const CPU_TOPO_CORE_ID: u64 = 3;
const CPU_TOPO_PKG_ID: u64 = 4;
/* M36：/sys/class/<class>/<name> 的符号链接 inode。Linux 的 class 条目是指向
 * /sys/devices/... 的符号链接；udev 的 sd_device 只接受 /sys/devices/ 下的
 * syspath，因此必须让 class 路径能解析到真实设备目录。 */
const CLASS_SYMLINK_BASE: u64 = 0x6000;
const CLASS_SYMLINK_STRIDE: u64 = 0x100;

/* /sys/class 下的类别目录。 */
const CLASS_NET_DIR_INO: u64 = 0x10;
const CLASS_BLOCK_DIR_INO: u64 = 0x11;
const CLASS_INPUT_DIR_INO: u64 = 0x12;
const CLASS_TTY_DIR_INO: u64 = 0x13;

/* 条目目录 inode = BASE + index * 16，其后 +1..+7 为属性文件。
 * 各 BASE 留有 0x1000 的间隔，设备表上限 64 也不会越界。 */
const DEV_ENTRY_BASE: u64 = 0x1000;
const NET_ENTRY_BASE: u64 = 0x2000;
const BLK_ENTRY_BASE: u64 = 0x3000;
const INPUT_ENTRY_BASE: u64 = 0x4000;
const TTY_ENTRY_BASE: u64 = 0x5000;
const ENTRY_STRIDE: u64 = 0x10;

/* 属性文件在条目内的偏移。 */
const DEV_ATTR_VENDOR: u64 = 1;
const DEV_ATTR_DEVICE: u64 = 2;
const DEV_ATTR_CLASS: u64 = 3;
const DEV_ATTR_UEVENT: u64 = 4;

const NET_ATTR_UEVENT: u64 = 1;
const NET_ATTR_IFINDEX: u64 = 2;
const NET_ATTR_ADDRESS: u64 = 3;
const NET_ATTR_TYPE: u64 = 4;
const NET_ATTR_OPERSTATE: u64 = 5;
const NET_ATTR_MTU: u64 = 6;

const BLK_ATTR_UEVENT: u64 = 1;
const BLK_ATTR_DEV: u64 = 2;
const BLK_ATTR_SIZE: u64 = 3;
const BLK_ATTR_RO: u64 = 4;

const INPUT_ATTR_UEVENT: u64 = 1;
const INPUT_ATTR_DEV: u64 = 2;
const INPUT_ATTR_NAME: u64 = 3;

const TTY_ATTR_UEVENT: u64 = 1;
const TTY_ATTR_DEV: u64 = 2;

const BLK_MAJOR: u32 = 254;
const INPUT_MAJOR: u32 = 13;
const INPUT_MINOR_BASE: u32 = 64;
const MAX_EVDEV: u64 = 8;
/* 与 kernel/blk/blkdev.h 的 kMaxBlockDevices 一致（M14.1 起 32）。 */
const MAX_BLOCK_DEVICES: usize = 32;

fn cpu_count() -> usize {
    let n = unsafe { wenkernel_cpu_count() as usize };
    if n == 0 { 1 } else { n }
}
fn cpu_online_text() -> String {
    let n = cpu_count();
    if n <= 1 { "0
".into() } else { format!("0-{}
", n - 1) }
}
fn cpu_present_text() -> String { cpu_online_text() }
fn cpu_possible_text() -> String { cpu_online_text() }
fn cpu_kernel_max_text() -> String { "255
".into() }
fn cpu_dir_name(index: usize) -> String { format!("cpu{}", index) }
fn parse_cpu_dir(name: &[u8]) -> Option<usize> {
    if !name.starts_with(b"cpu") || name.len() <= 3 { return None; }
    let mut v: usize = 0;
    let mut saw = false;
    for &b in &name[3..] {
        if b < b'0' || b > b'9' { return None; }
        saw = true;
        v = v.saturating_mul(10).saturating_add((b - b'0') as usize);
    }
    if !saw { return None; }
    if v < cpu_count() { Some(v) } else { None }
}
fn cpu_entry_ino(index: usize) -> u64 { CPU_ENTRY_BASE + (index as u64) * CPU_ENTRY_STRIDE }
fn cpu_attr_ino(index: usize, attr: u64) -> u64 { cpu_entry_ino(index) + attr }
fn cpu_entry_index(ino: u64) -> Option<usize> {
    if ino < CPU_ENTRY_BASE { return None; }
    let rel = ino - CPU_ENTRY_BASE;
    let idx = (rel / CPU_ENTRY_STRIDE) as usize;
    let off = rel % CPU_ENTRY_STRIDE;
    if off > CPU_TOPO_PKG_ID { return None; }
    if idx < cpu_count() { Some(idx) } else { None }
}

/* 静态 TTY 表：(名字, major, minor)。devfs 的 ttyS0/tty 是固定节点，
 * 这里用同一组编号；未来 tty 驱动动态注册时改为按 tty 核心枚举。 */
const TTYS: &[(&[u8], u32, u32)] = &[
    /* M36：systemd/udev 需要完整的 tty 类。缺 tty1..tty6 时 udev 不会生成
     * dev-ttyN.device，getty@ttyN 的 BindsTo= 找不到依赖而直接失败。 */
    (b"tty0", 4, 0),
    (b"tty1", 4, 1),
    (b"tty2", 4, 2),
    (b"tty3", 4, 3),
    (b"tty4", 4, 4),
    (b"tty5", 4, 5),
    (b"tty6", 4, 6),
    (b"ttyS0", 4, 64),
    (b"tty", 5, 0),
    (b"console", 5, 1),
    (b"ptmx", 5, 2),
];

unsafe extern "C" {
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
    fn wenkernel_vfs_open(path: *const u8, flags: u64, mode: u64) -> i64;
    fn wenkernel_vfs_read(fd: i64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vfs_close(fd: i64) -> i64;
    fn wenkernel_vfs_stat(path: *const u8, out: *mut Attr) -> i32;
    fn serial_puts_line(s: *const u8);

    /* M17：THP 策略（0=never 1=madvise 2=always）。 */
    fn wenkernel_huge_policy() -> i32;
    fn wenkernel_huge_policy_set(policy: i32) -> i32;
    fn wenkernel_huge_policy_name() -> *const u8;

    fn wenkernel_cpu_count() -> u32;
    fn wenkernel_cpuinfo_ids(out_vendor: *mut u32, out_family: *mut u32, out_model: *mut u32, out_stepping: *mut u32);


    /// M36：/sys/.../uevent 写入触发的 kobject uevent 广播（kernel/device/uevent.cpp）。
    fn wenkernel_device_uevent_emit(
        action: *const u8,
        devpath: *const u8,
        subsystem: *const u8,
        devname: *const u8,
        major: i32,
        minor: i32,
        devtype: *const u8,
        interface_name: *const u8,
        ifindex: i32,
    ) -> i32;

    /* M11.5：属性数据来源 C 桥。 */
    fn wenkernel_device_count() -> u32;
    fn wenkernel_device_info(
        index: u32,
        bus_number: *mut u32,
        device_number: *mut u32,
        function_number: *mut u32,
        vendor_id: *mut u16,
        device_id: *mut u16,
        class_code: *mut u32,
    ) -> i32;
    fn wenkernel_net_if_count() -> u32;
    fn wenkernel_net_if_info(
        index: u32,
        name: *mut u8,
        name_cap: u32,
        mac_out: *mut u8,
        mac_cap: u32,
        mtu: *mut u32,
        link_up: *mut i32,
        admin_down: *mut i32,
        loopback: *mut i32,
    ) -> i32;
    fn wenkernel_blk_count() -> u32;
    fn wenkernel_blk_info(
        index: u32,
        name: *mut u8,
        name_len: u32,
        sector_count: *mut u64,
        sector_size: *mut u32,
    ) -> i32;
    fn wenkernel_evdev_count() -> u32;
    fn wenkernel_evdev_info(
        index: i32,
        name: *mut u8,
        name_cap: u32,
        phys: *mut u8,
        phys_cap: u32,
        bustype: *mut u16,
        vendor: *mut u16,
        product: *mut u16,
        version: *mut u16,
    ) -> i32;
}

/* ---------------------------------------------------------------- 桥封装 */

struct DevInfo {
    bus: u32,
    device: u32,
    function: u32,
    vendor: u32,
    device_id: u32,
    class_code: u32,
}

unsafe fn device_info(index: usize) -> Option<DevInfo> {
    let mut bus = 0u32;
    let mut dev = 0u32;
    let mut func = 0u32;
    let mut vendor = 0u16;
    let mut device = 0u16;
    let mut class_code = 0u32;
    let rc = unsafe {
        wenkernel_device_info(
            index as u32,
            &mut bus,
            &mut dev,
            &mut func,
            &mut vendor,
            &mut device,
            &mut class_code,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(DevInfo {
        bus,
        device: dev,
        function: func,
        vendor: vendor as u32,
        device_id: device as u32,
        class_code,
    })
}

/// 标准 sysfs PCI 目录名：`0000:bb:dd.f`。
fn device_dir_name(d: &DevInfo) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "0000:{:02x}:{:02x}.{:x}",
        d.bus & 0xFF,
        d.device & 0xFF,
        d.function & 0xF
    );
    s
}

struct NetInfo {
    name: String,
    mac: String,
    mtu: u32,
    link_up: bool,
    admin_down: bool,
    loopback: bool,
}

unsafe fn net_info(index: usize) -> Option<NetInfo> {
    let mut name = [0u8; 16];
    let mut mac = [0u8; 24];
    let mut mtu = 0u32;
    let mut link_up = 0i32;
    let mut admin_down = 0i32;
    let mut loopback = 0i32;
    let rc = unsafe {
        wenkernel_net_if_info(
            index as u32,
            name.as_mut_ptr(),
            name.len() as u32,
            mac.as_mut_ptr(),
            mac.len() as u32,
            &mut mtu,
            &mut link_up,
            &mut admin_down,
            &mut loopback,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(NetInfo {
        name: String::from_utf8_lossy(cstr_bytes(&name)).into_owned(),
        mac: String::from_utf8_lossy(cstr_bytes(&mac)).into_owned(),
        mtu,
        link_up: link_up != 0,
        admin_down: admin_down != 0,
        loopback: loopback != 0,
    })
}

struct BlkInfo {
    name: String,
    sector_count: u64,
    sector_size: u32,
}

unsafe fn blk_info(index: usize) -> Option<BlkInfo> {
    let mut name = [0u8; 24];
    let mut sectors = 0u64;
    let mut ssize = 0u32;
    let rc = unsafe {
        wenkernel_blk_info(
            index as u32,
            name.as_mut_ptr(),
            name.len() as u32,
            &mut sectors,
            &mut ssize,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(BlkInfo {
        name: String::from_utf8_lossy(cstr_bytes(&name)).into_owned(),
        sector_count: sectors,
        sector_size: ssize,
    })
}

struct EvdevInfo {
    name: String,
}

unsafe fn evdev_info(index: usize) -> Option<EvdevInfo> {
    let mut name = [0u8; 64];
    let mut phys = [0u8; 32];
    let mut bustype = 0u16;
    let mut vendor = 0u16;
    let mut product = 0u16;
    let mut version = 0u16;
    let rc = unsafe {
        wenkernel_evdev_info(
            index as i32,
            name.as_mut_ptr(),
            name.len() as u32,
            phys.as_mut_ptr(),
            phys.len() as u32,
            &mut bustype,
            &mut vendor,
            &mut product,
            &mut version,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(EvdevInfo {
        name: String::from_utf8_lossy(cstr_bytes(&name)).into_owned(),
    })
}

fn cstr_bytes(buf: &[u8]) -> &[u8] {
    let mut n = 0usize;
    while n < buf.len() && buf[n] != 0 {
        n += 1;
    }
    &buf[..n]
}

/// 名字到条目索引的查找（枚举顺序即索引序）。
unsafe fn find_net(name: &[u8]) -> Option<usize> {
    for i in 0..64usize {
        if let Some(info) = unsafe { net_info(i) } {
            if info.name.as_bytes() == name {
                return Some(i);
            }
        }
    }
    None
}

unsafe fn find_blk(name: &[u8]) -> Option<usize> {
    for i in 0..MAX_BLOCK_DEVICES {
        if let Some(info) = unsafe { blk_info(i) } {
            if info.name.as_bytes() == name {
                return Some(i);
            }
        }
    }
    None
}

unsafe fn find_device(name: &[u8]) -> Option<usize> {
    let count = unsafe { wenkernel_device_count() } as usize;
    for i in 0..count {
        if let Some(info) = unsafe { device_info(i) } {
            if device_dir_name(&info).as_bytes() == name {
                return Some(i);
            }
        }
    }
    None
}

unsafe fn find_tty(name: &[u8]) -> Option<usize> {
    TTYS.iter().position(|(n, _, _)| *n == name)
}

/// 第 ordinal 个已注册网络接口的槽位号（槽位可能因注销出现空洞）。
unsafe fn nth_net(ordinal: usize) -> Option<usize> {
    let mut seen = 0usize;
    for i in 0..64usize {
        if unsafe { net_info(i) }.is_some() {
            if seen == ordinal {
                return Some(i);
            }
            seen += 1;
        }
    }
    None
}

/// 第 ordinal 个已注册块设备的槽位号。
unsafe fn nth_blk(ordinal: usize) -> Option<usize> {
    let mut seen = 0usize;
    for i in 0..MAX_BLOCK_DEVICES {
        if unsafe { blk_info(i) }.is_some() {
            if seen == ordinal {
                return Some(i);
            }
            seen += 1;
        }
    }
    None
}

/// 第 ordinal 个已注册 evdev 设备的槽位号。
unsafe fn nth_input(ordinal: usize) -> Option<usize> {
    let mut seen = 0usize;
    for i in 0..MAX_EVDEV as usize {
        if unsafe { evdev_info(i) }.is_some() {
            if seen == ordinal {
                return Some(i);
            }
            seen += 1;
        }
    }
    None
}

/// `eventN` → 槽位（必须已注册）。
unsafe fn parse_event(name: &[u8]) -> Option<usize> {
    if !name.starts_with(b"event") || name.len() < 6 {
        return None;
    }
    let mut n: usize = 0;
    for &b in &name[5..] {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + (b - b'0') as usize;
    }
    if (n as u64) < MAX_EVDEV && unsafe { evdev_info(n) }.is_some() {
        Some(n)
    } else {
        None
    }
}

/* ------------------------------------------------------------ inode 解码 */

#[derive(Clone, Copy)]
enum EntryKind {
    Device(usize),
    Net(usize),
    Block(usize),
    Input(usize),
    Tty(usize),
}

/// 解析条目目录 inode；非条目目录返回 None。不校验索引/注册状态。
fn entry_dir(ino: u64) -> Option<EntryKind> {
    let bases: [(u64, fn(usize) -> EntryKind); 5] = [
        (DEV_ENTRY_BASE, EntryKind::Device),
        (NET_ENTRY_BASE, EntryKind::Net),
        (BLK_ENTRY_BASE, EntryKind::Block),
        (INPUT_ENTRY_BASE, EntryKind::Input),
        (TTY_ENTRY_BASE, EntryKind::Tty),
    ];
    for (base, make) in bases {
        if ino >= base && (ino - base) % ENTRY_STRIDE == 0 {
            let index = ((ino - base) / ENTRY_STRIDE) as usize;
            /* 上限防御：防止任意 ino 被当成条目。 */
            if index < 0x100 {
                return Some(make(index));
            }
        }
    }
    None
}

/// 条目目录对应的属性文件 inode；不是属性文件返回 None。
fn entry_attr(ino: u64) -> Option<(EntryKind, u64)> {
    let bases: [(u64, fn(usize) -> EntryKind); 5] = [
        (DEV_ENTRY_BASE, EntryKind::Device),
        (NET_ENTRY_BASE, EntryKind::Net),
        (BLK_ENTRY_BASE, EntryKind::Block),
        (INPUT_ENTRY_BASE, EntryKind::Input),
        (TTY_ENTRY_BASE, EntryKind::Tty),
    ];
    for (base, make) in bases {
        if ino > base {
            let off = ino - base;
            let index = (off / ENTRY_STRIDE) as usize;
            let attr = off % ENTRY_STRIDE;
            if index < 0x100 && attr >= 1 && attr <= 7 {
                return Some((make(index), attr));
            }
        }
    }
    None
}

/// 条目目录是否存在（实时按注册表校验）。
unsafe fn entry_exists(kind: EntryKind) -> bool {
    match kind {
        EntryKind::Device(i) => unsafe { device_info(i) }.is_some(),
        EntryKind::Net(i) => unsafe { net_info(i) }.is_some(),
        EntryKind::Block(i) => unsafe { blk_info(i) }.is_some(),
        EntryKind::Input(i) => unsafe { evdev_info(i) }.is_some(),
        EntryKind::Tty(i) => i < TTYS.len(),
    }
}

fn entry_ino(kind: EntryKind, attr: u64) -> u64 {
    let (base, index) = match kind {
        EntryKind::Device(i) => (DEV_ENTRY_BASE, i),
        EntryKind::Net(i) => (NET_ENTRY_BASE, i),
        EntryKind::Block(i) => (BLK_ENTRY_BASE, i),
        EntryKind::Input(i) => (INPUT_ENTRY_BASE, i),
        EntryKind::Tty(i) => (TTY_ENTRY_BASE, i),
    };
    base + index as u64 * ENTRY_STRIDE + attr
}

fn cstr_vec(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

/// M36：`/sys/class/<class>/<name>/uevent` 的写面。udev 的 coldplug（`udevadm trigger`）
/// 就是向这些文件写 "add"；此前 sysfs 一律 EROFS，systemd 启动时
/// systemd-udev-trigger.service 直接失败，设备单元（dev-tty1.device 等）
/// 不会出现，getty@tty1 的 BindsTo= 找不到依赖。这里把写入翻译成
/// kernel/device/uevent.cpp 的 kobject uevent 广播。
unsafe fn uevent_store(kind: EntryKind, buf: *const u8, len: u64) -> i64 {
    if buf.is_null() || len == 0 || len > 64 {
        return -22; // EINVAL
    }
    if !unsafe { entry_exists(kind) } {
        return -19; // ENODEV
    }
    let data = unsafe { core::slice::from_raw_parts(buf, len as usize) };
    let mut end = data.len();
    while end > 0
        && (data[end - 1] == b'\n'
            || data[end - 1] == b'\r'
            || data[end - 1] == b' '
            || data[end - 1] == b'\t')
    {
        end -= 1;
    }
    let action = &data[..end];
    let known = matches!(
        action,
        b"add" | b"remove" | b"change" | b"move" | b"online" | b"offline" | b"bind" | b"unbind"
    );
    if !known {
        return -22;
    }
    let act = cstr_vec(core::str::from_utf8(action).unwrap_or("change"));

    let devpath: String;
    let subsystem: &str;
    let devname: Option<String>;
    let devtype: Option<&str>;
    let iface: Option<String>;
    let mut major: i32 = -1;
    let mut minor: i32 = -1;
    let mut ifindex: i32 = 0;

    match kind {
        EntryKind::Device(i) => {
            let d = match unsafe { device_info(i) } {
                Some(d) => d,
                None => return -19, // ENODEV
            };
            /* 本内核的 /sys/devices 是平铺的 0000:bb:dd.f，DEVPATH 必须与之一致，
             * 否则 udev 收到 uevent 后解析不到 syspath。 */
            devpath = format!("/devices/{}", device_dir_name(&d));
            subsystem = "pci";
            devname = None;
            devtype = None;
            iface = None;
        }
        EntryKind::Net(i) => {
            let n = match unsafe { net_info(i) } {
                Some(n) => n,
                None => return -19,
            };
            devpath = format!("/devices/virtual/net/{}", n.name);
            subsystem = "net";
            devname = Some(n.name.clone());
            devtype = None;
            iface = Some(n.name);
            ifindex = (i + 1) as i32;
        }
        EntryKind::Block(i) => {
            let b = match unsafe { blk_info(i) } {
                Some(b) => b,
                None => return -19,
            };
            devpath = format!("/devices/virtual/block/{}", b.name);
            subsystem = "block";
            devname = Some(b.name);
            devtype = Some("disk");
            iface = None;
            major = BLK_MAJOR as i32;
            minor = i as i32;
        }
        EntryKind::Input(i) => {
            let e = match unsafe { evdev_info(i) } {
                Some(e) => e,
                None => return -19,
            };
            devpath = format!("/devices/virtual/input/input{}/event{}", i, i);
            subsystem = "input";
            devname = Some(format!("input/event{}", i));
            devtype = None;
            iface = None;
            major = INPUT_MAJOR as i32;
            minor = (INPUT_MINOR_BASE + i as u32) as i32;
            let _ = e;
        }
        EntryKind::Tty(i) => {
            let (name, mj, mn) = TTYS[i];
            let name = core::str::from_utf8(name).unwrap_or("tty");
            devpath = format!("/devices/virtual/tty/{}", name);
            subsystem = "tty";
            devname = Some(String::from(name));
            devtype = None;
            iface = None;
            major = mj as i32;
            minor = mn as i32;
        }
    }

    let dp = cstr_vec(&devpath);
    let ss = cstr_vec(subsystem);
    let dn = devname.as_deref().map(cstr_vec);
    let dt = devtype.map(cstr_vec);
    let ifn = iface.as_deref().map(cstr_vec);
    let rc = unsafe {
        wenkernel_device_uevent_emit(
            act.as_ptr(),
            dp.as_ptr(),
            ss.as_ptr(),
            dn.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
            major,
            minor,
            dt.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
            ifn.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
            ifindex,
        )
    };
    if rc < 0 {
        rc as i64
    } else {
        len as i64
    }
}


/// 属性名表（按条目类型）；不存在返回 None。
fn attr_name(kind: EntryKind, attr: u64) -> Option<&'static [u8]> {
    let name = match (kind, attr) {
        (EntryKind::Device(_), DEV_ATTR_VENDOR) => b"vendor".as_slice(),
        (EntryKind::Device(_), DEV_ATTR_DEVICE) => b"device",
        (EntryKind::Device(_), DEV_ATTR_CLASS) => b"class",
        (EntryKind::Device(_), DEV_ATTR_UEVENT) => b"uevent",
        (EntryKind::Net(_), NET_ATTR_UEVENT) => b"uevent",
        (EntryKind::Net(_), NET_ATTR_IFINDEX) => b"ifindex",
        (EntryKind::Net(_), NET_ATTR_ADDRESS) => b"address",
        (EntryKind::Net(_), NET_ATTR_TYPE) => b"type",
        (EntryKind::Net(_), NET_ATTR_OPERSTATE) => b"operstate",
        (EntryKind::Net(_), NET_ATTR_MTU) => b"mtu",
        (EntryKind::Block(_), BLK_ATTR_UEVENT) => b"uevent",
        (EntryKind::Block(_), BLK_ATTR_DEV) => b"dev",
        (EntryKind::Block(_), BLK_ATTR_SIZE) => b"size",
        (EntryKind::Block(_), BLK_ATTR_RO) => b"ro",
        (EntryKind::Input(_), INPUT_ATTR_UEVENT) => b"uevent",
        (EntryKind::Input(_), INPUT_ATTR_DEV) => b"dev",
        (EntryKind::Input(_), INPUT_ATTR_NAME) => b"name",
        (EntryKind::Tty(_), TTY_ATTR_UEVENT) => b"uevent",
        (EntryKind::Tty(_), TTY_ATTR_DEV) => b"dev",
        _ => return None,
    };
    Some(name)
}

/* -------------------------------------------------------------- 内容生成 */

/// 生成属性文件内容（实时读取注册表）。不存在返回 None。
unsafe fn file_content(ino: u64) -> Option<Vec<u8>> {
    // M17：/sys/kernel/mm/transparent_hugepage/<attr>
    if ino == THP_ATTR_ENABLED {
        return Some(thp_enabled_content());
    }
    if ino == THP_ATTR_DEFRAG {
        let mut v = Vec::new();
        v.extend_from_slice(b"madvise\n");
        return Some(v);
    }
    // fastfetch/Linux 兼容：CPU sysfs
    if ino == CPU_ONLINE_INO { return Some(cpu_online_text().into_bytes()); }
    if ino == CPU_PRESENT_INO { return Some(cpu_present_text().into_bytes()); }
    if ino == CPU_POSSIBLE_INO { return Some(cpu_possible_text().into_bytes()); }
    if ino == CPU_KERNEL_MAX_INO { return Some(cpu_kernel_max_text().into_bytes()); }
    if let Some(idx) = cpu_entry_index(ino) {
        let off = ino - cpu_entry_ino(idx);
        match off {
            CPU_ATTR_ONLINE => return Some(b"1\n".to_vec()),
            CPU_TOPO_CORE_ID => return Some(format!("{}\n", idx).into_bytes()),
            CPU_TOPO_PKG_ID => return Some(b"0\n".to_vec()),
            _ => {}
        }
    }
    let (kind, attr) = entry_attr(ino)?;
    if !unsafe { entry_exists(kind) } {
        return None;
    }
    let mut s = String::new();
    match kind {
        EntryKind::Device(i) => {
            let d = unsafe { device_info(i) }?;
            match attr {
                DEV_ATTR_VENDOR => {
                    let _ = write!(s, "0x{:04x}\n", d.vendor);
                }
                DEV_ATTR_DEVICE => {
                    let _ = write!(s, "0x{:04x}\n", d.device_id);
                }
                DEV_ATTR_CLASS => {
                    let _ = write!(s, "0x{:06x}\n", d.class_code & 0xFF_FFFF);
                }
                DEV_ATTR_UEVENT => {
                    let name = device_dir_name(&d);
                    let _ = write!(s, "PCI_CLASS={:06x}\n", d.class_code & 0xFF_FFFF);
                    let _ = write!(s, "PCI_ID={:04X}:{:04X}\n", d.vendor, d.device_id);
                    let _ = write!(s, "PCI_SLOT_NAME={}\n", name);
                    let _ = write!(
                        s,
                        "MODALIAS=pci:v{:08X}d{:08X}sv00000000sd00000000bc{:02X}sc{:02X}i{:02X}\n",
                        d.vendor,
                        d.device_id,
                        (d.class_code >> 16) & 0xFF,
                        (d.class_code >> 8) & 0xFF,
                        d.class_code & 0xFF
                    );
                }
                _ => return None,
            }
        }
        EntryKind::Net(i) => {
            let n = unsafe { net_info(i) }?;
            match attr {
                NET_ATTR_UEVENT => {
                    let _ = write!(s, "INTERFACE={}\nIFINDEX={}\n", n.name, i + 1);
                }
                NET_ATTR_IFINDEX => {
                    let _ = write!(s, "{}\n", i + 1);
                }
                NET_ATTR_ADDRESS => {
                    let _ = write!(s, "{}\n", n.mac);
                }
                NET_ATTR_TYPE => {
                    /* ARPHRD_LOOPBACK=772，ARPHRD_ETHER=1。 */
                    let _ = write!(s, "{}\n", if n.loopback { 772 } else { 1 });
                }
                NET_ATTR_OPERSTATE => {
                    let up = n.link_up && !n.admin_down;
                    let _ = write!(s, "{}\n", if up { "up" } else { "down" });
                }
                NET_ATTR_MTU => {
                    let _ = write!(s, "{}\n", n.mtu);
                }
                _ => return None,
            }
        }
        EntryKind::Block(i) => {
            let b = unsafe { blk_info(i) }?;
            match attr {
                BLK_ATTR_UEVENT => {
                    let _ = write!(
                        s,
                        "MAJOR={}\nMINOR={}\nDEVNAME={}\nDEVTYPE=disk\n",
                        BLK_MAJOR, i, b.name
                    );
                }
                BLK_ATTR_DEV => {
                    let _ = write!(s, "{}:{}\n", BLK_MAJOR, i);
                }
                BLK_ATTR_SIZE => {
                    /* Linux 的 size 单位是 512B 扇区。 */
                    let sectors = if b.sector_size == 512 {
                        b.sector_count
                    } else if b.sector_size != 0 {
                        b.sector_count * b.sector_size as u64 / 512
                    } else {
                        0
                    };
                    let _ = write!(s, "{}\n", sectors);
                }
                BLK_ATTR_RO => {
                    let _ = write!(s, "0\n");
                }
                _ => return None,
            }
        }
        EntryKind::Input(i) => {
            let e = unsafe { evdev_info(i) }?;
            let minor = INPUT_MINOR_BASE + i as u32;
            match attr {
                INPUT_ATTR_UEVENT => {
                    let _ = write!(
                        s,
                        "MAJOR={}\nMINOR={}\nDEVNAME=input/event{}\n",
                        INPUT_MAJOR, minor, i
                    );
                }
                INPUT_ATTR_DEV => {
                    let _ = write!(s, "{}:{}\n", INPUT_MAJOR, minor);
                }
                INPUT_ATTR_NAME => {
                    let _ = write!(s, "{}\n", e.name);
                }
                _ => return None,
            }
        }
        EntryKind::Tty(i) => {
            let (name, major, minor) = TTYS[i];
            let name = String::from_utf8_lossy(name).into_owned();
            match attr {
                TTY_ATTR_UEVENT => {
                    let _ = write!(
                        s,
                        "MAJOR={}\nMINOR={}\nDEVNAME={}\n",
                        major, minor, name
                    );
                }
                TTY_ATTR_DEV => {
                    let _ = write!(s, "{}:{}\n", major, minor);
                }
                _ => return None,
            }
        }
    }
    Some(s.into_bytes())
}

/* --------------------------------------------------------------- 目录视图 */

/// 根目录的三个固定子目录：(名字, inode)。
const ROOT_CHILDREN: &[(&[u8], u64)] = &[
    (b"devices", DEVICES_DIR_INO),
    (b"class", CLASS_DIR_INO),
    (b"block", BLOCK_ALIAS_INO),
    (b"kernel", KERNEL_DIR_INO),
    (b"fs", SYS_FS_DIR_INO),
];

/* M36：/sys/fs 与 /sys/fs/fuse 的静态子目录。 */
const SYS_FS_CHILDREN: &[(&[u8], u64)] = &[
    (b"cgroup", SYS_FS_CGROUP_DIR_INO),
    (b"bpf", SYS_FS_BPF_DIR_INO),
    (b"pstore", SYS_FS_PSTORE_DIR_INO),
    (b"fuse", SYS_FS_FUSE_DIR_INO),
];
const SYS_FS_FUSE_CHILDREN: &[(&[u8], u64)] = &[(b"connections", SYS_FS_FUSE_CONN_DIR_INO)];

/// M36：静态目录（只有目录、没有属性文件）的子项表。
fn static_dir_children(ino: u64) -> Option<&'static [(&'static [u8], u64)]> {
    match ino {
        SYS_FS_DIR_INO => Some(SYS_FS_CHILDREN),
        SYS_FS_FUSE_DIR_INO => Some(SYS_FS_FUSE_CHILDREN),
        _ => None,
    }
}

/// M36：/sys/kernel 下除 mm 之外的静态目录。
const KERNEL_EXTRA_CHILDREN: &[(&[u8], u64)] = &[
    (b"security", SYS_KERNEL_SECURITY_DIR_INO),
    (b"config", SYS_KERNEL_CONFIG_DIR_INO),
];

/// M36：/sys/devices/virtual 的子类目录。
const DEVICES_VIRTUAL_CHILDREN: &[(&[u8], u64)] = &[
    (b"tty", DEVICES_VIRTUAL_TTY_DIR_INO),
    (b"block", DEVICES_VIRTUAL_BLOCK_DIR_INO),
    (b"net", DEVICES_VIRTUAL_NET_DIR_INO),
    (b"input", DEVICES_VIRTUAL_INPUT_DIR_INO),
];

/// M36：/sys/devices/virtual/<class> 的第 index 个条目（名字, 共享 inode）。
/// 条目本身复用 /sys/class 下的 entry inode，uevent/dev 等属性同一份。
unsafe fn virtual_entry(dir_ino: u64, index: usize) -> Option<(Vec<u8>, u64)> {
    match dir_ino {
        DEVICES_VIRTUAL_TTY_DIR_INO => {
            let (name, _, _) = *TTYS.get(index)?;
            Some((
                name.to_vec(),
                TTY_ENTRY_BASE + index as u64 * ENTRY_STRIDE,
            ))
        }
        DEVICES_VIRTUAL_BLOCK_DIR_INO => {
            let b = unsafe { blk_info(index) }?;
            Some((
                b.name.into_bytes(),
                BLK_ENTRY_BASE + index as u64 * ENTRY_STRIDE,
            ))
        }
        DEVICES_VIRTUAL_NET_DIR_INO => {
            let n = unsafe { net_info(index) }?;
            Some((
                n.name.into_bytes(),
                NET_ENTRY_BASE + index as u64 * ENTRY_STRIDE,
            ))
        }
        DEVICES_VIRTUAL_INPUT_DIR_INO => {
            unsafe { evdev_info(index) }?;
            Some((
                format!("event{}", index).into_bytes(),
                INPUT_ENTRY_BASE + index as u64 * ENTRY_STRIDE,
            ))
        }
        _ => None,
    }
}

unsafe fn virtual_find(dir_ino: u64, want: &[u8]) -> Option<u64> {
    let mut i = 0usize;
    while let Some((name, ino)) = unsafe { virtual_entry(dir_ino, i) } {
        if name == want {
            return Some(ino);
        }
        i += 1;
        if i >= 0x100 {
            break;
        }
    }
    None
}

unsafe fn virtual_count(dir_ino: u64) -> u64 {
    let mut i = 0usize;
    while unsafe { virtual_entry(dir_ino, i) }.is_some() {
        i += 1;
        if i >= 0x100 {
            break;
        }
    }
    i as u64
}

/// M36：class 条目的符号链接 inode（Device/Net/Block/Input/Tty → 0..4）。
fn class_symlink_ino(kind: EntryKind) -> u64 {
    let (k, i) = match kind {
        EntryKind::Device(i) => (0u64, i),
        EntryKind::Net(i) => (1, i),
        EntryKind::Block(i) => (2, i),
        EntryKind::Input(i) => (3, i),
        EntryKind::Tty(i) => (4, i),
    };
    CLASS_SYMLINK_BASE + k * CLASS_SYMLINK_STRIDE + i as u64
}

fn class_symlink_split(ino: u64) -> Option<EntryKind> {
    if ino < CLASS_SYMLINK_BASE {
        return None;
    }
    let off = ino - CLASS_SYMLINK_BASE;
    let k = off / CLASS_SYMLINK_STRIDE;
    let i = (off % CLASS_SYMLINK_STRIDE) as usize;
    if i >= 0x100 {
        return None;
    }
    match k {
        0 => Some(EntryKind::Device(i)),
        1 => Some(EntryKind::Net(i)),
        2 => Some(EntryKind::Block(i)),
        3 => Some(EntryKind::Input(i)),
        4 => Some(EntryKind::Tty(i)),
        _ => None,
    }
}

fn class_symlink_target(kind: EntryKind) -> Option<String> {
    match kind {
        EntryKind::Device(i) => {
            let d = unsafe { device_info(i) }?;
            Some(format!("/sys/devices/{}", device_dir_name(&d)))
        }
        EntryKind::Net(i) => {
            let n = unsafe { net_info(i) }?;
            Some(format!("/sys/devices/virtual/net/{}", n.name))
        }
        EntryKind::Block(i) => {
            let b = unsafe { blk_info(i) }?;
            Some(format!("/sys/devices/virtual/block/{}", b.name))
        }
        EntryKind::Input(i) => {
            unsafe { evdev_info(i) }?;
            Some(format!("/sys/devices/virtual/input/event{}", i))
        }
        EntryKind::Tty(i) => {
            let (name, _, _) = *TTYS.get(i)?;
            let name = core::str::from_utf8(name).ok()?;
            Some(format!("/sys/devices/virtual/tty/{}", name))
        }
    }
}

/* M17：THP 三个策略的 Linux 文本名。顺序必须是 Linux 的
 * "always [madvise] never"，而不是 HugePolicy 的枚举序（never/madvise/always）：
 * `cat` 出来要和 Linux 逐字节一致，脚本按位置解析才不会错。
 * 每项是 (HugePolicy 值, 文本)。 */
const THP_POLICY_ORDER: [(i32, &[u8]); 3] = [
    (2, b"always"),  /* HugePolicy::Always */
    (1, b"madvise"), /* HugePolicy::Madvise（默认） */
    (0, b"never"),   /* HugePolicy::Never */
];

/// `/sys/kernel/mm/transparent_hugepage/enabled` 的 Linux 格式：
/// 当前策略用方括号括起，其余候选列出（`always [madvise] never`）。
fn thp_enabled_content() -> Vec<u8> {
    let cur = unsafe { wenkernel_huge_policy() };
    let mut s = String::new();
    for (i, (policy, name)) in THP_POLICY_ORDER.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        if *policy == cur {
            s.push('[');
            s.push_str(core::str::from_utf8(name).unwrap_or("madvise"));
            s.push(']');
        } else {
            s.push_str(core::str::from_utf8(name).unwrap_or("madvise"));
        }
    }
    s.push('\n');
    s.into_bytes()
}

/// 解析 `echo always|madvise|never > enabled` 的写入内容（允许结尾换行/空白）。
fn thp_parse_policy(buf: &[u8]) -> Option<i32> {
    let mut end = buf.len();
    while end > 0 && (buf[end - 1] == b'\n' || buf[end - 1] == b' ' || buf[end - 1] == b'\t') {
        end -= 1;
    }
    let mut start = 0;
    while start < end && (buf[start] == b' ' || buf[start] == b'\t') {
        start += 1;
    }
    match &buf[start..end] {
        b"never" => Some(0),
        b"madvise" => Some(1),
        b"always" => Some(2),
        _ => None,
    }
}

fn class_dir_ino(name: &[u8]) -> Option<u64> {
    match name {
        b"net" => Some(CLASS_NET_DIR_INO),
        b"block" => Some(CLASS_BLOCK_DIR_INO),
        b"input" => Some(CLASS_INPUT_DIR_INO),
        b"tty" => Some(CLASS_TTY_DIR_INO),
        _ => None,
    }
}

fn class_dir_name(ino: u64) -> Option<&'static [u8]> {
    match ino {
        CLASS_NET_DIR_INO => Some(b"net"),
        CLASS_BLOCK_DIR_INO => Some(b"block"),
        CLASS_INPUT_DIR_INO => Some(b"input"),
        CLASS_TTY_DIR_INO => Some(b"tty"),
        _ => None,
    }
}

unsafe fn put_dirent(
    name_out: *mut u8,
    name: &[u8],
    out_ino: *mut u64,
    out_type: *mut u32,
    ino: u64,
    typ: u32,
) -> i32 {
    let mut n = 0usize;
    while n < name.len() {
        *name_out.add(n) = name[n];
        n += 1;
    }
    *name_out.add(n) = 0;
    *out_ino = ino;
    *out_type = typ;
    0
}

fn put_u64_dirent(
    name_out: *mut u8,
    name: &str,
    out_ino: *mut u64,
    out_type: *mut u32,
    ino: u64,
    typ: u32,
) -> i32 {
    unsafe { put_dirent(name_out, name.as_bytes(), out_ino, out_type, ino, typ) }
}

/* ------------------------------------------------------------------ OPS */

unsafe extern "C" fn op_lookup(
    _sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let mut n = 0usize;
    while unsafe { *name.add(n) } != 0 {
        n += 1;
    }
    let want = unsafe { core::slice::from_raw_parts(name, n) };

    if dir_ino == ROOT_INO {
        for &(nm, ino) in ROOT_CHILDREN {
            if nm == want {
                unsafe { *out_ino = ino };
                unsafe { *out_type = NODE_DIR };
                return 0;
            }
        }
        return -2;
    }
    if let Some(children) = static_dir_children(dir_ino) {
        for &(nm, child) in children {
            if nm == want {
                unsafe { *out_ino = child };
                unsafe { *out_type = NODE_DIR };
                return 0;
            }
        }
        return -2;
    }
    if dir_ino == KERNEL_DIR_INO {
        if want == b"mm" {
            unsafe { *out_ino = KERNEL_MM_DIR_INO };
            unsafe { *out_type = NODE_DIR };
            return 0;
        }
        for &(nm, child) in KERNEL_EXTRA_CHILDREN {
            if nm == want {
                unsafe { *out_ino = child };
                unsafe { *out_type = NODE_DIR };
                return 0;
            }
        }
        return -2;
    }
    if dir_ino == KERNEL_MM_DIR_INO {
        if want == b"transparent_hugepage" {
            unsafe { *out_ino = THP_DIR_INO };
            unsafe { *out_type = NODE_DIR };
            return 0;
        }
        return -2;
    }
    if dir_ino == THP_DIR_INO {
        let ino = match want {
            b"enabled" => THP_ATTR_ENABLED,
            b"defrag" => THP_ATTR_DEFRAG,
            _ => return -2,
        };
        unsafe { *out_ino = ino };
        unsafe { *out_type = NODE_FILE };
        return 0;
    }
    if dir_ino == DEVICES_DIR_INO {
        if want == b"virtual" {
            unsafe { *out_ino = DEVICES_VIRTUAL_DIR_INO };
            unsafe { *out_type = NODE_DIR };
            return 0;
        }
        if want == b"system" {
            unsafe { *out_ino = DEVICES_SYSTEM_DIR_INO };
            unsafe { *out_type = NODE_DIR };
            return 0;
        }
        return match unsafe { find_device(want) } {
            Some(i) => {
                unsafe { *out_ino = DEV_ENTRY_BASE + i as u64 * ENTRY_STRIDE };
                unsafe { *out_type = NODE_DIR };
                0
            }
            None => -2,
        };
    }
    if dir_ino == DEVICES_SYSTEM_DIR_INO {
        if want == b"cpu" {
            unsafe { *out_ino = DEVICES_SYSTEM_CPU_DIR_INO };
            unsafe { *out_type = NODE_DIR };
            return 0;
        }
        return -2;
    }
    if dir_ino == DEVICES_SYSTEM_CPU_DIR_INO {
        match want {
            b"online" => { unsafe { *out_ino = CPU_ONLINE_INO; *out_type = NODE_FILE; } return 0; }
            b"present" => { unsafe { *out_ino = CPU_PRESENT_INO; *out_type = NODE_FILE; } return 0; }
            b"possible" => { unsafe { *out_ino = CPU_POSSIBLE_INO; *out_type = NODE_FILE; } return 0; }
            b"kernel_max" => { unsafe { *out_ino = CPU_KERNEL_MAX_INO; *out_type = NODE_FILE; } return 0; }
            _ => {}
        }
        if let Some(idx) = parse_cpu_dir(want) {
            unsafe { *out_ino = cpu_entry_ino(idx); *out_type = NODE_DIR; }
            return 0;
        }
        return -2;
    }
    if let Some(idx) = cpu_entry_index(dir_ino) {
        let off = dir_ino - cpu_entry_ino(idx);
        if off == 0 {
            return match want {
                b"online" => { unsafe { *out_ino = cpu_attr_ino(idx, CPU_ATTR_ONLINE); *out_type = NODE_FILE; } 0 }
                b"topology" => { unsafe { *out_ino = cpu_attr_ino(idx, CPU_TOPOLOGY_DIR); *out_type = NODE_DIR; } 0 }
                _ => -2,
            };
        }
        if off == CPU_TOPOLOGY_DIR {
            return match want {
                b"core_id" => { unsafe { *out_ino = cpu_attr_ino(idx, CPU_TOPO_CORE_ID); *out_type = NODE_FILE; } 0 }
                b"physical_package_id" => { unsafe { *out_ino = cpu_attr_ino(idx, CPU_TOPO_PKG_ID); *out_type = NODE_FILE; } 0 }
                _ => -2,
            };
        }
        return -2;
    }
    if dir_ino == DEVICES_VIRTUAL_DIR_INO {
        for &(nm, child) in DEVICES_VIRTUAL_CHILDREN {
            if nm == want {
                unsafe { *out_ino = child };
                unsafe { *out_type = NODE_DIR };
                return 0;
            }
        }
        return -2;
    }
    if dir_ino == DEVICES_VIRTUAL_TTY_DIR_INO
        || dir_ino == DEVICES_VIRTUAL_BLOCK_DIR_INO
        || dir_ino == DEVICES_VIRTUAL_NET_DIR_INO
        || dir_ino == DEVICES_VIRTUAL_INPUT_DIR_INO
    {
        return match unsafe { virtual_find(dir_ino, want) } {
            Some(ino) => {
                unsafe { *out_ino = ino };
                unsafe { *out_type = NODE_DIR };
                0
            }
            None => -2,
        };
    }
    if dir_ino == CLASS_DIR_INO {
        return match class_dir_ino(want) {
            Some(ino) => {
                unsafe { *out_ino = ino };
                unsafe { *out_type = NODE_DIR };
                0
            }
            None => -2,
        };
    }
    /* M36：/sys/class 与 /sys/block 的条目是符号链接（与 Linux 一致），
     * 指向 /sys/devices/...；udev 只接受 /sys/devices/ 下的 syspath。 */
    if dir_ino == BLOCK_ALIAS_INO || dir_ino == CLASS_BLOCK_DIR_INO {
        return match unsafe { find_blk(want) } {
            Some(i) => {
                unsafe { *out_ino = class_symlink_ino(EntryKind::Block(i)) };
                unsafe { *out_type = NODE_SYMLINK };
                0
            }
            None => -2,
        };
    }
    if dir_ino == CLASS_NET_DIR_INO {
        return match unsafe { find_net(want) } {
            Some(i) => {
                unsafe { *out_ino = class_symlink_ino(EntryKind::Net(i)) };
                unsafe { *out_type = NODE_SYMLINK };
                0
            }
            None => -2,
        };
    }
    if dir_ino == CLASS_INPUT_DIR_INO {
        return match unsafe { parse_event(want) } {
            Some(i) => {
                unsafe { *out_ino = class_symlink_ino(EntryKind::Input(i)) };
                unsafe { *out_type = NODE_SYMLINK };
                0
            }
            None => -2,
        };
    }
    if dir_ino == CLASS_TTY_DIR_INO {
        return match unsafe { find_tty(want) } {
            Some(i) => {
                unsafe { *out_ino = class_symlink_ino(EntryKind::Tty(i)) };
                unsafe { *out_type = NODE_SYMLINK };
                0
            }
            None => -2,
        };
    }
    /* 条目目录：按类型查属性名。 */
    if let Some(kind) = entry_dir(dir_ino) {
        if !unsafe { entry_exists(kind) } {
            return -2;
        }
        for attr in 1..=7u64 {
            if let Some(nm) = attr_name(kind, attr) {
                if nm == want {
                    unsafe { *out_ino = entry_ino(kind, attr) };
                    unsafe { *out_type = NODE_FILE };
                    return 0;
                }
            }
        }
        return -2;
    }
    -2
}

unsafe fn fill_dir_attr(ino: u64, out: *mut Attr, nlink: u64) {
    unsafe {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = nlink;
    }
}

unsafe extern "C" fn op_getattr(_sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    if out.is_null() {
        return -22;
    }
    unsafe { ptr::write_bytes(out, 0, 1) };

    if ino == ROOT_INO {
        unsafe { fill_dir_attr(ino, out, ROOT_CHILDREN.len() as u64 + 2) };
        return 0;
    }
    if let Some(children) = static_dir_children(ino) {
        unsafe { fill_dir_attr(ino, out, children.len() as u64 + 2) };
        return 0;
    }
    if ino == SYS_KERNEL_SECURITY_DIR_INO || ino == SYS_KERNEL_CONFIG_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 2) };
        return 0;
    }
    /* M36：/sys/class/<class>/<name> 的符号链接属性（目标 = /sys/devices/...）。 */
    if let Some(kind) = class_symlink_split(ino) {
        let target = match class_symlink_target(kind) {
            Some(t) => t,
            None => return -2,
        };
        unsafe {
            (*out).ino = ino;
            (*out).typ = NODE_SYMLINK;
            (*out).mode = 0o777;
            (*out).size = target.len() as u64;
            (*out).nlink = 1;
        }
        return 0;
    }
    if ino == DEVICES_VIRTUAL_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 2 + DEVICES_VIRTUAL_CHILDREN.len() as u64) };
        return 0;
    }
    if ino == DEVICES_SYSTEM_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 3) };
        return 0;
    }
    if ino == DEVICES_SYSTEM_CPU_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 2 + 4 + cpu_count() as u64) };
        return 0;
    }
    if ino == CPU_ONLINE_INO || ino == CPU_PRESENT_INO || ino == CPU_POSSIBLE_INO || ino == CPU_KERNEL_MAX_INO {
        let content = match unsafe { file_content(ino) } { Some(c)=>c, None=>return -2 };
        unsafe {
            (*out).ino = ino;
            (*out).typ = NODE_FILE;
            (*out).mode = 0o444;
            (*out).size = content.len() as u64;
            (*out).nlink = 1;
        }
        return 0;
    }
    if let Some(idx) = cpu_entry_index(ino) {
        let off = ino - cpu_entry_ino(idx);
        if off == 0 {
            unsafe { fill_dir_attr(ino, out, 4) };
            return 0;
        }
        if off == CPU_TOPOLOGY_DIR {
            unsafe { fill_dir_attr(ino, out, 4) };
            return 0;
        }
        let content = match unsafe { file_content(ino) } { Some(c)=>c, None=>return -2 };
        unsafe {
            (*out).ino = ino;
            (*out).typ = NODE_FILE;
            (*out).mode = 0o444;
            (*out).size = content.len() as u64;
            (*out).nlink = 1;
        }
        return 0;
    }
    if ino == DEVICES_VIRTUAL_TTY_DIR_INO
        || ino == DEVICES_VIRTUAL_BLOCK_DIR_INO
        || ino == DEVICES_VIRTUAL_NET_DIR_INO
        || ino == DEVICES_VIRTUAL_INPUT_DIR_INO
    {
        unsafe { fill_dir_attr(ino, out, 2 + virtual_count(ino)) };
        return 0;
    }
    if ino == KERNEL_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 2 + 1 + KERNEL_EXTRA_CHILDREN.len() as u64) };
        return 0;
    }
    if ino == KERNEL_MM_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 2 + 1) };
        return 0;
    }
    if ino == THP_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 2 + 2) };
        return 0;
    }
    if ino == THP_ATTR_ENABLED || ino == THP_ATTR_DEFRAG {
        let content = match unsafe { file_content(ino) } {
            Some(c) => c,
            None => return -2,
        };
        unsafe {
            (*out).ino = ino;
            (*out).typ = NODE_FILE;
            /* enabled 可写（M17 调参面），defrag 只读。 */
            (*out).mode = if ino == THP_ATTR_ENABLED { 0o644 } else { 0o444 };
            (*out).size = content.len() as u64;
            (*out).nlink = 1;
        }
        return 0;
    }
    if ino == DEVICES_DIR_INO {
        let n = unsafe { wenkernel_device_count() } as u64;
        unsafe { fill_dir_attr(ino, out, n + 3) };
        return 0;
    }
    if ino == CLASS_DIR_INO {
        unsafe { fill_dir_attr(ino, out, 2 + 4) };
        return 0;
    }
    if ino == BLOCK_ALIAS_INO {
        let n = unsafe { wenkernel_blk_count() } as u64;
        unsafe { fill_dir_attr(ino, out, n + 2) };
        return 0;
    }
    if ino == CLASS_NET_DIR_INO {
        let n = unsafe { wenkernel_net_if_count() } as u64;
        unsafe { fill_dir_attr(ino, out, n + 2) };
        return 0;
    }
    if ino == CLASS_BLOCK_DIR_INO {
        let n = unsafe { wenkernel_blk_count() } as u64;
        unsafe { fill_dir_attr(ino, out, n + 2) };
        return 0;
    }
    if ino == CLASS_INPUT_DIR_INO {
        let n = unsafe { wenkernel_evdev_count() } as u64;
        unsafe { fill_dir_attr(ino, out, n + 2) };
        return 0;
    }
    if ino == CLASS_TTY_DIR_INO {
        unsafe { fill_dir_attr(ino, out, TTYS.len() as u64 + 2) };
        return 0;
    }

    if let Some(kind) = entry_dir(ino) {
        if !unsafe { entry_exists(kind) } {
            return -2;
        }
        /* 属性文件数：条目内实际存在的属性名个数。 */
        let mut count = 0u64;
        for attr in 1..=7u64 {
            if attr_name(kind, attr).is_some() {
                count += 1;
            }
        }
        unsafe { fill_dir_attr(ino, out, count + 2) };
        return 0;
    }

    if let Some((kind, _attr)) = entry_attr(ino) {
        if !unsafe { entry_exists(kind) } {
            return -2;
        }
        let attr = match attr_name(kind, _attr) {
            Some(a) => a,
            None => return -2,
        };
        let content = match unsafe { file_content(ino) } {
            Some(c) => c,
            None => return -2,
        };
        unsafe {
            (*out).ino = ino;
            (*out).typ = NODE_FILE;
            /* M36：uevent 可写（udev coldplug 写 "add"），其余只读。 */
            (*out).mode = if attr == b"uevent" { 0o644 } else { 0o444 };
            (*out).size = content.len() as u64;
            (*out).nlink = 1;
        }
        return 0;
    }
    -2
}

unsafe fn copy_slice(c: &[u8], buf: *mut u8, off: u64, len: u64) -> i64 {
    let size = c.len() as u64;
    if off >= size {
        return 0;
    }
    let avail = size - off;
    let n = if len < avail { len } else { avail } as usize;
    unsafe { ptr::copy_nonoverlapping(c.as_ptr().add(off as usize), buf, n) };
    n as i64
}

unsafe extern "C" fn op_read(
    _sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    off: u64,
    len: u64,
) -> i64 {
    /* M36：class 符号链接的 readlink 内容。 */
    if let Some(kind) = class_symlink_split(ino) {
        let target = match class_symlink_target(kind) {
            Some(t) => t,
            None => return -2,
        };
        return copy_slice(target.as_bytes(), buf, off, len);
    }
    if ino == ROOT_INO
        || ino == DEVICES_DIR_INO
        || ino == CLASS_DIR_INO
        || ino == BLOCK_ALIAS_INO
        || ino == KERNEL_DIR_INO
        || ino == KERNEL_MM_DIR_INO
        || ino == THP_DIR_INO
        || ino == SYS_KERNEL_SECURITY_DIR_INO
        || ino == SYS_KERNEL_CONFIG_DIR_INO
        || ino == DEVICES_VIRTUAL_DIR_INO
        || ino == DEVICES_VIRTUAL_TTY_DIR_INO
        || ino == DEVICES_VIRTUAL_BLOCK_DIR_INO
        || ino == DEVICES_VIRTUAL_NET_DIR_INO
        || ino == DEVICES_VIRTUAL_INPUT_DIR_INO
        || ino == DEVICES_SYSTEM_DIR_INO
        || ino == DEVICES_SYSTEM_CPU_DIR_INO
        || static_dir_children(ino).is_some()
        || class_dir_name(ino).is_some()
        || entry_dir(ino).is_some()
        || (cpu_entry_index(ino).is_some() && { let off = ino - cpu_entry_ino(cpu_entry_index(ino).unwrap()); off == 0 || off == CPU_TOPOLOGY_DIR })
    {
        return -21; // EISDIR
    }
    let c = match unsafe { file_content(ino) } {
        Some(c) => c,
        None => return -2,
    };
    unsafe { copy_slice(&c, buf, off, len) }
}

unsafe extern "C" fn op_write(
    _sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    off: u64,
    len: u64,
) -> i64 {
    /* M17：sysfs 里唯一可写的是 /sys/kernel/mm/transparent_hugepage/enabled，
     * 接受 always / madvise / never（允许结尾换行），其余一律 EROFS。 */
    if ino == THP_ATTR_ENABLED {
        if buf.is_null() || len == 0 || off != 0 {
            return -22; // EINVAL
        }
        let data = unsafe { core::slice::from_raw_parts(buf, len as usize) };
        let policy = match thp_parse_policy(data) {
            Some(p) => p,
            None => return -22,
        };
        if unsafe { wenkernel_huge_policy_set(policy) } != 0 {
            return -22;
        }
        return len as i64;
    }
    /* M36：/sys/class/<class>/<name>/uevent 的写面（udev coldplug）。 */
    if let Some((kind, attr)) = entry_attr(ino) {
        if attr_name(kind, attr) == Some(b"uevent") {
            return unsafe { uevent_store(kind, buf, len) };
        }
    }
    -30 // EROFS：sysfs 其余只读
}

unsafe extern "C" fn op_readdir(
    _sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    if ino == ROOT_INO {
        if index < ROOT_CHILDREN.len() as u64 {
            let (nm, child) = ROOT_CHILDREN[index as usize];
            return unsafe { put_dirent(name_out, nm, out_ino, out_type, child, NODE_DIR) };
        }
        return 1;
    }
    if ino == KERNEL_DIR_INO {
        if index == 0 {
            return unsafe {
                put_dirent(name_out, b"mm", out_ino, out_type, KERNEL_MM_DIR_INO, NODE_DIR)
            };
        }
        let extra = index as usize - 1;
        if extra < KERNEL_EXTRA_CHILDREN.len() {
            let (nm, child) = KERNEL_EXTRA_CHILDREN[extra];
            return unsafe { put_dirent(name_out, nm, out_ino, out_type, child, NODE_DIR) };
        }
        return 1;
    }
    if let Some(children) = static_dir_children(ino) {
        if (index as usize) < children.len() {
            let (nm, child) = children[index as usize];
            return unsafe { put_dirent(name_out, nm, out_ino, out_type, child, NODE_DIR) };
        }
        return 1;
    }
    if ino == KERNEL_MM_DIR_INO {
        if index == 0 {
            return unsafe {
                put_dirent(
                    name_out,
                    b"transparent_hugepage",
                    out_ino,
                    out_type,
                    THP_DIR_INO,
                    NODE_DIR,
                )
            };
        }
        return 1;
    }
    if ino == THP_DIR_INO {
        let (nm, child) = match index {
            0 => (&b"enabled"[..], THP_ATTR_ENABLED),
            1 => (&b"defrag"[..], THP_ATTR_DEFRAG),
            _ => return 1,
        };
        return unsafe { put_dirent(name_out, nm, out_ino, out_type, child, NODE_FILE) };
    }
    if ino == DEVICES_DIR_INO {
        if index == 0 {
            return unsafe { put_dirent(name_out, b"virtual", out_ino, out_type, DEVICES_VIRTUAL_DIR_INO, NODE_DIR) };
        }
        if index == 1 {
            return unsafe { put_dirent(name_out, b"system", out_ino, out_type, DEVICES_SYSTEM_DIR_INO, NODE_DIR) };
        }
        let i = index - 2;
        let count = unsafe { wenkernel_device_count() } as u64;
        if i >= count {
            return 1;
        }
        let d = match unsafe { device_info(i as usize) } {
            Some(d) => d,
            None => return 1,
        };
        let name = device_dir_name(&d);
        return put_u64_dirent(
            name_out,
            &name,
            out_ino,
            out_type,
            DEV_ENTRY_BASE + i * ENTRY_STRIDE,
            NODE_DIR,
        );
    }
    if ino == DEVICES_SYSTEM_DIR_INO {
        if index == 0 {
            return unsafe { put_dirent(name_out, b"cpu", out_ino, out_type, DEVICES_SYSTEM_CPU_DIR_INO, NODE_DIR) };
        }
        return 1;
    }
    if ino == DEVICES_SYSTEM_CPU_DIR_INO {
        let names: [(&[u8], u64, u32); 4] = [
            (b"online", CPU_ONLINE_INO, NODE_FILE),
            (b"present", CPU_PRESENT_INO, NODE_FILE),
            (b"possible", CPU_POSSIBLE_INO, NODE_FILE),
            (b"kernel_max", CPU_KERNEL_MAX_INO, NODE_FILE),
        ];
        if (index as usize) < names.len() {
            let (nm, cino, typ) = names[index as usize];
            return unsafe { put_dirent(name_out, nm, out_ino, out_type, cino, typ) };
        }
        let cpu_idx = index as usize - names.len();
        if cpu_idx < cpu_count() {
            let nm = cpu_dir_name(cpu_idx);
            return put_u64_dirent(name_out, &nm, out_ino, out_type, cpu_entry_ino(cpu_idx), NODE_DIR);
        }
        return 1;
    }
    if let Some(idx) = cpu_entry_index(ino) {
        let off = ino - cpu_entry_ino(idx);
        if off == 0 {
            let ent = match index {
                0 => (&b"online"[..], cpu_attr_ino(idx, CPU_ATTR_ONLINE), NODE_FILE),
                1 => (&b"topology"[..], cpu_attr_ino(idx, CPU_TOPOLOGY_DIR), NODE_DIR),
                _ => return 1,
            };
            return unsafe { put_dirent(name_out, ent.0, out_ino, out_type, ent.1, ent.2) };
        }
        if off == CPU_TOPOLOGY_DIR {
            let ent = match index {
                0 => (&b"core_id"[..], cpu_attr_ino(idx, CPU_TOPO_CORE_ID), NODE_FILE),
                1 => (&b"physical_package_id"[..], cpu_attr_ino(idx, CPU_TOPO_PKG_ID), NODE_FILE),
                _ => return 1,
            };
            return unsafe { put_dirent(name_out, ent.0, out_ino, out_type, ent.1, ent.2) };
        }
        return 1;
    }
    if ino == DEVICES_VIRTUAL_DIR_INO {
        if (index as usize) < DEVICES_VIRTUAL_CHILDREN.len() {
            let (nm, child) = DEVICES_VIRTUAL_CHILDREN[index as usize];
            return unsafe { put_dirent(name_out, nm, out_ino, out_type, child, NODE_DIR) };
        }
        return 1;
    }
    if ino == DEVICES_VIRTUAL_TTY_DIR_INO
        || ino == DEVICES_VIRTUAL_BLOCK_DIR_INO
        || ino == DEVICES_VIRTUAL_NET_DIR_INO
        || ino == DEVICES_VIRTUAL_INPUT_DIR_INO
    {
        return match unsafe { virtual_entry(ino, index as usize) } {
            Some((name, child)) => unsafe {
                put_dirent(name_out, &name, out_ino, out_type, child, NODE_DIR)
            },
            None => 1,
        };
    }
    if ino == CLASS_DIR_INO {
        if index >= 4 {
            return 1;
        }
        let names: [&[u8]; 4] = [b"net", b"block", b"input", b"tty"];
        let inos = [
            CLASS_NET_DIR_INO,
            CLASS_BLOCK_DIR_INO,
            CLASS_INPUT_DIR_INO,
            CLASS_TTY_DIR_INO,
        ];
        return unsafe {
            put_dirent(name_out, names[index as usize], out_ino, out_type, inos[index as usize], NODE_DIR)
        };
    }
    if ino == BLOCK_ALIAS_INO || ino == CLASS_BLOCK_DIR_INO {
        let count = unsafe { wenkernel_blk_count() } as u64;
        if index >= count {
            return 1;
        }
        let slot = match unsafe { nth_blk(index as usize) } {
            Some(slot) => slot,
            None => return 1,
        };
        let b = match unsafe { blk_info(slot) } {
            Some(b) => b,
            None => return 1,
        };
        return put_u64_dirent(
            name_out,
            &b.name,
            out_ino,
            out_type,
            class_symlink_ino(EntryKind::Block(slot)),
            NODE_SYMLINK,
        );
    }
    if ino == CLASS_NET_DIR_INO {
        let count = unsafe { wenkernel_net_if_count() } as u64;
        if index >= count {
            return 1;
        }
        let slot = match unsafe { nth_net(index as usize) } {
            Some(slot) => slot,
            None => return 1,
        };
        let n = match unsafe { net_info(slot) } {
            Some(n) => n,
            None => return 1,
        };
        return put_u64_dirent(
            name_out,
            &n.name,
            out_ino,
            out_type,
            class_symlink_ino(EntryKind::Net(slot)),
            NODE_SYMLINK,
        );
    }
    if ino == CLASS_INPUT_DIR_INO {
        let count = unsafe { wenkernel_evdev_count() } as u64;
        if index >= count || index >= MAX_EVDEV {
            return 1;
        }
        let slot = match unsafe { nth_input(index as usize) } {
            Some(slot) => slot,
            None => return 1,
        };
        let mut s = String::new();
        let _ = write!(s, "event{}", slot);
        return put_u64_dirent(
            name_out,
            &s,
            out_ino,
            out_type,
            class_symlink_ino(EntryKind::Input(slot)),
            NODE_SYMLINK,
        );
    }
    if ino == CLASS_TTY_DIR_INO {
        if index >= TTYS.len() as u64 {
            return 1;
        }
        let (name, _, _) = TTYS[index as usize];
        return unsafe {
            put_dirent(
                name_out,
                name,
                out_ino,
                out_type,
                class_symlink_ino(EntryKind::Tty(index as usize)),
                NODE_SYMLINK,
            )
        };
    }
    if let Some(kind) = entry_dir(ino) {
        if !unsafe { entry_exists(kind) } {
            return -2;
        }
        let mut seen = 0u64;
        for attr in 1..=7u64 {
            if let Some(nm) = attr_name(kind, attr) {
                if seen == index {
                    return unsafe {
                        put_dirent(name_out, nm, out_ino, out_type, entry_ino(kind, attr), NODE_FILE)
                    };
                }
                seen += 1;
            }
        }
        return 1;
    }
    -2
}

unsafe extern "C" fn op_create(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
    _typ: u32,
    _out_ino: *mut u64,
) -> i32 {
    -38 // ENOSYS：sysfs 只读
}

unsafe extern "C" fn op_unlink(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
) -> i32 {
    -38 // ENOSYS：sysfs 只读
}

unsafe extern "C" fn op_rename(
    _sb: *mut Superblock,
    _olddir_ino: u64,
    _oldname: *const u8,
    _newdir_ino: u64,
    _newname: *const u8,
    _flags: u32,
) -> i32 {
    -38 // ENOSYS：sysfs 只读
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
    /* sysfs 只读，chmod/chown/truncate 由 VFS 层统一回 -EROFS。 */
    setattr: None,
    /* M13：sysfs 不支持扩展属性。 */
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/// 建立 sysfs 并挂载到 `/sys`（目录不存在则先创建）。返回是否成功。
pub fn register() -> bool {
    unsafe {
        wenkernel_vfs_mkdir(b"/sys\0".as_ptr());
        let sb = make_sb();
        wenkernel_vfs_mount(b"/sys\0".as_ptr(), sb) == 0
    }
}

fn make_sb() -> *mut c_void {
    Box::leak(Box::new(Superblock {
        magic: SYSFS_MAGIC,
        fs_data: ptr::null_mut(),
        ops: &OPS,
        root_ino: ROOT_INO,
    })) as *mut Superblock as *mut c_void
}

/// C ABI：构造一个新 sysfs superblock（mount(2) "sysfs" 分支用）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_sysfs_make_sb() -> *mut c_void {
    make_sb()
}

/* --------------------------------------------------------------- 自测 */

unsafe fn read_path(path: &str) -> Option<Vec<u8>> {
    let mut p = Vec::with_capacity(path.len() + 1);
    p.extend_from_slice(path.as_bytes());
    p.push(0);
    unsafe {
        let fd = wenkernel_vfs_open(p.as_ptr(), 0, 0);
        if fd < 0 {
            return None;
        }
        let mut buf = alloc::vec![0u8; 512];
        let n = wenkernel_vfs_read(fd, buf.as_mut_ptr(), buf.len() as u64);
        let _ = wenkernel_vfs_close(fd);
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(buf)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn selftest() -> bool {
    unsafe {
        /* 顶层三个目录。 */
        let mut st: Attr = core::mem::zeroed();
        if wenkernel_vfs_stat(b"/sys/class/net\0".as_ptr(), &mut st) != 0 || st.typ != NODE_DIR {
            return false;
        }

        /* lo 的 address 应含冒号分隔的 MAC；uevent 应带 INTERFACE=lo。 */
        let addr = match read_path("/sys/class/net/lo/address") {
            Some(c) => c,
            None => return false,
        };
        if !contains(&addr, b":") {
            return false;
        }
        let uev = match read_path("/sys/class/net/lo/uevent") {
            Some(c) => c,
            None => return false,
        };
        if !contains(&uev, b"INTERFACE=lo") || !contains(&uev, b"IFINDEX=1") {
            return false;
        }

        /* ttyS0 的 dev 属性。 */
        match read_path("/sys/class/tty/ttyS0/dev") {
            Some(c) if c == b"4:64\n" => {}
            _ => return false,
        }

        /* 有块设备时验证 /sys/block 别名与 class/block 共用 inode：
         * 读 /sys/block/<name>/uevent 应含 MAJOR=254。 */
        if wenkernel_blk_count() > 0 {
            let name = match blk_info(0) {
                Some(b) => b.name,
                None => return false,
            };
            let mut path = String::new();
            let _ = write!(path, "/sys/block/{}/uevent", name);
            match read_path(&path) {
                Some(c) if contains(&c, b"MAJOR=254") => {}
                _ => return false,
            }
        }

        /* M17：THP 调参面。整行必须与 Linux 逐字节一致
         * `always [madvise] never`（默认 madvise）：顺序错了脚本按位置解析就会读错策略，
         * 所以这里断言整串而不是只找 `[madvise]`。 */
        match read_path("/sys/kernel/mm/transparent_hugepage/enabled") {
            Some(c) if c == b"always [madvise] never\n" => {}
            _ => return false,
        }
        match read_path("/sys/kernel/mm/transparent_hugepage/defrag") {
            Some(c) if c == b"madvise\n" => {}
            _ => return false,
        }

        /* 有 PCI 设备时 /sys/devices/<name>/vendor 应为 0x 前缀十六进制。 */
        if wenkernel_device_count() > 0 {
            let d = match device_info(0) {
                Some(d) => d,
                None => return false,
            };
            let mut path = String::new();
            let _ = write!(path, "/sys/devices/{}/vendor", device_dir_name(&d));
            match read_path(&path) {
                Some(c) if c.starts_with(b"0x") => {}
                _ => return false,
            }
        }
        true
    }
}

/// C ABI 入口：挂载 sysfs 到 /sys。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_sysfs_register() -> bool {
    let ok = register();
    if ok {
        unsafe {
            serial_puts_line(b"[sysfs] mounted at /sys (devices/class/block)\0".as_ptr())
        };
    }
    ok
}

/// C ABI 入口：sysfs 自测。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_sysfs_selftest() -> bool {
    selftest()
}