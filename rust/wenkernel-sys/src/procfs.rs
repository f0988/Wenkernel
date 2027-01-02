// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write as _;
use core::ptr;

use crate::fsabi::{Attr, InodeOps, Superblock, NODE_DIR, NODE_FILE, NODE_SYMLINK};

/* M36：Linux PROC_SUPER_MAGIC —— systemd/udev 靠 statfs 认 /proc。 */
const PROC_MAGIC: u64 = 0x0000_9fa0;

const ROOT_INO: u64 = 1;
const FIRST_FILE: u64 = 2;

/* M10.3：/proc/self 目录与 /proc/self/exe 符号链接。inode 号避开文件表
 * （FIRST_FILE + FILES.len() 目前最多到 8），从 100 起划一段专用区间。 */
const SELF_DIR_INO: u64 = 100;
const SELF_EXE_INO: u64 = 101;
/* M10.7：/proc/self/fd 目录（102）与每个 fd 的符号链接（120 + fd，
 * fd 上限 256，占 120..375；M36 从 110/32 扩到 120/256 以避开 100 附近的
 * 特殊 inode）。fd 序号直接编进 inode，省一张映射表；
 * lookup/getattr/read 都会向 VFS 桥实时核实 fd 是否仍打开。 */
const SELF_FD_DIR_INO: u64 = 102;
const SELF_FD_INO_BASE: u64 = 120;
const PROC_FD_MAX: u64 = 256;
/* M12：/proc/self/ns（目录，8 条魔链）与 /proc/self/cgroup。
 * self 的 ns 链接 inode 占 512..519（M36 因 fd 区扩展移到 512），
 * 与 self fd 区（120..375）不重叠。 */
const SELF_NS_DIR_INO: u64 = 103;
const SELF_CGROUP_INO: u64 = 104;
const SELF_NS_INO_BASE: u64 = 512;
/* M19：/proc/sys/kernel/acct 与它的两级目录。 */
const SYS_DIR_INO: u64 = 105;
const SYS_KERNEL_DIR_INO: u64 = 106;
const SYS_ACCT_INO: u64 = 107;
/* M36：/proc/pressure（oomd 的 PSI 读取面）：目录 + memory/cpu/io 三个文件。 */
const PRESSURE_DIR_INO: u64 = 108;
const PRESSURE_MEMORY_INO: u64 = 109;
const PRESSURE_CPU_INO: u64 = 110;
const PRESSURE_IO_INO: u64 = 111;
/* M36：三个 PSI 文件的文本（Linux 风格 some/full 两行，全零）。 */
const PRESSURE_TEXT: &[u8] = b"some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
/* M10.12：/proc/<pid> 子树。M10.18 划定子节点集，M12 把 inode 从「定长区间 +
 * pid 编号」改成按 pid 直接算术（每类节点一个 32 位基址），因为 Task.pid 由
 * 单调计数器分配、不会复用，任何固定上限（旧 PID_MAX=64）都会在长时间运行
 * 后让 /proc/<pid> 整段消失。各段互不重叠，且同一 inode 值在所有 pid 下唯一：
 *   目录   PID_DIR_BASE   + pid
 *   子节点 PID_CHILD_BASE + pid*32 + sub（sub 见 PID_CHILDREN）
 *   fd     PID_FD_BASE    + pid*256 + fd
 *   ns     PID_NS_BASE    + pid*8  + kind
 * PID_MAX 仅作为十进制解析的合法性上界（u32 表示范围）。 */
const PID_DIR_BASE: u64 = 1u64 << 32;
const PID_CHILD_BASE: u64 = 2u64 << 32;
/* M13：子节点从 11 个增到 21 个，槽位宽度随之从 16 提到 32。 */
const PID_STRIDE: u64 = 32;
const PID_FD_BASE: u64 = 3u64 << 32;
const PID_FD_STRIDE: u64 = PROC_FD_MAX;
/* M36：/proc/<pid>/fdinfo/<fd> 文本节点（systemd pidfd_get_pid 读 Pid 行）。 */
const PID_FDINFO_BASE: u64 = 5u64 << 32;
const PID_FDINFO_STRIDE: u64 = PROC_FD_MAX;
const PID_NS_BASE: u64 = 4u64 << 32;
const PID_NS_STRIDE: u64 = 8;
const PID_MAX: u64 = 0xFFFF_FFFE;

/* /proc/<pid>/ns 下 8 条魔链的名字，顺序必须与 kernel/ns/ns.h 的 NsKind 一致
 * （uts, ipc, mnt, pid, net, user, cgroup, time）。 */
const NS_KINDS: &[&[u8]] = &[
    b"uts", b"ipc", b"mnt", b"pid", b"net", b"user", b"cgroup", b"time",
];

/* /proc/<pid> 的子节点表：(名字, 子偏移, NODE 类型)。lookup 与 readdir 共用，
 * 顺序即 readdir 的索引顺序。 */
const PID_CHILDREN: &[(&[u8], u64, u32)] = &[
    (b"cmdline", 1, NODE_FILE),
    (b"exe", 2, NODE_SYMLINK),
    (b"status", 3, NODE_FILE),
    (b"stat", 4, NODE_FILE),
    (b"comm", 5, NODE_FILE),
    (b"cwd", 6, NODE_SYMLINK),
    (b"root", 7, NODE_SYMLINK),
    (b"environ", 8, NODE_FILE),
    (b"fd", 9, NODE_DIR),
    (b"ns", 10, NODE_DIR),
    (b"cgroup", 11, NODE_FILE),
    /* M13：补齐 ps/top/debugger 会读的面。 */
    (b"statm", 12, NODE_FILE),
    (b"wchan", 13, NODE_FILE),
    (b"syscall", 14, NODE_FILE),
    (b"schedstat", 15, NODE_FILE),
    (b"io", 16, NODE_FILE),
    (b"limits", 17, NODE_FILE),
    (b"maps", 18, NODE_FILE),
    (b"smaps", 19, NODE_FILE),
    (b"mountinfo", 20, NODE_FILE),
    (b"task", 21, NODE_DIR),
    /* M28：user namespace 映射（systemd 容器/沙箱需要）。 */
    (b"uid_map", 22, NODE_FILE),
    (b"gid_map", 23, NODE_FILE),
    (b"setgroups", 24, NODE_FILE),
    /* M36：systemd 给每个 service 写 OOMScoreAdjust。 */
    (b"oom_score_adj", 25, NODE_FILE),
    /* M36：fdinfo 目录（pidfd_get_pid / pidref_verify 读 /proc/self/fdinfo/<pidfd>）。 */
    (b"fdinfo", 26, NODE_DIR),
];

unsafe extern "C" {
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
    fn wenkernel_vfs_open(path: *const u8, flags: u64, mode: u64) -> i64;
    fn wenkernel_vfs_read(fd: i64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vfs_close(fd: i64) -> i64;
    fn wenkernel_vfs_stat(path: *const u8, out: *mut Attr) -> i32;
    fn wenkernel_vfs_readlink(path: *const u8, buf: *mut u8, bufsz: u64) -> i64;
    fn wenkernel_vfs_lstat(path: *const u8, out: *mut Attr) -> i32;
    fn wenkernel_uptime_ticks() -> u64;
    fn wenkernel_timer_frequency() -> u64;
    fn wenkernel_rtc_boot_epoch() -> i64;
    fn wenkernel_cpu_count() -> u32;
    fn wenkernel_cpuinfo_ids(
        vendor0: *mut u32,
        vendor1: *mut u32,
        vendor2: *mut u32,
        family: *mut u32,
        model: *mut u32,
        stepping: *mut u32,
    );
    fn wenkernel_cpuinfo_brand(buf: *mut u8, bufsz: u32) -> u32;
    fn wenkernel_time_cpu_stats(
        user: *mut u64,
        nice: *mut u64,
        system: *mut u64,
        idle: *mut u64,
        iowait: *mut u64,
        irq: *mut u64,
        softirq: *mut u64,
        steal: *mut u64,
        ctxt: *mut u64,
    );
    fn wenkernel_pmm_total_bytes() -> u64;
    fn wenkernel_pagecache_stats(
        pages: *mut u64,
        dirty: *mut u64,
        hits: *mut u64,
        misses: *mut u64,
        written: *mut u64,
        evicted: *mut u64,
    ) -> i64;
    fn wenkernel_ksm_stats(
        scanned: *mut u64,
        merged: *mut u64,
        sharing: *mut u64,
        saved: *mut u64,
    );
    /// M17：THP 统计（live_pages/live_bytes 为当前 2 MiB 大页数与覆盖字节）。
    fn wenkernel_huge_stats(
        live_pages: *mut u64,
        live_bytes: *mut u64,
        collapsed: *mut u64,
        skipped: *mut u64,
    );
    fn wenkernel_pmm_free_bytes() -> u64;
    fn serial_puts_line(s: *const u8);
    /// M10.3：当前任务映像路径（execve 成功时由 uspace.cpp 写入）。
    fn wenkernel_task_exe() -> *const u8;
    fn wenkernel_task_set_exe(path: *const u8) -> i32;
    /// M10.7：fd 的 /proc/self/fd 链接目标（返回含结尾 0 的长度，负数为 errno）。
    fn wenkernel_vfs_fd_link(fd: i64, buf: *mut u8, bufsz: u64) -> i64;
    /// M10.7：按升序取当前任务第 index 个打开的 fd（越界返回 1）。
    fn wenkernel_vfs_fd_nth(index: u64, out_fd: *mut i64) -> i64;
    fn wenkernel_vfs_getdents(
        fd: i64,
        index: u64,
        name_out: *mut u8,
        out_ino: *mut u64,
        out_type: *mut u32,
    ) -> i64;
    /// M10.12：/proc/<pid> 用桥（kernel/sched/task.cpp 实现）。
    /// pid_at 越界返 -1；task_exe 返回含结尾 0 的长度或 -1；
    /// task_stat 填 ppid/ticks/name（0 成功，-1 无此任务）。
    fn wenkernel_proc_pid_count() -> u32;
    fn wenkernel_proc_pid_at(index: u32) -> i64;
    /// M36：/proc/<pid>/oom_score_adj（pid<=0 表示当前任务）。
    fn wenkernel_task_oom_score_adj_get(pid: i64) -> i64;
    fn wenkernel_task_oom_score_adj_set(pid: i64, value: i64) -> i64;
    fn wenkernel_proc_task_exe(pid: u32, buf: *mut u8, len: u32) -> i64;
    fn wenkernel_proc_task_stat(
        pid: u32,
        ppid: *mut i64,
        ticks: *mut i64,
        name: *mut u8,
        name_len: u32,
    ) -> i64;
    /// M10.18：/proc/<pid> 补全用桥。
    fn wenkernel_proc_task_ids(
        pid: u32,
        uid: *mut u32,
        gid: *mut u32,
        euid: *mut u32,
        egid: *mut u32,
    ) -> i32;
    fn wenkernel_proc_task_cwd(pid: u32, buf: *mut u8, len: u32) -> i64;
    /// M28：进程根目录（chroot/pivot_root）。
    fn wenkernel_proc_task_root(pid: u32, buf: *mut u8, len: u32) -> i64;
    fn wenkernel_proc_task_argv(pid: u32, buf: *mut u8, len: u32) -> i64;
    fn wenkernel_proc_task_fd_nth(pid: u32, index: u32, out_fd: *mut i64) -> i64;
    fn wenkernel_proc_task_fd_link(pid: u32, fd: i64, buf: *mut u8, len: u32) -> i64;
    fn wenkernel_proc_task_fdinfo(pid: u32, fd: i64, buf: *mut u8, len: u32) -> i64;
    fn wenkernel_proc_task_state(pid: u32, out: *mut u8) -> i32;
    /// M10.33：任务真实进程组/会话 id（0=失败）。
    fn wenkernel_proc_task_pgrp_sid(pid: u32, pgid: *mut i64, sid: *mut i64) -> i32;
    /// M12：命名空间视图（kernel/ns/ns.cpp）。
    fn wenkernel_ns_self_pid() -> u64;
    fn wenkernel_ns_pid_local(global_pid: u64) -> i64;
    fn wenkernel_ns_pid_global(local_pid: u64) -> i64;
    fn wenkernel_ns_link_text(global_pid: u64, kind: i32, buf: *mut u8, len: u64) -> i64;
    /// M28：USER 命名空间映射（kernel/ns/ns.cpp）。
    fn wenkernel_ns_user_map_text(pid: u32, kind: i32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_ns_user_map_write(pid: u32, kind: i32, buf: *const u8, len: u64) -> i64;
    fn wenkernel_ns_user_setgroups_text(pid: u32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_ns_user_setgroups_write(pid: u32, buf: *const u8, len: u64) -> i64;
    fn wenkernel_cgroup_proc_text_pid(pid: u32, buf: *mut u8, len: u64) -> i64;
    /// M13：/proc/<pid> 的其余节点（kernel/fs/procinfo.cpp）。
    fn wenkernel_proc_task_maps(pid: u32, buf: *mut u8, len: u64, smaps: i32) -> i64;
    fn wenkernel_proc_task_statm(
        pid: u32,
        size: *mut u64,
        resident: *mut u64,
        shared: *mut u64,
        text: *mut u64,
        lib: *mut u64,
        data: *mut u64,
        dt: *mut u64,
    ) -> i64;
    fn wenkernel_proc_task_wchan(pid: u32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_proc_task_syscall(pid: u32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_proc_task_schedstat(
        pid: u32,
        runtime_ns: *mut u64,
        wait_ns: *mut u64,
        slices: *mut u64,
    ) -> i64;
    fn wenkernel_proc_task_limits(pid: u32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_proc_task_thread_nth(pid: u32, index: u32, out_tid: *mut i64) -> i64;
    fn wenkernel_proc_task_io(
        pid: u32,
        rchar: *mut u64,
        wchar: *mut u64,
        syscr: *mut u64,
        syscw: *mut u64,
        rbytes: *mut u64,
        wbytes: *mut u64,
    ) -> i64;
    /// M13：mountinfo 文本（当前任务挂载表）。
    fn wenkernel_vfs_mountinfo(buf: *mut u8, len: u64) -> i64;
    /// M28：按挂载表输出 mountinfo，供 /proc/<pid>/mountinfo 使用。
    fn wenkernel_vfs_mountinfo_table(
        table: *mut core::ffi::c_void,
        buf: *mut u8,
        len: u64,
    ) -> i64;
    /// M28：目标任务的挂载表（pid==0 表示当前任务）。
    fn wenkernel_ns_task_mount_table(pid: u64) -> *mut core::ffi::c_void;
    /// M13：按 pid 取 fsuid/fsgid/五组能力集/no_new_privs/umask。
    fn wenkernel_sec_proc_task_creds(
        pid: u32,
        fsuid: *mut u32,
        fsgid: *mut u32,
        caps: *mut u64,
        no_new_privs: *mut i32,
        umask_out: *mut u32,
    ) -> i32;
    /// M13：按 pid 取 seccomp 模式（-3 = 目标不存在，0=off，1=strict，2=filter）。
    fn wenkernel_sec_proc_seccomp_mode(pid: u32) -> i32;
    /// M19：/proc/sys/kernel/acct 的三个参数（highwater lowwater frequency）。
    fn wenkernel_acct_get_params(highwater: *mut i32, lowwater: *mut i32, frequency: *mut i32) -> i32;
    fn wenkernel_acct_set_params(highwater: i32, lowwater: i32, frequency: i32) -> i32;
    /// M31：UTS 命名空间的 nodename/domainname（field 0=nodename 1=domainname），
    /// 返回写入字节数（不含结尾 0）。/proc/sys/kernel/{hostname,domainname}
    /// 与 sethostname(2)/setdomainname(2) 共用这一份状态。
    fn wenkernel_ns_uname_field(field: i32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_ns_sethostname(name: *const u8, len: u64) -> i64;
    fn wenkernel_ns_setdomainname(name: *const u8, len: u64) -> i64;
    /// M36：/proc/cmdline 文本（kernel/init/kmain.cpp 启动时保存，NUL 结尾）。
    fn wenkernel_kernel_cmdline() -> *const u8;
    /// M31：自测需要按 fd 写节点（读回调以外唯一的写入口）。
    fn wenkernel_vfs_write(fd: i64, buf: *const u8, len: u64) -> i64;
    /// M21：/proc/locks 锁表枚举（kernel/fs/filelock.cpp）。
    fn wenkernel_filelock_snapshot(
        index: u32,
        out_family: *mut u32,
        out_owner_kind: *mut u32,
        out_type: *mut u32,
        out_pid: *mut i32,
        out_ino: *mut u64,
        out_start: *mut u64,
        out_end: *mut u64,
    ) -> i32;
}

static FILES: &[&[u8]] = &[
    b"version",
    b"uptime",
    b"meminfo",
    b"mounts",
    b"cpuinfo",
    b"filesystems",
    /* M29：/proc/modules（lsmod/rmmod 的读取面）。追加在末尾，
     * 保持既有文件 inode 号不变。 */
    b"modules",
    /* M36：/proc/cmdline（systemd PID1 的 fixup_environment 读它查 TERM）。 */
    b"cmdline",
    /* M21：/proc/locks（filelock 锁表现状）。追加在末尾，保持既有 inode 不变。 */
    b"locks",
    /* fastfetch/常用工具兼容：追加在末尾，保持既有 inode 不变。 */
    b"loadavg",
    b"stat",
];

/* ------------------------------------------------------------------ *
 * M31：/proc/sys 可写 sysctl 面
 *
 * systemd-sysctl 按 /usr/lib/sysctl.d/ 与 /etc/sysctl.d/ 下的 .conf 逐条写
 * /proc/sys/<dir>/<name>。旧实现只认 kernel/acct，其余一律 -EROFS，于是
 * systemd 的 sysctl.d 每条都失败，并可能连锁到后续 unit。
 *
 * 这里把目录与节点做成两张静态表：
 *   目录 inode = SYSCTL_DIR_INO_BASE + 下标（vm / fs / fs:inotify / net /
 *                net:core / net:ipv4，parent 指上一级目录的 inode）
 *   节点 inode = SYSCTL_FILE_INO_BASE + 下标（表顺序即 readdir 顺序）
 * 节点值按类型校验后规范化成文本存进 SYSCTL_STATE；没写过的节点回读默认值。
 *
 * 真生效的节点只有 kernel/hostname 与 kernel/domainname：它们直接读写 UTS
 * 命名空间（与 sethostname(2)/setdomainname(2) 同一份状态）。其余节点是
 * 「接受并回读」——内核没有对应的策略实现（无 ASLR、无 coredump 通路、无
 * overcommit 策略、无 inotify 配额、无 ip_forward），值被保存下来供读取，
 * 不改变内核行为。偏差记在 docs/refactor_plan.md §5 的 M31 行。
 * ------------------------------------------------------------------ */

const SYSCTL_DIR_INO_BASE: u64 = 2000;
const SYSCTL_FILE_INO_BASE: u64 = 2100;

const SYS_VM_DIR_INO: u64 = SYSCTL_DIR_INO_BASE;
const SYS_FS_DIR_INO: u64 = SYSCTL_DIR_INO_BASE + 1;
const SYS_FS_INOTIFY_DIR_INO: u64 = SYSCTL_DIR_INO_BASE + 2;
const SYS_NET_DIR_INO: u64 = SYSCTL_DIR_INO_BASE + 3;
const SYS_NET_CORE_DIR_INO: u64 = SYSCTL_DIR_INO_BASE + 4;
const SYS_NET_IPV4_DIR_INO: u64 = SYSCTL_DIR_INO_BASE + 5;
/* M36：/proc/sys/kernel/random（boot_id 是 systemd/journald 的启动标识）。 */
const SYS_KERNEL_RANDOM_DIR_INO: u64 = SYSCTL_DIR_INO_BASE + 6;

/// sysctl 节点的语法类型：写入时按它校验，回读时按它规范化。
#[derive(Clone, Copy, PartialEq, Eq)]
enum SysctlKind {
    /// 单个无符号十进制整数（proc_dointvec 的常见形态）。
    Int,
    /// 一串无符号十进制整数，输出用 '\t' 分隔（ip_local_port_range / sem 这类）。
    List,
    /// 任意文本（core_pattern 这类）。
    Str,
}

/// live 节点直接落到内核实实现；None 表示值只存在 SYSCTL_STATE 里。
#[derive(Clone, Copy, PartialEq, Eq)]
enum SysctlLive {
    None,
    HostName,
    DomainName,
    /// M36：/proc/sys/kernel/random/boot_id —— 首次读生成并缓存。
    BootId,
    /// M36：/proc/sys/kernel/random/uuid —— 每次读生成新 UUID。
    RandomUuid,
}

struct SysctlDir {
    parent: u64,
    ino: u64,
    name: &'static [u8],
}

struct SysctlNode {
    parent: u64,
    name: &'static [u8],
    kind: SysctlKind,
    writable: bool,
    /// 未写入前的回读值（含结尾 '\n'）；live 节点不用这个字段。
    default: &'static [u8],
    live: SysctlLive,
}

const SYSCTL_DIRS: &[SysctlDir] = &[
    SysctlDir { parent: SYS_DIR_INO, ino: SYS_VM_DIR_INO, name: b"vm" },
    SysctlDir { parent: SYS_DIR_INO, ino: SYS_FS_DIR_INO, name: b"fs" },
    SysctlDir { parent: SYS_FS_DIR_INO, ino: SYS_FS_INOTIFY_DIR_INO, name: b"inotify" },
    SysctlDir { parent: SYS_DIR_INO, ino: SYS_NET_DIR_INO, name: b"net" },
    SysctlDir { parent: SYS_NET_DIR_INO, ino: SYS_NET_CORE_DIR_INO, name: b"core" },
    SysctlDir { parent: SYS_NET_DIR_INO, ino: SYS_NET_IPV4_DIR_INO, name: b"ipv4" },
    SysctlDir { parent: SYS_KERNEL_DIR_INO, ino: SYS_KERNEL_RANDOM_DIR_INO, name: b"random" },
];

/* 表顺序 = 每个目录 readdir 的顺序。默认值取 Linux 的常见值；内核并不
 * 消费它们，只用于回读（见文件头注释）。 */
const SYSCTL_NODES: &[SysctlNode] = &[
    /* /proc/sys/kernel */
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"hostname", kind: SysctlKind::Str, writable: true, default: b"", live: SysctlLive::HostName },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"domainname", kind: SysctlKind::Str, writable: true, default: b"", live: SysctlLive::DomainName },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"core_pattern", kind: SysctlKind::Str, writable: true, default: b"core\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"core_uses_pid", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    /* printk 是四个整数的 List（console_loglevel 等），发行版默认值都写它。 */
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"printk", kind: SysctlKind::List, writable: true, default: b"4\t4\t1\t7\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"panic", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"pid_max", kind: SysctlKind::Int, writable: true, default: b"4194304\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"threads-max", kind: SysctlKind::Int, writable: true, default: b"65530\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"randomize_va_space", kind: SysctlKind::Int, writable: true, default: b"2\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"kptr_restrict", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"dmesg_restrict", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"sysrq", kind: SysctlKind::Int, writable: true, default: b"176\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"perf_event_paranoid", kind: SysctlKind::Int, writable: true, default: b"2\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"unprivileged_userns_clone", kind: SysctlKind::Int, writable: true, default: b"1\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"unprivileged_bpf_disabled", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"shmmax", kind: SysctlKind::Int, writable: true, default: b"18446744073692774399\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"shmall", kind: SysctlKind::Int, writable: true, default: b"18446744073692774399\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"shmmni", kind: SysctlKind::Int, writable: true, default: b"4096\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"msgmax", kind: SysctlKind::Int, writable: true, default: b"8192\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"msgmnb", kind: SysctlKind::Int, writable: true, default: b"16384\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"msgmni", kind: SysctlKind::Int, writable: true, default: b"32000\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"sem", kind: SysctlKind::List, writable: true, default: b"32000 1024000000 500 32000\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"ngroups_max", kind: SysctlKind::Int, writable: false, default: b"65536\n", live: SysctlLive::None },
    /* M36：systemd 依赖的三个 kernel 节点。
     * - boot_id：systemd/journald 的启动 ID（只读，首次读生成后稳定）。
     * - modprobe：libkmod/udev 查 modprobe 路径（可写，内核不消费）。
     * - random/uuid：每次读新 UUID（systemd 生成 machine-id 的兜底来源之一）。 */
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"modprobe", kind: SysctlKind::Str, writable: true, default: b"/sbin/modprobe\n", live: SysctlLive::None },
    /* M36：systemd 启动早期会读的只读 kernel 节点（缺失时 open 返回 -ENOENT，
     * systemd 只能回退或打警告）。 */
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"osrelease", kind: SysctlKind::Str, writable: false, default: b"7.2.0-wenkernel\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"version", kind: SysctlKind::Str, writable: false, default: b"#1 SMP\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"printk_devkmsg", kind: SysctlKind::Str, writable: true, default: b"ratelimit\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_DIR_INO, name: b"cap_last_cap", kind: SysctlKind::Int, writable: false, default: b"40\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_KERNEL_RANDOM_DIR_INO, name: b"boot_id", kind: SysctlKind::Str, writable: false, default: b"", live: SysctlLive::BootId },
    SysctlNode { parent: SYS_KERNEL_RANDOM_DIR_INO, name: b"uuid", kind: SysctlKind::Str, writable: false, default: b"", live: SysctlLive::RandomUuid },
    SysctlNode { parent: SYS_KERNEL_RANDOM_DIR_INO, name: b"entropy_avail", kind: SysctlKind::Int, writable: false, default: b"256\n", live: SysctlLive::None },
    /* /proc/sys/vm */
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"max_map_count", kind: SysctlKind::Int, writable: true, default: b"65530\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"overcommit_memory", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"overcommit_ratio", kind: SysctlKind::Int, writable: true, default: b"50\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"overcommit_kbytes", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"swappiness", kind: SysctlKind::Int, writable: true, default: b"60\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"min_free_kbytes", kind: SysctlKind::Int, writable: true, default: b"4096\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"dirty_ratio", kind: SysctlKind::Int, writable: true, default: b"20\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"dirty_background_ratio", kind: SysctlKind::Int, writable: true, default: b"10\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"dirty_expire_centisecs", kind: SysctlKind::Int, writable: true, default: b"3000\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"dirty_writeback_centisecs", kind: SysctlKind::Int, writable: true, default: b"500\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"vfs_cache_pressure", kind: SysctlKind::Int, writable: true, default: b"100\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"oom_kill_allocating_task", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_VM_DIR_INO, name: b"panic_on_oom", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    /* /proc/sys/fs */
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"file-max", kind: SysctlKind::Int, writable: true, default: b"9223372036854775807\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"nr_open", kind: SysctlKind::Int, writable: true, default: b"1048576\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"aio-max-nr", kind: SysctlKind::Int, writable: true, default: b"65536\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"pipe-max-size", kind: SysctlKind::Int, writable: true, default: b"1048576\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"suid_dumpable", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"protected_hardlinks", kind: SysctlKind::Int, writable: true, default: b"1\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"protected_symlinks", kind: SysctlKind::Int, writable: true, default: b"1\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"protected_fifos", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_DIR_INO, name: b"protected_regular", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    /* /proc/sys/fs/inotify */
    SysctlNode { parent: SYS_FS_INOTIFY_DIR_INO, name: b"max_user_watches", kind: SysctlKind::Int, writable: true, default: b"1048576\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_INOTIFY_DIR_INO, name: b"max_user_instances", kind: SysctlKind::Int, writable: true, default: b"128\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_FS_INOTIFY_DIR_INO, name: b"max_queued_events", kind: SysctlKind::Int, writable: true, default: b"16384\n", live: SysctlLive::None },
    /* /proc/sys/net/core */
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"somaxconn", kind: SysctlKind::Int, writable: true, default: b"4096\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"netdev_max_backlog", kind: SysctlKind::Int, writable: true, default: b"1000\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"rmem_default", kind: SysctlKind::Int, writable: true, default: b"212992\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"rmem_max", kind: SysctlKind::Int, writable: true, default: b"212992\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"wmem_default", kind: SysctlKind::Int, writable: true, default: b"212992\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"wmem_max", kind: SysctlKind::Int, writable: true, default: b"212992\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"dev_weight", kind: SysctlKind::Int, writable: true, default: b"64\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_CORE_DIR_INO, name: b"optmem_max", kind: SysctlKind::Int, writable: true, default: b"20480\n", live: SysctlLive::None },
    /* /proc/sys/net/ipv4 */
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"ip_forward", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"ip_local_port_range", kind: SysctlKind::List, writable: true, default: b"32768 60999\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"tcp_syncookies", kind: SysctlKind::Int, writable: true, default: b"1\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"icmp_echo_ignore_all", kind: SysctlKind::Int, writable: true, default: b"0\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"tcp_fin_timeout", kind: SysctlKind::Int, writable: true, default: b"60\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"tcp_tw_reuse", kind: SysctlKind::Int, writable: true, default: b"2\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"ip_default_ttl", kind: SysctlKind::Int, writable: true, default: b"64\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"tcp_rmem", kind: SysctlKind::List, writable: true, default: b"4096 131072 6291456\n", live: SysctlLive::None },
    SysctlNode { parent: SYS_NET_IPV4_DIR_INO, name: b"tcp_wmem", kind: SysctlKind::List, writable: true, default: b"4096 16384 4194304\n", live: SysctlLive::None },
];

const SYSCTL_NODE_COUNT: usize = SYSCTL_NODES.len();
const SYSCTL_VAL_MAX: usize = 128;

/// 写入后的规范文本；len == 0 表示「从未写过」，回读默认值。
#[derive(Clone, Copy)]
struct SysctlVal {
    len: u8,
    buf: [u8; SYSCTL_VAL_MAX],
}

const SYSCTL_VAL_EMPTY: SysctlVal = SysctlVal { len: 0, buf: [0u8; SYSCTL_VAL_MAX] };

static SYSCTL_STATE: spin::Mutex<[SysctlVal; SYSCTL_NODE_COUNT]> =
    spin::Mutex::new([SYSCTL_VAL_EMPTY; SYSCTL_NODE_COUNT]);

fn sysctl_is_dir(ino: u64) -> bool {
    SYSCTL_DIRS.iter().any(|d| d.ino == ino)
}

fn sysctl_node_index(ino: u64) -> Option<usize> {
    if ino < SYSCTL_FILE_INO_BASE {
        return None;
    }
    let i = (ino - SYSCTL_FILE_INO_BASE) as usize;
    if i < SYSCTL_NODE_COUNT {
        Some(i)
    } else {
        None
    }
}

/// 在 sysctl 目录 dir_ino 下按名字找子项（先目录后文件）。
fn sysctl_child(dir_ino: u64, want: &[u8]) -> Option<(u64, u32)> {
    for d in SYSCTL_DIRS {
        if d.parent == dir_ino && d.name == want {
            return Some((d.ino, NODE_DIR));
        }
    }
    for (i, n) in SYSCTL_NODES.iter().enumerate() {
        if n.parent == dir_ino && n.name == want {
            return Some((SYSCTL_FILE_INO_BASE + i as u64, NODE_FILE));
        }
    }
    None
}

/// 列 sysctl 目录的第 index 个子项（目录在前、文件在后，同 lookup 顺序）。
unsafe fn sysctl_readdir(
    dir_ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let mut i = index;
    for d in SYSCTL_DIRS {
        if d.parent == dir_ino {
            if i == 0 {
                return put_dirent(name_out, d.name, out_ino, out_type, d.ino, NODE_DIR);
            }
            i -= 1;
        }
    }
    for (k, n) in SYSCTL_NODES.iter().enumerate() {
        if n.parent == dir_ino {
            if i == 0 {
                return put_dirent(
                    name_out,
                    n.name,
                    out_ino,
                    out_type,
                    SYSCTL_FILE_INO_BASE + k as u64,
                    NODE_FILE,
                );
            }
            i -= 1;
        }
    }
    1
}

fn parse_u64_dec(t: &[u8]) -> Option<u64> {
    if t.is_empty() || t.len() > 20 {
        return None;
    }
    let mut v: u64 = 0;
    for &b in t {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(v)
}

fn push_u64_dec(out: &mut Vec<u8>, mut v: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    }
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    for i in (0..n).rev() {
        out.push(tmp[i]);
    }
}

/// 校验并规范化写入值；成功返回带结尾 '\n' 的规范文本。
fn sysctl_normalize(kind: SysctlKind, text: &[u8]) -> Result<Vec<u8>, i64> {
    /* Linux 的 proc_dostring/proc_dointvec 都接受行尾空白；先剥掉。 */
    let mut t = text;
    while let Some(&last) = t.last() {
        if last == b'\n' || last == b'\r' || last == b' ' || last == b'\t' {
            t = &t[..t.len() - 1];
        } else {
            break;
        }
    }
    match kind {
        SysctlKind::Str => {
            if t.is_empty() || t.len() >= SYSCTL_VAL_MAX || t.contains(&0) {
                return Err(-22);
            }
            let mut out = Vec::with_capacity(t.len() + 1);
            out.extend_from_slice(t);
            out.push(b'\n');
            Ok(out)
        }
        SysctlKind::Int => {
            let v = parse_u64_dec(t).ok_or(-22i64)?;
            let mut out = Vec::with_capacity(21);
            push_u64_dec(&mut out, v);
            out.push(b'\n');
            Ok(out)
        }
        SysctlKind::List => {
            let mut out = Vec::new();
            let mut count = 0usize;
            for part in t.split(|&b| b == b' ' || b == b'\t' || b == b'\n') {
                if part.is_empty() {
                    continue;
                }
                let v = parse_u64_dec(part).ok_or(-22i64)?;
                if count > 0 {
                    out.push(b'\t');
                }
                push_u64_dec(&mut out, v);
                count += 1;
                if count > 8 {
                    return Err(-22);
                }
            }
            if count == 0 {
                return Err(-22);
            }
            out.push(b'\n');
            Ok(out)
        }
    }
}

/// 节点的当前文本。live 节点取内核真值；其余取已写入值，未写过取默认值。
/// M36：启动 ID 缓存（全零 = 尚未生成）。
static BOOT_ID: spin::Mutex<[u8; 16]> = spin::Mutex::new([0u8; 16]);

fn uuid_hex(out: &mut Vec<u8>, b: &[u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &v) in b.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out.push(b'-');
        }
        out.push(HEX[(v >> 4) as usize]);
        out.push(HEX[(v & 0xF) as usize]);
    }
    out.push(b'\n');
}

fn random_uuid_text() -> Vec<u8> {
    let mut b = [0u8; 16];
    crate::rand::fill(&mut b);
    /* RFC 4122 v4：版本位 4、变体位 10。 */
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let mut out = Vec::with_capacity(37);
    uuid_hex(&mut out, &b);
    out
}

fn boot_id_text() -> Vec<u8> {
    let mut id = BOOT_ID.lock();
    if id.iter().all(|&b| b == 0) {
        crate::rand::fill(&mut id[..]);
        id[6] = (id[6] & 0x0F) | 0x40;
        id[8] = (id[8] & 0x3F) | 0x80;
    }
    let mut out = Vec::with_capacity(37);
    uuid_hex(&mut out, &id);
    out
}

fn sysctl_text(idx: usize) -> Vec<u8> {
    let node = &SYSCTL_NODES[idx];
    match node.live {
        SysctlLive::HostName | SysctlLive::DomainName => {
            let field = if node.live == SysctlLive::DomainName { 1 } else { 0 };
            let mut buf = [0u8; 65];
            let n = unsafe { wenkernel_ns_uname_field(field, buf.as_mut_ptr(), 64) };
            if n < 0 {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(n as usize + 1);
            out.extend_from_slice(&buf[..n as usize]);
            out.push(b'\n');
            out
        }
        SysctlLive::BootId => boot_id_text(),
        SysctlLive::RandomUuid => random_uuid_text(),
        SysctlLive::None => {
            /* 先把值拷出来再分配，避免持锁做堆分配。 */
            let v = {
                let st = SYSCTL_STATE.lock();
                st[idx]
            };
            if v.len == 0 {
                node.default.to_vec()
            } else {
                v.buf[..v.len as usize].to_vec()
            }
        }
    }
}

/// 写一个 sysctl 节点。成功返回 Linux 语义的「写入字节数」（原始 len）。
fn sysctl_store(idx: usize, text: &[u8]) -> i64 {
    let node = &SYSCTL_NODES[idx];
    if !node.writable {
        return -30; // EROFS
    }
    let value = match sysctl_normalize(node.kind, text) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match node.live {
        SysctlLive::HostName | SysctlLive::DomainName => {
            let n = (value.len() - 1) as u64; /* 去掉规范化的行尾 '\n' */
            let rc = unsafe {
                if node.live == SysctlLive::HostName {
                    wenkernel_ns_sethostname(value.as_ptr(), n)
                } else {
                    wenkernel_ns_setdomainname(value.as_ptr(), n)
                }
            };
            if rc < 0 {
                return rc;
            }
        }
        SysctlLive::None => {
            let mut st = SYSCTL_STATE.lock();
            st[idx].len = value.len() as u8;
            st[idx].buf[..value.len()].copy_from_slice(&value);
        }
        /* 只读 live 节点在 writable 检查处已经返回 -EROFS。 */
        SysctlLive::BootId | SysctlLive::RandomUuid => return -30,
    }
    text.len() as i64
}

/// M19：/proc/sys/kernel/acct 的内容（三个整数，Linux 默认 "4 2 30"）。
fn acct_params() -> Vec<u8> {
    let mut h: i32 = 0;
    let mut l: i32 = 0;
    let mut f: i32 = 0;
    unsafe {
        let _ = wenkernel_acct_get_params(&mut h, &mut l, &mut f);
    }
    let mut s = String::new();
    let _ = write!(s, "{} {} {}\n", h, l, f);
    s.into_bytes()
}

fn file_index(ino: u64) -> Option<usize> {
    if ino < FIRST_FILE {
        return None;
    }
    let i = (ino - FIRST_FILE) as usize;
    if i < FILES.len() {
        Some(i)
    } else {
        None
    }
}

unsafe fn proc_task_counts() -> (u32, u32, u32) {
    /* (total, running, blocked) 基于真实任务表快照。 */
    let mut total = 0u32;
    let mut running = 0u32;
    let mut blocked = 0u32;
    let mut i = 0u32;
    loop {
        let g = wenkernel_proc_pid_at(i);
        if g <= 0 {
            break;
        }
        let mut st: u8 = 0;
        if wenkernel_proc_task_state(g as u32, &mut st) == 0 {
            total += 1;
            match st as char {
                'R' => running += 1,
                'D' | 'S' => blocked += 1,
                _ => {}
            }
        }
        i += 1;
        if i > 4096 {
            break;
        }
    }
    if total == 0 {
        total = 1;
        running = 1;
    }
    (total, running, blocked)
}

/// 生成指定文件的当前内容。
fn content(ino: u64) -> Option<Vec<u8>> {
    let i = file_index(ino)?;
    let mut s = String::new();
    match FILES[i] {
        b"version" => {
            let _ = s.push_str("Linux version 7.2.0-wenkernel (wenkernel@wenkernel) (gcc) #1 SMP PREEMPT_DYNAMIC WenKernel 1.0.0 x86_64\n");
        }
        b"cmdline" => {
            let p = unsafe { wenkernel_kernel_cmdline() };
            if !p.is_null() {
                let mut i = 0usize;
                while i < 1023 {
                    let c = unsafe { *p.add(i) };
                    if c == 0 {
                        break;
                    }
                    s.push(c as char);
                    i += 1;
                }
            }
            let _ = s.push('\n');
        }
        b"uptime" => {
            let hz = unsafe { wenkernel_timer_frequency() };
            let t = unsafe { wenkernel_uptime_ticks() };
            let (secs, frac) = if hz == 0 { (t, 0) } else { (t / hz, (t % hz) * 100 / hz) };
            let _ = write!(s, "{}.{:02} {}.{:02}\n", secs, frac, secs, frac);
        }
        b"meminfo" => {
            let total = unsafe { wenkernel_pmm_total_bytes() } / 1024;
            let free = unsafe { wenkernel_pmm_free_bytes() } / 1024;
            /* M16.1：页缓存与 KSM 的计数（Linux 同名字段，单位 kB / 页）。 */
            let mut pages = 0u64;
            let mut dirty = 0u64;
            let mut hits = 0u64;
            let mut misses = 0u64;
            let mut written = 0u64;
            let mut evicted = 0u64;
            unsafe {
                let _ = wenkernel_pagecache_stats(
                    &mut pages,
                    &mut dirty,
                    &mut hits,
                    &mut misses,
                    &mut written,
                    &mut evicted,
                );
            }
            let mut ksm_scanned = 0u64;
            let mut ksm_merged = 0u64;
            let mut ksm_sharing = 0u64;
            let mut ksm_saved = 0u64;
            unsafe {
                wenkernel_ksm_stats(
                    &mut ksm_scanned,
                    &mut ksm_merged,
                    &mut ksm_sharing,
                    &mut ksm_saved,
                );
            }
            /* M17：2 MiB 透明大页当前覆盖的字节数（Linux 的 AnonHugePages）。 */
            let mut huge_pages = 0u64;
            let mut huge_bytes = 0u64;
            let mut huge_collapsed = 0u64;
            let mut huge_skipped = 0u64;
            unsafe {
                wenkernel_huge_stats(
                    &mut huge_pages,
                    &mut huge_bytes,
                    &mut huge_collapsed,
                    &mut huge_skipped,
                );
            }
            let _ = (huge_pages, huge_collapsed, huge_skipped);
            let cached = pages * 4;
            let available = free.saturating_add(cached);
            let _ = write!(
                s,
                "MemTotal:       {:>8} kB\n\
MemFree:        {:>8} kB\n\
MemAvailable:   {:>8} kB\n\
Buffers:        {:>8} kB\n\
Cached:         {:>8} kB\n\
SwapCached:     {:>8} kB\n\
Active:         {:>8} kB\n\
Inactive:       {:>8} kB\n\
Active(anon):   {:>8} kB\n\
Inactive(anon): {:>8} kB\n\
Active(file):   {:>8} kB\n\
Inactive(file): {:>8} kB\n\
Unevictable:    {:>8} kB\n\
Mlocked:        {:>8} kB\n\
SwapTotal:      {:>8} kB\n\
SwapFree:       {:>8} kB\n\
Dirty:          {:>8} kB\n\
Writeback:      {:>8} kB\n\
AnonPages:      {:>8} kB\n\
Mapped:         {:>8} kB\n\
Shmem:          {:>8} kB\n\
KReclaimable:   {:>8} kB\n\
Slab:           {:>8} kB\n\
SReclaimable:   {:>8} kB\n\
SUnreclaim:     {:>8} kB\n\
KernelStack:    {:>8} kB\n\
PageTables:     {:>8} kB\n\
NFS_Unstable:   {:>8} kB\n\
Bounce:         {:>8} kB\n\
WritebackTmp:   {:>8} kB\n\
CommitLimit:    {:>8} kB\n\
Committed_AS:   {:>8} kB\n\
VmallocTotal:   {:>8} kB\n\
VmallocUsed:    {:>8} kB\n\
VmallocChunk:   {:>8} kB\n\
Percpu:         {:>8} kB\n\
AnonHugePages:  {:>8} kB\n\
ShmemHugePages: {:>8} kB\n\
ShmemPmdMapped: {:>8} kB\n\
HugePages_Total:{:>8}\n\
HugePages_Free: {:>8}\n\
HugePages_Rsvd: {:>8}\n\
HugePages_Surp: {:>8}\n\
Hugepagesize:   {:>8} kB\n\
Hugetlb:        {:>8} kB\n",
                total,
                free,
                available,
                0u64, // Buffers
                cached,
                0u64, // SwapCached
                0u64, // Active
                cached, // Inactive(approx)
                0u64,
                0u64,
                0u64,
                cached,
                0u64,
                0u64,
                0u64, // SwapTotal
                0u64, // SwapFree
                dirty * 4,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                available / 2,
                0u64,
                0u64, // VmallocTotal (not tracked)
                0u64,
                0u64,
                0u64,
                huge_bytes / 1024,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                2048u64,
                0u64,
            );
        }
        b"mounts" => {
            let _ = s.push_str(
                "rootfs / rootfs rw 0 0\n/dev /dev devfs rw 0 0\n/proc /proc procfs rw 0 0\n",
            );
        }
        b"cpuinfo" => {
            let mut v0 = 0u32;
            let mut v1 = 0u32;
            let mut v2 = 0u32;
            let mut family = 0u32;
            let mut model = 0u32;
            let mut stepping = 0u32;
            unsafe { wenkernel_cpuinfo_ids(&mut v0, &mut v1, &mut v2, &mut family, &mut model, &mut stepping); }
            let mut vendor = [0u8; 13];
            vendor[0..4].copy_from_slice(&v0.to_le_bytes());
            vendor[4..8].copy_from_slice(&v1.to_le_bytes());
            vendor[8..12].copy_from_slice(&v2.to_le_bytes());
            let vendor_len = vendor[..12].iter().position(|&b| b == 0).unwrap_or(12);
            let vendor_str = core::str::from_utf8(&vendor[..vendor_len]).unwrap_or("Unknown");
            let mut brand = [0u8; 64];
            let brand_len = unsafe { wenkernel_cpuinfo_brand(brand.as_mut_ptr(), brand.len() as u32) } as usize;
            let brand_str = if brand_len > 0 {
                core::str::from_utf8(&brand[..brand_len]).unwrap_or("WenKernel CPU")
            } else {
                "WenKernel CPU"
            };
            let cpu_count = unsafe { wenkernel_cpu_count() }.max(1);
            for cpu in 0..cpu_count {
                let _ = write!(
                    s,
                    "processor\t: {cpu}\n\
                     vendor_id\t: {vendor_str}\n\
                     cpu family\t: {family}\n\
                     model\t\t: {model}\n\
                     model name\t: {brand_str}\n\
                     stepping\t: {stepping}\n\
                     cpu cores\t: {cpu_count}\n\
                     siblings\t: {cpu_count}\n\
                     physical id\t: 0\n\
                     core id\t\t: {cpu}\n\
                     apicid\t\t: {cpu}\n\
                     initial apicid\t: {cpu}\n\
                     fpu\t\t: yes\n\
                     flags\t\t: fpu de tsc msr pae cx8 apic sep pge cmov clflush mmx fxsr sse sse2 syscall nx lm rep_good nopl\n\
                     address sizes\t: 48 bits physical, 48 bits virtual\n\n"
                );
            }
        }
        b"filesystems" => {
            /* Linux 的 /proc/filesystems：每行 "nodev\t<type>"（无块设备）或
             * "\t<type>"（需要块设备）。mount(8) 在没给 -t 时用它做自动探测，
             * fsck/df 一类工具也会读；缺这个文件时 `mount -t auto` 走不通，
             * 而 rcS 里的 `mount -t tmpfs` 仍能直接 mount(2)。
             * 列表必须与 syscall.rs 的 sys_mount 分支保持一致，列出本内核
             * 真正能挂的类型，别列了却挂不上。 */
            let _ = s.push_str(
                "nodev\tsysfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevpts\n\
                 nodev\tcgroup\nnodev\tcgroup2\nnodev\toverlay\nnodev\t9p\n\
                 nodev\tnfs\nnodev\tcifs\nnodev\trbd\nnodev\tfuse\n\
                 \text2\n\text3\n\text4\n\tvfat\n\tmsdos\n\tsquashfs\n\terofs\n\
                 \tbtrfs\n\tf2fs\n\txfs\n",
            );
        }
        b"loadavg" => {
            let (total, running, _blocked) = unsafe { proc_task_counts() };
            let runnable = if running == 0 { 1 } else { running };
            let load = (runnable as f32) / 1.0;
            /* 无长期采样器时使用当前可运行任务数作为瞬时 loadavg（真实任务状态）。 */
            let _ = write!(
                s,
                "{:.2} {:.2} {:.2} {}/{} 1\n",
                load.min(99.0),
                load.min(99.0),
                load.min(99.0),
                runnable,
                total
            );
        }
        b"stat" => {
            let hz = unsafe { wenkernel_timer_frequency() };
            let mut user = 0u64;
            let mut nice = 0u64;
            let mut system = 0u64;
            let mut idle = 0u64;
            let mut iowait = 0u64;
            let mut irq = 0u64;
            let mut softirq = 0u64;
            let mut steal = 0u64;
            let mut ctxt = 0u64;
            unsafe {
                wenkernel_time_cpu_stats(
                    &mut user,
                    &mut nice,
                    &mut system,
                    &mut idle,
                    &mut iowait,
                    &mut irq,
                    &mut softirq,
                    &mut steal,
                    &mut ctxt,
                );
            }
            /* 内核计数按 timer tick（hz）记录；/proc/stat 使用 USER_HZ(100)。 */
            let scale = |v: u64| -> u64 {
                if hz == 0 { v } else { v.saturating_mul(100) / hz }
            };
            let (user, nice, system, idle, iowait, irq, softirq, steal) = (
                scale(user),
                scale(nice),
                scale(system),
                scale(idle),
                scale(iowait),
                scale(irq),
                scale(softirq),
                scale(steal),
            );
            let (total_tasks, running, blocked) = unsafe { proc_task_counts() };
            let _ = write!(
                s,
                "cpu  {} {} {} {} {} {} {} {} 0 0\n",
                user, nice, system, idle, iowait, irq, softirq, steal
            );
            let cpu_count = unsafe { wenkernel_cpu_count() }.max(1);
            for cpu in 0..cpu_count {
                if cpu == 0 {
                    let _ = write!(
                        s,
                        "cpu{} {} {} {} {} {} {} {} {} 0 0\n",
                        cpu, user, nice, system, idle, iowait, irq, softirq, steal
                    );
                } else {
                    let _ = write!(s, "cpu{} 0 0 0 0 0 0 0 0 0 0\n", cpu);
                }
            }
            let _ = write!(s, "intr 0\nctxt {}\n", ctxt);
            let btime = unsafe { wenkernel_rtc_boot_epoch() };
            let btime = if btime > 0 { btime as u64 } else { 0 };
            let _ = write!(s, "btime {}\n", btime);
            let _ = write!(s, "processes {}\nprocs_running {}\nprocs_blocked {}\n", total_tasks, running, blocked);
        }
        b"modules" => {
            /* M29：Linux /proc/modules 布局：
             *   name size refcount deps state address
             * lsmod 按字段解析；rmmod 只用 name。依赖关系本内核未实现，deps 恒 "-"。 */
            for (name, size, refs, base) in crate::module::module_snapshot() {
                let _ = write!(s, "{} {} {} - Live 0x{:016x}\n", name, size, refs, base);
            }
        }
        b"locks" => {
            /* M21：Linux /proc/locks 风格行：
             *   <seq>: <kind> ADVISORY <type> <pid> <maj>:<min>:<ino> <start> <end|EOF>
             * 设备号统一 00:01（与 mountinfo/st_dev 的 1:0 对应）。 */
            let mut seq = 1u32;
            for i in 0..128u32 {
                let mut family = 0u32;
                let mut owner_kind = 0u32;
                let mut ty = 0u32;
                let mut pid = 0i32;
                let mut ino = 0u64;
                let mut start = 0u64;
                let mut end = 0u64;
                let rc = unsafe {
                    wenkernel_filelock_snapshot(
                        i,
                        &mut family,
                        &mut owner_kind,
                        &mut ty,
                        &mut pid,
                        &mut ino,
                        &mut start,
                        &mut end,
                    )
                };
                if rc == 0 {
                    break;
                }
                let kind = if family == 1 {
                    "FLOCK"
                } else if owner_kind == 1 {
                    "OFDLCK"
                } else {
                    "POSIX"
                };
                let typ = if ty == 1 { "WRITE" } else { "READ" };
                let _ = write!(
                    s,
                    "{}: {} ADVISORY {} {} 00:01:{} {} ",
                    seq,
                    kind,
                    typ,
                    pid,
                    ino,
                    start
                );
                if end == 0xFFFF_FFFF_FFFF_FFFFu64 {
                    let _ = s.push_str("EOF\n");
                } else {
                    let _ = write!(s, "{}\n", end - 1);
                }
                seq += 1;
            }
        }
        _ => return None,
    }
    Some(s.into_bytes())
}

/// M10.3：/proc/self/exe 的目标（当前任务 exe 路径，不含结尾 0）。
/// 内核线程与尚未 execve 的任务为空，此时 readlink 返回 0 字节。
unsafe fn exe_bytes() -> Vec<u8> {
    let p = wenkernel_task_exe();
    if p.is_null() {
        return Vec::new();
    }
    let mut n = 0usize;
    while n < 255 && *p.add(n) != 0 {
        n += 1;
    }
    core::slice::from_raw_parts(p, n).to_vec()
}

/// M10.7：fd 是否在当前任务 fd 表中打开（向 VFS 桥实时核实）。
unsafe fn fd_open(fd: u64) -> bool {
    if fd >= PROC_FD_MAX {
        return false;
    }
    let mut buf = [0u8; 300];
    wenkernel_vfs_fd_link(fd as i64, buf.as_mut_ptr(), buf.len() as u64) > 0
}

/// M10.7：/proc/self/fd/<n> 的目标（fd 未打开返回 None）。
/// 桥返回含结尾 0 的长度，这里剥掉结尾 0，与 exe_bytes 一致。
unsafe fn fd_link_bytes(fd: u64) -> Option<Vec<u8>> {
    if fd >= PROC_FD_MAX {
        return None;
    }
    let mut buf = [0u8; 300];
    let rc = wenkernel_vfs_fd_link(fd as i64, buf.as_mut_ptr(), buf.len() as u64);
    if rc <= 0 {
        return None;
    }
    let n = rc as usize - 1;
    Some(core::slice::from_raw_parts(buf.as_ptr(), n).to_vec())
}

/// M12：局部 pid → 内核全局 pid（默认 PID 命名空间下就是恒等映射）。
/// 转换失败时回退原值，让身份命名空间的老路径完全不变。
unsafe fn global_pid(local: u64) -> u64 {
    if local == 0 {
        return 0;
    }
    let g = wenkernel_ns_pid_global(local);
    if g <= 0 {
        local
    } else {
        g as u64
    }
}

/// M12：全局 pid → 当前 PID 命名空间里的局部 pid（不可见返回 0）。
unsafe fn local_pid(global: u64) -> u64 {
    if global == 0 {
        return 0;
    }
    let l = wenkernel_ns_pid_local(global);
    if l <= 0 {
        0
    } else {
        l as u64
    }
}

/// M12：当前任务自己的全局 pid（供 /proc/self/ns 取魔链文本）。
unsafe fn self_global_pid() -> u64 {
    let l = wenkernel_ns_self_pid();
    if l == 0 {
        return 0;
    }
    let g = wenkernel_ns_pid_global(l);
    if g <= 0 { l } else { g as u64 }
}

/// M12：/proc/<pid>/ns/<kind> 的魔链内容（"kind:[id]"，不含结尾 0）。
unsafe fn ns_link_bytes(global: u64, kind: usize) -> Vec<u8> {
    if kind >= NS_KINDS.len() {
        return Vec::new();
    }
    let mut buf = [0u8; 64];
    let rc = wenkernel_ns_link_text(global, kind as i32, buf.as_mut_ptr(), buf.len() as u64);
    if rc <= 0 {
        return Vec::new();
    }
    buf[..rc as usize].to_vec()
}

/// M12：/proc/<pid>/cgroup 的内容（v2 的 "0::/path" 与各 v1 层级）。
unsafe fn pid_cgroup(global: u64) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let rc = wenkernel_cgroup_proc_text_pid(global as u32, buf.as_mut_ptr(), buf.len() as u64);
    if rc <= 0 {
        return Vec::new();
    }
    buf[..rc as usize].to_vec()
}

/// M10.12：pid 是否存活（pid 为调用方命名空间里的局部号）。
unsafe fn pid_alive(pid: u64) -> bool {
    if pid == 0 || pid > PID_MAX {
        return false;
    }
    let g = global_pid(pid);
    if g == 0 {
        return false;
    }
    let count = wenkernel_proc_pid_count();
    for i in 0..count {
        if wenkernel_proc_pid_at(i) == g as i64 {
            return true;
        }
    }
    false
}

/// M12：inode 落在某个 pid 的 ns 魔链区时拆出 (pid, kind 序号)。
fn pid_ns_ino_split(ino: u64) -> Option<(u64, usize)> {
    /* M36：ns 段固定占 [PID_NS_BASE, PID_FDINFO_BASE)；不加上了界会把
     * fdinfo inode 误拆成 (巨型 pid, kind)，pid_alive 失败后整个节点 ENOENT。 */
    if ino < PID_NS_BASE || ino >= PID_FDINFO_BASE {
        return None;
    }
    let off = ino - PID_NS_BASE;
    let pid = off / PID_NS_STRIDE;
    let kind = (off % PID_NS_STRIDE) as usize;
    if pid > PID_MAX || kind >= NS_KINDS.len() {
        return None;
    }
    Some((pid, kind))
}

/// M12：/proc/<pid>/ns/<kind> 的 inode 编码。
fn pid_ns_ino(pid: u64, kind: usize) -> u64 {
    PID_NS_BASE + pid * PID_NS_STRIDE + kind as u64
}

/// M10.12：inode 落在 <pid> 子树时拆出 (pid, 子节点偏移 0..11)。
fn pid_ino_split(ino: u64) -> Option<(u64, u64)> {
    if ino >= PID_CHILD_BASE {
        let off = ino - PID_CHILD_BASE;
        let pid = off / PID_STRIDE;
        if pid > PID_MAX {
            return None;
        }
        return Some((pid, off % PID_STRIDE));
    }
    if ino >= PID_DIR_BASE {
        let pid = ino - PID_DIR_BASE;
        if pid > PID_MAX {
            return None;
        }
        return Some((pid, 0));
    }
    None
}

/// M12：/proc/<pid> 目录本体的 inode。
fn pid_dir_ino(pid: u64) -> u64 {
    PID_DIR_BASE + pid
}

/// M10.18：pid 目录子节点的 (inode, NODE 类型)；sub=0 是目录本体。
fn pid_child(pid: u64, sub: u64) -> (u64, u32) {
    let base = PID_CHILD_BASE + pid * PID_STRIDE;
    for &(_, off, typ) in PID_CHILDREN {
        if off == sub {
            return (base + off, typ);
        }
    }
    (base, NODE_DIR)
}

/// M10.18：`/proc/<pid>/fd/<n>` 的 inode 编码（pid 与 fd 双拆）。
fn pid_fd_ino(pid: u64, fd: u64) -> u64 {
    PID_FD_BASE + pid * PID_FD_STRIDE + fd
}

/// M10.18：inode 落在某个 pid 的 fd 链接区时拆出 (pid, fd)。
fn pid_fd_ino_split(ino: u64) -> Option<(u64, u64)> {
    /* M36：fd 段占 [PID_FD_BASE, PID_NS_BASE)，否则 fdinfo/ns 段被误拆。 */
    if ino < PID_FD_BASE || ino >= PID_NS_BASE {
        return None;
    }
    let off = ino - PID_FD_BASE;
    let pid = off / PID_FD_STRIDE;
    let fd = off % PID_FD_STRIDE;
    if pid > PID_MAX || fd >= PROC_FD_MAX {
        return None;
    }
    Some((pid, fd))
}

fn pid_fdinfo_ino(pid: u64, fd: u64) -> u64 {
    PID_FDINFO_BASE + pid * PID_FDINFO_STRIDE + fd
}

fn pid_fdinfo_ino_split(ino: u64) -> Option<(u64, u64)> {
    /* M36：fdinfo 段在 PID_FDINFO_BASE 之上，只认 4 GiB 宽的合法窗口，
     * 防止更高区间（未来扩展）被误判。 */
    if ino < PID_FDINFO_BASE || ino >= PID_FDINFO_BASE + (1u64 << 32) {
        return None;
    }
    let off = ino - PID_FDINFO_BASE;
    let pid = off / PID_FDINFO_STRIDE;
    let fd = off % PID_FDINFO_STRIDE;
    if pid > PID_MAX || fd >= PROC_FD_MAX {
        return None;
    }
    Some((pid, fd))
}

/// M36：/proc/<pid>/fdinfo/<fd> 文本（fd 未打开返回 None）。
unsafe fn pid_fdinfo_bytes(pid: u64, fd: u64) -> Option<Vec<u8>> {
    if fd >= PROC_FD_MAX {
        return None;
    }
    let mut buf = [0u8; 256];
    let rc = wenkernel_proc_task_fdinfo(
        global_pid(pid) as u32,
        fd as i64,
        buf.as_mut_ptr(),
        buf.len() as u32,
    );
    if rc <= 0 {
        return None;
    }
    Some(buf[..rc as usize].to_vec())
}

/// M10.12：pid 的 exe 路径（不含结尾 0；未 execve 的任务为空）。
unsafe fn pid_exe_bytes(pid: u64) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let rc = wenkernel_proc_task_exe(global_pid(pid) as u32, buf.as_mut_ptr(), buf.len() as u32);
    if rc <= 0 {
        return Vec::new();
    }
    let n = (rc - 1) as usize;
    buf[..n].to_vec()
}

/// M10.18：/proc/<pid>/status（Linux 常见行子集：Name/State/Tgid/Pid/PPid/
/// PGid/Sid/Uid/Gid/Threads/VmSize/VmRSS）。内存与线程数为常量近似，
/// 记偏差；PGid/Sid 自 M10.33 起为真实值。
unsafe fn pid_status(pid: u64) -> Vec<u8> {
    let g = global_pid(pid) as u32;
    let mut ppid: i64 = 0;
    let mut ticks: i64 = 0;
    let mut name = [0u8; 16];
    let rc = wenkernel_proc_task_stat(
        g,
        &mut ppid,
        &mut ticks,
        name.as_mut_ptr(),
        name.len() as u32,
    );
    let mut s = String::new();
    if rc == 0 {
        let nl = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        let nm = core::str::from_utf8(&name[..nl]).unwrap_or("?");
        let mut st = b'?';
        let _ = wenkernel_proc_task_state(g, &mut st);
        let mut uid = 0u32;
        let mut gid = 0u32;
        let mut euid = 0u32;
        let mut egid = 0u32;
        let _ = wenkernel_proc_task_ids(
            g,
            &mut uid,
            &mut gid,
            &mut euid,
            &mut egid,
        );
        let _ = write!(s, "Name:\t{}\n", nm);
        let _ = write!(s, "State:\t{}\n", st as char);
        let _ = write!(s, "Tgid:\t{}\n", pid);
        let _ = write!(s, "Pid:\t{}\n", pid);
        let _ = write!(s, "PPid:\t{}\n", local_pid(ppid.max(0) as u64));
        let mut pgid: i64 = 0;
        let mut sid: i64 = 0;
        let _ = wenkernel_proc_task_pgrp_sid(g, &mut pgid, &mut sid);
        let _ = write!(s, "PGid:\t{}\n", local_pid(pgid.max(0) as u64));
        let _ = write!(s, "Sid:\t{}\n", local_pid(sid.max(0) as u64));
        /* M13：fsuid/fsgid 与五组能力集都是真实值（Linux 的 Uid 第四列即
         * fsuid）；saved set 本内核恒等于 effective，故第 3 列与第 2 列相同。 */
        let mut fsuid = 0u32;
        let mut fsgid = 0u32;
        let mut caps = [0u64; 5];
        let mut nnp: i32 = 0;
        let mut task_umask: u32 = 0o022;
        let creds_ok = unsafe {
            wenkernel_sec_proc_task_creds(
                g,
                &mut fsuid,
                &mut fsgid,
                caps.as_mut_ptr(),
                &mut nnp,
                &mut task_umask,
            )
        } == 0;
        if !creds_ok {
            fsuid = euid;
            fsgid = egid;
        }
        let _ = write!(s, "Uid:\t{} {} {} {}\n", uid, euid, euid, fsuid);
        let _ = write!(s, "Gid:\t{} {} {} {}\n", gid, egid, egid, fsgid);
        let _ = write!(s, "FDSize:\t{}\n", PROC_FD_MAX);
        /* 线程数按线程组枚举实数（上限 64 与调度器槽位数一致）。 */
        let mut nthreads: u32 = 0;
        loop {
            let mut tid_raw: i64 = 0;
            let rc = unsafe { wenkernel_proc_task_thread_nth(g, nthreads, &mut tid_raw) };
            if rc != 0 || nthreads >= 64 {
                break;
            }
            nthreads += 1;
        }
        let _ = write!(s, "Threads:\t{}\n", if nthreads == 0 { 1 } else { nthreads });
        /* VmSize/VmRSS 由 statm 的页数换算（statm 的 resident 目前等于 size，
         * 内核没有独立的 RSS 记账，偏差已记入文档）。 */
        let mut m_size = 0u64;
        let mut m_res = 0u64;
        let mut m_shared = 0u64;
        let mut m_text = 0u64;
        let mut m_lib = 0u64;
        let mut m_data = 0u64;
        let mut m_dt = 0u64;
        if unsafe {
            wenkernel_proc_task_statm(
                g,
                &mut m_size,
                &mut m_res,
                &mut m_shared,
                &mut m_text,
                &mut m_lib,
                &mut m_data,
                &mut m_dt,
            )
        } == 0
        {
            let _ = write!(s, "VmSize:\t{:8} kB\n", m_size.saturating_mul(4));
            let _ = write!(s, "VmRSS:\t{:8} kB\n", m_res.saturating_mul(4));
            let _ = write!(s, "VmData:\t{:8} kB\n", m_data.saturating_mul(4));
        }
        /* 能力集顺序与 CapSet 一致：Inh/Prm/Eff/Bnd/Amb。 */
        let _ = write!(s, "CapInh:\t{:016x}\n", caps[2]);
        let _ = write!(s, "CapPrm:\t{:016x}\n", caps[1]);
        let _ = write!(s, "CapEff:\t{:016x}\n", caps[0]);
        let _ = write!(s, "CapBnd:\t{:016x}\n", caps[3]);
        let _ = write!(s, "CapAmb:\t{:016x}\n", caps[4]);
        let _ = write!(s, "NoNewPrivs:\t{}\n", nnp);
        /* M13：Seccomp 反映该 pid 自己的过滤器，不是读取者的。 */
        let mode = unsafe { wenkernel_sec_proc_seccomp_mode(g as u32) };
        let mode = if mode < 0 { 0 } else { mode };
        let _ = write!(s, "Seccomp:\t{}\n", mode);
        let _ = write!(s, "Seccomp_filters:\t{}\n", if mode == 2 { 1 } else { 0 });
        let _ = write!(s, "Umask:\t{:04o}\n", task_umask & 0o777);
    } else {
        let _ = write!(s, "Name:\t?\nPid:\t{}\n", pid);
    }
    s.into_bytes()
}

/// M10.18：/proc/<pid>/stat 的 52 字段文本。ps/top 只依赖这个文件的字段
/// 位置，因此按 Linux 顺序填满；无真实数据的字段一律 0（偏差已记入文档）。
/// 字段 1=pid、2=(comm)、3=state、4=ppid、5=pgrp、6=session（M10.33 起
/// 真实值），其余为 0，仅 14/15（utime/stime，按 cpu_ticks 均分）、
/// 18（priority=20）、20（num_threads=1）、38（exit_signal=17）给非零默认值。
unsafe fn pid_stat_text(pid: u64) -> Vec<u8> {
    let g = global_pid(pid) as u32;
    let mut ppid: i64 = 0;
    let mut ticks: i64 = 0;
    let mut name = [0u8; 16];
    let rc = wenkernel_proc_task_stat(
        g,
        &mut ppid,
        &mut ticks,
        name.as_mut_ptr(),
        name.len() as u32,
    );
    if rc != 0 {
        return Vec::new();
    }
    let nl = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    let nm = core::str::from_utf8(&name[..nl]).unwrap_or("?");
    let mut st = b'?';
    let _ = wenkernel_proc_task_state(g, &mut st);
    let total = if ticks > 0 { ticks as u64 } else { 0 };
    let mut f = [0i64; 52];
    f[0] = pid as i64;
    f[2] = st as i64; /* 占位，下面按字符单独输出 */
    f[3] = local_pid(ppid.max(0) as u64) as i64;
    let mut pgid: i64 = 0;
    let mut sid: i64 = 0;
    let _ = wenkernel_proc_task_pgrp_sid(g, &mut pgid, &mut sid);
    f[4] = local_pid(pgid.max(0) as u64) as i64; /* pgrp：M10.33 起为真实值 */
    f[5] = local_pid(sid.max(0) as u64) as i64;  /* session：M10.33 起为真实值 */
    f[13] = (total / 2) as i64;
    f[14] = (total - total / 2) as i64;
    f[17] = 20; /* priority */
    f[19] = 1;  /* num_threads */
    f[37] = 17; /* exit_signal = SIGCHLD */
    let mut s = String::new();
    let _ = write!(s, "{} ({}) {}", pid, nm, st as char);
    for v in f.iter().skip(3) {
        let _ = write!(s, " {}", v);
    }
    s.push('\n');
    s.into_bytes()
}

/// M10.18：/proc/<pid>/comm（任务名 + '\n'，Linux TASK_COMM_LEN=16 截断）。
unsafe fn pid_comm(pid: u64) -> Vec<u8> {
    let mut ppid: i64 = 0;
    let mut ticks: i64 = 0;
    let mut name = [0u8; 16];
    let rc = wenkernel_proc_task_stat(
        global_pid(pid) as u32,
        &mut ppid,
        &mut ticks,
        name.as_mut_ptr(),
        name.len() as u32,
    );
    let mut v = Vec::new();
    if rc == 0 {
        let nl = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        v.extend_from_slice(&name[..nl]);
    }
    v.push(b'\n');
    v
}

/// M10.18：/proc/<pid>/cwd 的链接目标（Task.cwd，空则 "/"）。
unsafe fn pid_cwd_bytes(pid: u64) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let rc = wenkernel_proc_task_cwd(global_pid(pid) as u32, buf.as_mut_ptr(), buf.len() as u32);
    if rc < 0 {
        return Vec::new();
    }
    buf[..rc as usize].to_vec()
}

/// M28：/proc/<pid>/root 的链接目标（chroot 后的进程根，默认 "/"）。
unsafe fn pid_root_bytes(pid: u64) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let rc = wenkernel_proc_task_root(global_pid(pid) as u32, buf.as_mut_ptr(), buf.len() as u32);
    if rc < 0 {
        return Vec::new();
    }
    buf[..rc as usize].to_vec()
}

/// M28：/proc/<pid>/uid_map、gid_map（kind 0/1）。
unsafe fn pid_user_map(pid: u64, kind: i32) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let rc = wenkernel_ns_user_map_text(
        global_pid(pid) as u32,
        kind,
        buf.as_mut_ptr(),
        buf.len() as u64,
    );
    if rc <= 0 {
        Vec::new()
    } else {
        buf[..rc as usize].to_vec()
    }
}

/// M28：/proc/<pid>/setgroups（"allow" 或 "deny"）。
unsafe fn pid_setgroups(pid: u64) -> Vec<u8> {
    let mut buf = [0u8; 16];
    let rc = wenkernel_ns_user_setgroups_text(global_pid(pid) as u32, buf.as_mut_ptr(), buf.len() as u64);
    if rc <= 0 {
        Vec::new()
    } else {
        buf[..rc as usize].to_vec()
    }
}

/// M36：/proc/<pid>/oom_score_adj（十进制 + 换行；任务不存在返回空）。
unsafe fn pid_oom_score_adj(pid: u64) -> Vec<u8> {
    let g = if pid == wenkernel_ns_self_pid() {
        0
    } else {
        global_pid(pid)
    };
    let v = wenkernel_task_oom_score_adj_get(g as i64);
    if v < -1000 || v > 1000 {
        return Vec::new();
    }
    let mut out = Vec::new();
    if v < 0 {
        out.push(b'-');
        push_u64_dec(&mut out, (-v) as u64);
    } else {
        push_u64_dec(&mut out, v as u64);
    }
    out.push(b'\n');
    out
}

/// M10.18：/proc/<pid>/cmdline（execve 时记录的 argv blob，NUL 分隔）。
/// 未 execve 时为空（Linux 对内核线程同样返回空）。
unsafe fn pid_cmdline(pid: u64) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let rc = wenkernel_proc_task_argv(global_pid(pid) as u32, buf.as_mut_ptr(), buf.len() as u32);
    if rc <= 0 {
        return Vec::new();
    }
    buf[..rc as usize].to_vec()
}

/// M13：读桥的输出到 Vec（桥写满缓冲返回 -28 ENOSPC 时按截断处理）。
unsafe fn bridge_text(rc: i64, buf: &mut [u8]) -> Vec<u8> {
    if rc <= 0 {
        return Vec::new();
    }
    let n = (rc as usize).min(buf.len());
    buf[..n].to_vec()
}

/// M13：/proc/<pid>/maps 与 /proc/<pid>/smaps（同一桥，smaps 追加明细行）。
unsafe fn pid_maps(pid: u64, smaps: bool) -> Vec<u8> {
    let mut buf = [0u8; 16384];
    let rc = wenkernel_proc_task_maps(
        global_pid(pid) as u32,
        buf.as_mut_ptr(),
        buf.len() as u64,
        if smaps { 1 } else { 0 },
    );
    bridge_text(rc, &mut buf)
}

/// M13：/proc/<pid>/statm（size resident shared text lib data dt，单位页）。
unsafe fn pid_statm(pid: u64) -> Vec<u8> {
    let mut size = 0u64;
    let mut resident = 0u64;
    let mut shared = 0u64;
    let mut text = 0u64;
    let mut lib = 0u64;
    let mut data = 0u64;
    let mut dt = 0u64;
    let rc = wenkernel_proc_task_statm(
        global_pid(pid) as u32,
        &mut size,
        &mut resident,
        &mut shared,
        &mut text,
        &mut lib,
        &mut data,
        &mut dt,
    );
    if rc != 0 {
        return Vec::new();
    }
    let mut s = String::new();
    let _ = write!(s, "{} {} {} {} {} {} {}\n", size, resident, shared, text, lib, data, dt);
    s.into_bytes()
}

/// M13：/proc/<pid>/wchan、syscall、limits 都是一段内核侧合成的文本。
unsafe fn pid_bridge_text(pid: u64, which: u8) -> Vec<u8> {
    let mut buf = [0u8; 2048];
    let g = global_pid(pid) as u32;
    let rc = match which {
        0 => wenkernel_proc_task_wchan(g, buf.as_mut_ptr(), buf.len() as u64),
        1 => wenkernel_proc_task_syscall(g, buf.as_mut_ptr(), buf.len() as u64),
        2 => wenkernel_proc_task_limits(g, buf.as_mut_ptr(), buf.len() as u64),
        _ => return Vec::new(),
    };
    bridge_text(rc, &mut buf)
}

/// M13：/proc/<pid>/schedstat（runtime_ns wait_ns slices）。
unsafe fn pid_schedstat(pid: u64) -> Vec<u8> {
    let mut runtime = 0u64;
    let mut wait = 0u64;
    let mut slices = 0u64;
    let rc = wenkernel_proc_task_schedstat(global_pid(pid) as u32, &mut runtime, &mut wait, &mut slices);
    if rc != 0 {
        return Vec::new();
    }
    let mut s = String::new();
    let _ = write!(s, "{} {} {}\n", runtime, wait, slices);
    s.into_bytes()
}

/// M13：/proc/<pid>/io（Linux 七字段顺序）。
unsafe fn pid_io(pid: u64) -> Vec<u8> {
    let mut rchar = 0u64;
    let mut wchar = 0u64;
    let mut syscr = 0u64;
    let mut syscw = 0u64;
    let mut rbytes = 0u64;
    let mut wbytes = 0u64;
    let rc = wenkernel_proc_task_io(
        global_pid(pid) as u32,
        &mut rchar,
        &mut wchar,
        &mut syscr,
        &mut syscw,
        &mut rbytes,
        &mut wbytes,
    );
    if rc != 0 {
        return Vec::new();
    }
    let mut s = String::new();
    let _ = write!(
        s,
        "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\nread_bytes: {}\nwrite_bytes: {}\ncancelled_write_bytes: 0\n",
        rchar, wchar, syscr, syscw, rbytes, wbytes
    );
    s.into_bytes()
}

/// M28：/proc/<pid>/mountinfo（目标进程的挂载命名空间视图）。
unsafe fn pid_mountinfo(pid: u64) -> Vec<u8> {
    let mut buf = [0u8; 4096];
    let table = wenkernel_ns_task_mount_table(global_pid(pid));
    let rc = wenkernel_vfs_mountinfo_table(table, buf.as_mut_ptr(), buf.len() as u64);
    bridge_text(rc, &mut buf)
}

/// M13：tid 是否属于 pid 所在线程组（供 /proc/<pid>/task 解析名字）。
unsafe fn thread_in_group(pid: u64, tid: u64) -> bool {
    let mut i: u32 = 0;
    loop {
        let mut t: i64 = 0;
        let rc = wenkernel_proc_task_thread_nth(global_pid(pid) as u32, i, &mut t);
        if rc != 0 {
            return false;
        }
        if local_pid(t.max(0) as u64) == tid {
            return true;
        }
        i += 1;
        if i > 64 {
            return false;
        }
    }
}

/// M10.18：/proc/<pid>/fd/<n> 的链接目标（返回含结尾 0 的长度，失败 None）。
unsafe fn pid_fd_link_bytes(pid: u64, fd: u64) -> Option<Vec<u8>> {
    let mut buf = [0u8; 300];
    let rc = wenkernel_proc_task_fd_link(
        global_pid(pid) as u32,
        fd as i64,
        buf.as_mut_ptr(),
        buf.len() as u32,
    );
    if rc <= 0 {
        return None;
    }
    let n = rc as usize - 1;
    Some(core::slice::from_raw_parts(buf.as_ptr(), n).to_vec())
}

unsafe extern "C" fn op_lookup(
    _sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let n = {
        let mut k = 0usize;
        while *name.add(k) != 0 {
            k += 1;
        }
        k
    };
    let want = core::slice::from_raw_parts(name, n);
    /* M10.3：/proc/self/exe —— 目录里只有 exe 与 fd 两个条目。 */
    if dir_ino == SELF_DIR_INO {
        if want == b"exe" {
            *out_ino = SELF_EXE_INO;
            *out_type = NODE_SYMLINK;
            return 0;
        }
        /* M10.7：/proc/self/fd 目录。 */
        if want == b"fd" {
            *out_ino = SELF_FD_DIR_INO;
            *out_type = NODE_DIR;
            return 0;
        }
        /* M12：/proc/self/ns 目录与 /proc/self/cgroup。 */
        if want == b"ns" {
            *out_ino = SELF_NS_DIR_INO;
            *out_type = NODE_DIR;
            return 0;
        }
        if want == b"cgroup" {
            *out_ino = SELF_CGROUP_INO;
            *out_type = NODE_FILE;
            return 0;
        }
        /* M36：/proc/self/<其余节点> 回落到 PID_CHILDREN（mountinfo、mounts、
         * stat、status、limits 等）；systemd 会打开 /proc/self/mountinfo。
         * /proc/self/mounts 复用根目录 FILES 中的 mounts inode。 */
        for (i, f) in FILES.iter().enumerate() {
            if *f == want {
                *out_ino = FIRST_FILE + i as u64;
                *out_type = NODE_FILE;
                return 0;
            }
        }
        let lpid = unsafe { wenkernel_ns_self_pid() };
        if lpid > 0 {
            for &(nm, off, typ) in PID_CHILDREN {
                if nm == want {
                    *out_ino = pid_child(lpid as u64, off).0;
                    *out_type = typ;
                    return 0;
                }
            }
        }
        return -2;
    }
    /* M12：/proc/self/ns/<kind> —— 8 条魔链（uts/ipc/mnt/pid/net/user/cgroup/time）。 */
    if dir_ino == SELF_NS_DIR_INO {
        for (k, nm) in NS_KINDS.iter().enumerate() {
            if *nm == want {
                *out_ino = SELF_NS_INO_BASE + k as u64;
                *out_type = NODE_SYMLINK;
                return 0;
            }
        }
        return -2;
    }
    /* M10.7：/proc/self/fd/<n> —— 名字必须是纯十进制 fd 序号，
     * 且 fd 实时打开（关掉的 fd 立刻消失，与 Linux 一致）。 */
    if dir_ino == SELF_FD_DIR_INO {
        if want.is_empty() || want.len() > 2 || !want.iter().all(u8::is_ascii_digit) {
            return -2;
        }
        let mut fd: u64 = 0;
        for &d in want {
            fd = fd * 10 + (d - b'0') as u64;
        }
        if unsafe { fd_open(fd) } {
            *out_ino = SELF_FD_INO_BASE + fd;
            *out_type = NODE_SYMLINK;
            return 0;
        }
        return -2;
    }
    /* M36：/proc/pressure 子项。 */
    if dir_ino == PRESSURE_DIR_INO {
        if want == b"memory" {
            *out_ino = PRESSURE_MEMORY_INO;
            *out_type = NODE_FILE;
            return 0;
        }
        if want == b"cpu" {
            *out_ino = PRESSURE_CPU_INO;
            *out_type = NODE_FILE;
            return 0;
        }
        if want == b"io" {
            *out_ino = PRESSURE_IO_INO;
            *out_type = NODE_FILE;
            return 0;
        }
        return -2;
    }
    /* M19：/proc/sys 与 /proc/sys/kernel 两级目录；M31 起再挂 vm/fs/net 子树。 */
    if dir_ino == SYS_DIR_INO {
        if want == b"kernel" {
            *out_ino = SYS_KERNEL_DIR_INO;
            *out_type = NODE_DIR;
            return 0;
        }
        if let Some((ino, ty)) = sysctl_child(dir_ino, want) {
            *out_ino = ino;
            *out_type = ty;
            return 0;
        }
        return -2;
    }
    if dir_ino == SYS_KERNEL_DIR_INO {
        if want == b"acct" {
            *out_ino = SYS_ACCT_INO;
            *out_type = NODE_FILE;
            return 0;
        }
        if let Some((ino, ty)) = sysctl_child(dir_ino, want) {
            *out_ino = ino;
            *out_type = ty;
            return 0;
        }
        return -2;
    }
    /* M31：vm / fs / fs:inotify / net / net:core / net:ipv4。 */
    if sysctl_is_dir(dir_ino) {
        if let Some((ino, ty)) = sysctl_child(dir_ino, want) {
            *out_ino = ino;
            *out_type = ty;
            return 0;
        }
        return -2;
    }
    if dir_ino != ROOT_INO {
        /* M10.18：<pid> 目录内的子节点由 PID_CHILDREN 表驱动；
         * sub=9 是 fd 目录，其下按纯十进制名解析 fd。 */
        if let Some((pid, sub)) = pid_ino_split(dir_ino) {
            if sub == 0 && pid_alive(pid) {
                for &(nm, off, _) in PID_CHILDREN {
                    if nm == want {
                        let (ino, t) = pid_child(pid, off);
                        *out_ino = ino;
                        *out_type = t;
                        return 0;
                    }
                }
                return -2;
            }
            if sub == 9 && pid_alive(pid) {
                if want.is_empty() || want.len() > 2 || !want.iter().all(u8::is_ascii_digit) {
                    return -2;
                }
                let mut fd: u64 = 0;
                for &d in want {
                    fd = fd * 10 + (d - b'0') as u64;
                }
                if fd < PROC_FD_MAX && unsafe { pid_fd_link_bytes(pid, fd) }.is_some() {
                    *out_ino = pid_fd_ino(pid, fd);
                    *out_type = NODE_SYMLINK;
                    return 0;
                }
                return -2;
            }
            if sub == 26 && pid_alive(pid) {
                if want.is_empty() || want.len() > 3 || !want.iter().all(u8::is_ascii_digit) {
                    return -2;
                }
                let mut fd: u64 = 0;
                for &d in want {
                    fd = fd * 10 + (d - b'0') as u64;
                }
                if fd < PROC_FD_MAX && unsafe { pid_fdinfo_bytes(pid, fd) }.is_some() {
                    *out_ino = pid_fdinfo_ino(pid, fd);
                    *out_type = NODE_FILE;
                    return 0;
                }
                return -2;
            }
            /* M13：/proc/<pid>/task/<tid> —— tid 必须属于该线程组；
             * 目录项指向该线程自身的 /proc/<tid>（Linux 同一任务两种路径）。 */
            if sub == 21 && pid_alive(pid) {
                if want.is_empty() || want.len() > 10 || !want.iter().all(u8::is_ascii_digit) {
                    return -2;
                }
                let mut tid: u64 = 0;
                for &d in want {
                    tid = tid * 10 + (d - b'0') as u64;
                }
                if tid <= PID_MAX && unsafe { thread_in_group(pid, tid) } {
                    *out_ino = pid_dir_ino(tid);
                    *out_type = NODE_DIR;
                    return 0;
                }
                return -2;
            }
            /* M12：/proc/<pid>/ns/<kind> 八条魔链。 */
            if sub == 10 && pid_alive(pid) {
                for (k, nm) in NS_KINDS.iter().enumerate() {
                    if *nm == want {
                        *out_ino = pid_ns_ino(pid, k);
                        *out_type = NODE_SYMLINK;
                        return 0;
                    }
                }
                return -2;
            }
        }
        return -20;
    }
    if want == b"self" {
        *out_ino = SELF_DIR_INO;
        *out_type = NODE_DIR;
        return 0;
    }
    /* M19：/proc/sys（内核参数树）。 */
    if want == b"sys" {
        *out_ino = SYS_DIR_INO;
        *out_type = NODE_DIR;
        return 0;
    }
    /* M36：/proc/pressure（oomd 的 PSI 目录）。 */
    if want == b"pressure" {
        *out_ino = PRESSURE_DIR_INO;
        *out_type = NODE_DIR;
        return 0;
    }
    /* M10.12：纯十进制名字按 pid 解析（与 fd/<n> 同法）。M12 起 pid 值不再受
     * 固定上限约束（Task.pid 单调递增），只按 u32 表示范围做合法性检查。 */
    if !want.is_empty()
        && want.len() <= 10
        && want.iter().all(u8::is_ascii_digit)
    {
        let mut pid: u64 = 0;
        for &d in want {
            pid = pid * 10 + (d - b'0') as u64;
        }
        if pid <= PID_MAX && pid_alive(pid) {
            *out_ino = pid_dir_ino(pid);
            *out_type = NODE_DIR;
            return 0;
        }
        return -2;
    }
    for (i, f) in FILES.iter().enumerate() {
        if *f == want {
            *out_ino = FIRST_FILE + i as u64;
            *out_type = NODE_FILE;
            return 0;
        }
    }
    -2
}

unsafe extern "C" fn op_getattr(_sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    if out.is_null() {
        return -22;
    }
    /* M10.4：Attr 扩到 96 字节（新增 uid/gid/rdev 与三个时间戳）。先整体清零，
     * 未显式赋值的字段才不会带着调用方栈上的垃圾返回；procfs 的节点一律
     * root:root、时间戳 0（内容是合成的，没有真实修改时刻）。 */
    ptr::write_bytes(out, 0, 1);
    if ino == ROOT_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o755;
        (*out).size = 0;
        /* M10.3：多出 self 一个子目录；M19 再加 sys；M36 再加 pressure。 */
        (*out).nlink = 5 + FILES.len() as u64;
        return 0;
    }
    /* M10.3：/proc/self 是只读目录，/proc/self/exe 是符号链接。
     * Linux 上 exe 的 st_size 是目标长度，这里照做（空 exe 即 0）。 */
    if ino == SELF_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if ino == SELF_EXE_INO {
        (*out).ino = ino;
        (*out).typ = NODE_SYMLINK;
        (*out).mode = 0o777;
        (*out).size = exe_bytes().len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    /* M10.7：/proc/self/fd 是只读目录（0755 与 Linux 一致）；fd 符号链接的
     * st_size 是目标长度（如 "/proc/version"），fd 已关闭则节点不存在。 */
    if ino == SELF_FD_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    /* M12：/proc/self/ns（目录）与 /proc/self/cgroup（文本文件）。 */
    if ino == SELF_NS_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if ino == SELF_CGROUP_INO {
        (*out).ino = ino;
        (*out).typ = NODE_FILE;
        (*out).mode = 0o444;
        (*out).size = unsafe { pid_cgroup(self_global_pid()) }.len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    if ino >= SELF_NS_INO_BASE && ino < SELF_NS_INO_BASE + NS_KINDS.len() as u64 {
        let kind = (ino - SELF_NS_INO_BASE) as usize;
        let g = unsafe { self_global_pid() };
        let c = unsafe { ns_link_bytes(g, kind) };
        if c.is_empty() {
            return -2;
        }
        (*out).ino = ino;
        (*out).typ = NODE_SYMLINK;
        (*out).mode = 0o777;
        (*out).size = c.len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    if ino >= SELF_FD_INO_BASE && ino < SELF_FD_INO_BASE + PROC_FD_MAX {
        let fd = ino - SELF_FD_INO_BASE;
        return match unsafe { fd_link_bytes(fd) } {
            Some(c) => {
                (*out).ino = ino;
                (*out).typ = NODE_SYMLINK;
                (*out).mode = 0o777;
                (*out).size = c.len() as u64;
                (*out).nlink = 1;
                0
            }
            None => -2,
        };
    }
    /* M19：/proc/sys、/proc/sys/kernel 与 /proc/sys/kernel/acct。 */
    if ino == SYS_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if ino == SYS_KERNEL_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if ino == SYS_ACCT_INO {
        (*out).ino = ino;
        (*out).typ = NODE_FILE;
        (*out).mode = 0o644;
        (*out).size = acct_params().len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    /* M36：/proc/pressure 目录与三个 PSI 文件。 */
    if ino == PRESSURE_DIR_INO {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if ino == PRESSURE_MEMORY_INO || ino == PRESSURE_CPU_INO || ino == PRESSURE_IO_INO {
        (*out).ino = ino;
        (*out).typ = NODE_FILE;
        (*out).mode = 0o444;
        (*out).size = PRESSURE_TEXT.len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    /* M31：sysctl 目录（vm/fs/fs:inotify/net/net:core/net:ipv4）与可写节点。
     * 目录 0555；节点可写 0644、只读 0444（与 Linux 的 /proc/sys 一致）。 */
    if sysctl_is_dir(ino) {
        (*out).ino = ino;
        (*out).typ = NODE_DIR;
        (*out).mode = 0o555;
        (*out).size = 0;
        (*out).nlink = 2;
        return 0;
    }
    if let Some(idx) = sysctl_node_index(ino) {
        let node = &SYSCTL_NODES[idx];
        (*out).ino = ino;
        (*out).typ = NODE_FILE;
        (*out).mode = if node.writable { 0o644 } else { 0o444 };
        (*out).size = sysctl_text(idx).len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    /* M12：/proc/<pid>/ns/<kind> 魔链（独立 inode 段，先于 pid 子树匹配）。
     * pid 为调用方命名空间的局部号，取文本时转成全局号。 */
    if let Some((pid, kind)) = pid_ns_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        let g = unsafe { global_pid(pid) };
        let c = unsafe { ns_link_bytes(g, kind) };
        if c.is_empty() {
            return -2;
        }
        (*out).ino = ino;
        (*out).typ = NODE_SYMLINK;
        (*out).mode = 0o777;
        (*out).size = c.len() as u64;
        (*out).nlink = 1;
        return 0;
    }
    /* M10.18：/proc/<pid>/fd/<n> 符号链接（独立 inode 段，先于 pid 子树匹配）。 */
    if let Some((pid, fd)) = pid_fd_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        return match unsafe { pid_fd_link_bytes(pid, fd) } {
            Some(c) => {
                (*out).ino = ino;
                (*out).typ = NODE_SYMLINK;
                (*out).mode = 0o777;
                (*out).size = c.len() as u64;
                (*out).nlink = 1;
                0
            }
            None => -2,
        };
    }
    /* M36：/proc/<pid>/fdinfo/<fd> 普通文本文件（独立 inode 段）。 */
    if let Some((pid, fd)) = pid_fdinfo_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        return match unsafe { pid_fdinfo_bytes(pid, fd) } {
            Some(c) => {
                (*out).ino = ino;
                (*out).typ = NODE_FILE;
                (*out).mode = 0o444;
                (*out).size = c.len() as u64;
                (*out).nlink = 1;
                0
            }
            None => -2,
        };
    }
    /* M10.18：<pid> 子树按子偏移分派。文本文件大小按内容实时算；
     * exe/cwd/root 是符号链接，st_size 为目标长度。 */
    if let Some((pid, sub)) = pid_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        (*out).ino = ino;
        let (typ, mode, size) = match sub {
            0 => (NODE_DIR, 0o555u32, 0u64),
            1 => (NODE_FILE, 0o444, unsafe { pid_cmdline(pid) }.len() as u64),
            2 => (NODE_SYMLINK, 0o777, unsafe { pid_exe_bytes(pid) }.len() as u64),
            3 => (NODE_FILE, 0o444, unsafe { pid_status(pid) }.len() as u64),
            4 => (NODE_FILE, 0o444, unsafe { pid_stat_text(pid) }.len() as u64),
            5 => (NODE_FILE, 0o444, unsafe { pid_comm(pid) }.len() as u64),
            6 => (NODE_SYMLINK, 0o777, unsafe { pid_cwd_bytes(pid) }.len() as u64),
            /* Linux 的 /proc/<pid>/root 指向进程根目录（chroot/pivot_root 之后）。 */
            7 => (NODE_SYMLINK, 0o777, 1u64),
            8 => (NODE_FILE, 0o444, 0),
            9 => (NODE_DIR, 0o555, 0),
            10 => (NODE_DIR, 0o555, 0),
            11 => (NODE_FILE, 0o444, unsafe { pid_cgroup(pid) }.len() as u64),
            12 => (NODE_FILE, 0o444, unsafe { pid_statm(pid) }.len() as u64),
            13 => (NODE_FILE, 0o444, unsafe { pid_bridge_text(pid, 0) }.len() as u64),
            14 => (NODE_FILE, 0o444, unsafe { pid_bridge_text(pid, 1) }.len() as u64),
            15 => (NODE_FILE, 0o444, unsafe { pid_schedstat(pid) }.len() as u64),
            16 => (NODE_FILE, 0o444, unsafe { pid_io(pid) }.len() as u64),
            17 => (NODE_FILE, 0o444, unsafe { pid_bridge_text(pid, 2) }.len() as u64),
            18 => (NODE_FILE, 0o444, unsafe { pid_maps(pid, false) }.len() as u64),
            19 => (NODE_FILE, 0o444, unsafe { pid_maps(pid, true) }.len() as u64),
            20 => (NODE_FILE, 0o444, unsafe { pid_mountinfo(pid) }.len() as u64),
            21 => (NODE_DIR, 0o555, 0),
            22 => (NODE_FILE, 0o644, unsafe { pid_user_map(pid, 0) }.len() as u64),
            23 => (NODE_FILE, 0o644, unsafe { pid_user_map(pid, 1) }.len() as u64),
            24 => (NODE_FILE, 0o644, unsafe { pid_setgroups(pid) }.len() as u64),
            25 => (NODE_FILE, 0o644, unsafe { pid_oom_score_adj(pid) }.len() as u64),
            26 => (NODE_DIR, 0o555, 0),
            _ => return -2,
        };
        (*out).typ = typ;
        (*out).mode = mode;
        (*out).size = size;
        (*out).nlink = if typ == NODE_DIR { 2 } else { 1 };
        return 0;
    }
    match content(ino) {
        Some(c) => {
            (*out).ino = ino;
            (*out).typ = NODE_FILE;
            (*out).mode = 0o444;
            (*out).size = c.len() as u64;
            (*out).nlink = 1;
            0
        }
        None => -2,
    }
}

/// 按 off/len 截取内容写进 buf，返回写入字节数（off 越界为 0）。
unsafe fn copy_slice(c: &[u8], buf: *mut u8, off: u64, len: u64) -> i64 {
    let size = c.len() as u64;
    if off >= size {
        return 0;
    }
    let avail = size - off;
    let n = if len < avail { len } else { avail } as usize;
    ptr::copy_nonoverlapping(c.as_ptr().add(off as usize), buf, n);
    n as i64
}

unsafe extern "C" fn op_read(
    _sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    off: u64,
    len: u64,
) -> i64 {
    /* M10.3：/proc/self/exe 的内容就是目标路径本身（不含结尾 0）。
     * VFS 的 readlink 复用 read 回调，与 tmpfs 符号链接的处理一致。 */
    if ino == SELF_EXE_INO {
        let c = exe_bytes();
        return copy_slice(&c, buf, off, len);
    }
    /* M10.7：/proc/self/fd/<n> 同样以 read 回调供 readlink。 */
    if ino >= SELF_FD_INO_BASE && ino < SELF_FD_INO_BASE + PROC_FD_MAX {
        let c = match unsafe { fd_link_bytes(ino - SELF_FD_INO_BASE) } {
            Some(c) => c,
            None => return -2,
        };
        return copy_slice(&c, buf, off, len);
    }
    /* M12：/proc/self/ns/<kind> 与 /proc/self/cgroup。 */
    if ino >= SELF_NS_INO_BASE && ino < SELF_NS_INO_BASE + NS_KINDS.len() as u64 {
        let kind = (ino - SELF_NS_INO_BASE) as usize;
        let g = unsafe { self_global_pid() };
        let c = unsafe { ns_link_bytes(g, kind) };
        if c.is_empty() {
            return -2;
        }
        return copy_slice(&c, buf, off, len);
    }
    if ino == SELF_CGROUP_INO {
        let c = unsafe { pid_cgroup(self_global_pid()) };
        return copy_slice(&c, buf, off, len);
    }
    if ino == ROOT_INO || ino == SELF_DIR_INO || ino == SELF_FD_DIR_INO || ino == SELF_NS_DIR_INO
        || ino == SYS_DIR_INO || ino == SYS_KERNEL_DIR_INO || ino == PRESSURE_DIR_INO
        || sysctl_is_dir(ino)
    {
        return -21; // EISDIR
    }
    if ino == SYS_ACCT_INO {
        let c = acct_params();
        return copy_slice(&c, buf, off, len);
    }
    /* M36：/proc/pressure/{memory,cpu,io}。 */
    if ino == PRESSURE_MEMORY_INO || ino == PRESSURE_CPU_INO || ino == PRESSURE_IO_INO {
        return copy_slice(PRESSURE_TEXT, buf, off, len);
    }
    /* M31：sysctl 节点按类型实时合成（live 节点取内核真值）。 */
    if let Some(idx) = sysctl_node_index(ino) {
        let c = sysctl_text(idx);
        return copy_slice(&c, buf, off, len);
    }
    /* M12：/proc/<pid>/ns/<kind> 以 read 回调供 readlink。 */
    if let Some((pid, kind)) = pid_ns_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        let g = unsafe { global_pid(pid) };
        let c = unsafe { ns_link_bytes(g, kind) };
        if c.is_empty() {
            return -2;
        }
        return copy_slice(&c, buf, off, len);
    }
    /* M10.18：/proc/<pid>/fd/<n> 以 read 回调供 readlink。 */
    if let Some((pid, fd)) = pid_fd_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        let c = match unsafe { pid_fd_link_bytes(pid, fd) } {
            Some(c) => c,
            None => return -2,
        };
        return copy_slice(&c, buf, off, len);
    }
    /* M36：/proc/<pid>/fdinfo/<fd> 文本。 */
    if let Some((pid, fd)) = pid_fdinfo_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        let c = match unsafe { pid_fdinfo_bytes(pid, fd) } {
            Some(c) => c,
            None => return -2,
        };
        return copy_slice(&c, buf, off, len);
    }
    /* M10.18：<pid> 子树。文本节点实时合成，符号链接以 read 供 readlink。 */
    if let Some((pid, sub)) = pid_ino_split(ino) {
        if !unsafe { pid_alive(pid) } {
            return -2;
        }
        let c = match sub {
            0 | 9 | 10 | 21 | 26 => return -21, // EISDIR
            1 => unsafe { pid_cmdline(pid) },
            2 => unsafe { pid_exe_bytes(pid) },
            3 => unsafe { pid_status(pid) },
            4 => unsafe { pid_stat_text(pid) },
            5 => unsafe { pid_comm(pid) },
            6 => unsafe { pid_cwd_bytes(pid) },
            7 => unsafe { pid_root_bytes(pid) },
            /* environ：execve 未记录环境块，恒空（偏差已记入文档）。 */
            8 => Vec::new(),
            11 => unsafe { pid_cgroup(pid) },
            12 => unsafe { pid_statm(pid) },
            13 => unsafe { pid_bridge_text(pid, 0) },
            14 => unsafe { pid_bridge_text(pid, 1) },
            15 => unsafe { pid_schedstat(pid) },
            16 => unsafe { pid_io(pid) },
            17 => unsafe { pid_bridge_text(pid, 2) },
            18 => unsafe { pid_maps(pid, false) },
            19 => unsafe { pid_maps(pid, true) },
            20 => unsafe { pid_mountinfo(pid) },
            22 => unsafe { pid_user_map(pid, 0) },
            23 => unsafe { pid_user_map(pid, 1) },
            24 => unsafe { pid_setgroups(pid) },
            25 => unsafe { pid_oom_score_adj(pid) },
            _ => return -2,
        };
        return copy_slice(&c, buf, off, len);
    }
    let c = match content(ino) {
        Some(c) => c,
        None => return -2,
    };
    copy_slice(&c, buf, off, len)
}

unsafe extern "C" fn op_write(
    _sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    off: u64,
    len: u64,
) -> i64 {
    /* M31：/proc/sys 可写节点。值按节点类型校验后存进 SYSCTL_STATE；
     * hostname/domainname 真写 UTS 命名空间（见 sysctl_store）。 */
    if let Some(idx) = sysctl_node_index(ino) {
        if off != 0 || buf.is_null() {
            return -22;
        }
        let text = core::slice::from_raw_parts(buf, len as usize);
        return sysctl_store(idx, text);
    }
    /* M19：/proc/sys/kernel/acct 可写（三个十进制整数）；其余节点 EROFS。 */
    if ino != SYS_ACCT_INO {
        /* M28：/proc/<pid>/{uid_map,gid_map,setgroups} 可写。 */
        if let Some((pid, sub)) = pid_ino_split(ino) {
            if !unsafe { pid_alive(pid) } {
                return -2;
            }
            if off != 0 || buf.is_null() {
                return -22;
            }
            let gpid = unsafe { global_pid(pid) } as u32;
            let rc = match sub {
                22 => unsafe { wenkernel_ns_user_map_write(gpid, 0, buf, len) },
                23 => unsafe { wenkernel_ns_user_map_write(gpid, 1, buf, len) },
                24 => unsafe { wenkernel_ns_user_setgroups_write(gpid, buf, len) },
                25 => {
                    /* M36：oom_score_adj，十进制（可带负号），范围由 C 侧校验。 */
                    let text = unsafe { core::slice::from_raw_parts(buf, len as usize) };
                    let s = match core::str::from_utf8(text) {
                        Ok(s) => s.trim(),
                        Err(_) => return -22,
                    };
                    let v: i64 = match s.parse() {
                        Ok(v) => v,
                        Err(_) => return -22,
                    };
                    let target = if pid == unsafe { wenkernel_ns_self_pid() } {
                        0i64
                    } else {
                        gpid as i64
                    };
                    unsafe { wenkernel_task_oom_score_adj_set(target, v) }
                }
                _ => -30, // EROFS
            };
            if rc < 0 {
                return rc as i64;
            }
            return len as i64;
        }
        return -30;
    }
    if off != 0 || buf.is_null() {
        return -22; // EINVAL
    }
    let bytes = core::slice::from_raw_parts(buf, len as usize);
    let text = match core::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => return -22,
    };
    let mut it = text.split_whitespace();
    let highwater: i32 = match it.next().and_then(|s| s.parse().ok()) {
        Some(v) => v,
        None => return -22,
    };
    let lowwater: i32 = match it.next().and_then(|s| s.parse().ok()) {
        Some(v) => v,
        None => return -22,
    };
    let frequency: i32 = match it.next().and_then(|s| s.parse().ok()) {
        Some(v) => v,
        None => return -22,
    };
    if it.next().is_some() {
        return -22;
    }
    let rc = wenkernel_acct_set_params(highwater, lowwater, frequency);
    if rc != 0 {
        return rc as i64;
    }
    len as i64
}

/// 写一个目录项（名字补 0），返回 0。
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

unsafe extern "C" fn op_readdir(
    _sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    /* M10.3：/proc/self 目录列出 exe 与 fd。 */
    if ino == SELF_DIR_INO {
        if index == 0 {
            return put_dirent(name_out, b"exe", out_ino, out_type, SELF_EXE_INO, NODE_SYMLINK);
        }
        if index == 1 {
            return put_dirent(name_out, b"fd", out_ino, out_type, SELF_FD_DIR_INO, NODE_DIR);
        }
        /* M12：ns 目录与 cgroup 文本。 */
        if index == 2 {
            return put_dirent(name_out, b"ns", out_ino, out_type, SELF_NS_DIR_INO, NODE_DIR);
        }
        if index == 3 {
            return put_dirent(name_out, b"cgroup", out_ino, out_type, SELF_CGROUP_INO, NODE_FILE);
        }
        /* M36：其余 /proc/self 节点与 /proc/<pid> 一致，另补 mounts。 */
        let lpid = wenkernel_ns_self_pid();
        if lpid > 0 {
            if index == 4 {
                for (i, f) in FILES.iter().enumerate() {
                    if *f == b"mounts" {
                        return put_dirent(
                            name_out,
                            b"mounts",
                            out_ino,
                            out_type,
                            FIRST_FILE + i as u64,
                            NODE_FILE,
                        );
                    }
                }
                return 1;
            }
            let mut idx = index - 5;
            for &(nm, off, typ) in PID_CHILDREN {
                if nm == b"exe" || nm == b"fd" || nm == b"ns" || nm == b"cgroup" {
                    continue;
                }
                if idx == 0 {
                    let (cino, _) = pid_child(lpid as u64, off);
                    return put_dirent(name_out, nm, out_ino, out_type, cino, typ);
                }
                idx -= 1;
            }
        }
        return 1;
    }
    /* M12：/proc/self/ns 列出 8 条魔链。 */
    if ino == SELF_NS_DIR_INO {
        let i = index as usize;
        if i >= NS_KINDS.len() {
            return 1;
        }
        return put_dirent(
            name_out,
            NS_KINDS[i],
            out_ino,
            out_type,
            SELF_NS_INO_BASE + i as u64,
            NODE_SYMLINK,
        );
    }
    /* M10.7：/proc/self/fd 按升序列出当前任务打开的 fd（0/1/2 的 console
     * 占位计入）。fd 关闭后条目即时消失，索引重排——调用方逐个枚举，
     * 中途关闭属于与 Linux 相同的竞态语义。 */
    if ino == SELF_FD_DIR_INO {
        let mut fd: i64 = 0;
        let rc = unsafe { wenkernel_vfs_fd_nth(index, &mut fd) };
        if rc != 0 {
            return 1;
        }
        let mut s = String::new();
        let _ = write!(s, "{}", fd);
        let name = s.as_bytes();
        /* 防御：桥给的 fd 超出编码区间时跳过（正常不会发生）。 */
        if fd < 0 || fd as u64 >= PROC_FD_MAX {
            return 1;
        }
        return put_dirent(
            name_out,
            name,
            out_ino,
            out_type,
            SELF_FD_INO_BASE + fd as u64,
            NODE_SYMLINK,
        );
    }
    /* M36：/proc/pressure 列出 memory / cpu / io（与 Linux PSI 顺序一致）。 */
    if ino == PRESSURE_DIR_INO {
        if index == 0 {
            return put_dirent(
                name_out,
                b"memory",
                out_ino,
                out_type,
                PRESSURE_MEMORY_INO,
                NODE_FILE,
            );
        }
        if index == 1 {
            return put_dirent(
                name_out,
                b"cpu",
                out_ino,
                out_type,
                PRESSURE_CPU_INO,
                NODE_FILE,
            );
        }
        if index == 2 {
            return put_dirent(
                name_out,
                b"io",
                out_ino,
                out_type,
                PRESSURE_IO_INO,
                NODE_FILE,
            );
        }
        return 1;
    }
    /* M19：/proc/sys 与 /proc/sys/kernel；M31 起 sys 下还有 vm/fs/net 子树。 */
    if ino == SYS_DIR_INO {
        if index == 0 {
            return put_dirent(name_out, b"kernel", out_ino, out_type, SYS_KERNEL_DIR_INO, NODE_DIR);
        }
        return sysctl_readdir(ino, index - 1, name_out, out_ino, out_type);
    }
    if ino == SYS_KERNEL_DIR_INO {
        if index == 0 {
            return put_dirent(name_out, b"acct", out_ino, out_type, SYS_ACCT_INO, NODE_FILE);
        }
        return sysctl_readdir(ino, index - 1, name_out, out_ino, out_type);
    }
    if sysctl_is_dir(ino) {
        return sysctl_readdir(ino, index, name_out, out_ino, out_type);
    }
    if ino != ROOT_INO {
        /* M10.18：<pid> 目录按 PID_CHILDREN 顺序列出九个节点。 */
        if let Some((pid, sub)) = pid_ino_split(ino) {
            if !unsafe { pid_alive(pid) } {
                return -20;
            }
            if sub == 0 {
                let i = index as usize;
                if i >= PID_CHILDREN.len() {
                    return 1;
                }
                let (nm, off, _) = PID_CHILDREN[i];
                let (cino, t) = pid_child(pid, off);
                return put_dirent(name_out, nm, out_ino, out_type, cino, t);
            }
            /* /proc/<pid>/fd：按升序列出仍打开的 fd。 */
            if sub == 9 {
                let mut fd: i64 = 0;
                let rc = unsafe { wenkernel_proc_task_fd_nth(pid as u32, index as u32, &mut fd) };
                if rc != 0 {
                    return 1;
                }
                if fd < 0 || fd as u64 >= PROC_FD_MAX {
                    return 1;
                }
                let mut s = String::new();
                let _ = write!(s, "{}", fd);
                return put_dirent(
                    name_out,
                    s.as_bytes(),
                    out_ino,
                    out_type,
                    pid_fd_ino(pid, fd as u64),
                    NODE_SYMLINK,
                );
            }
            /* M36：/proc/<pid>/fdinfo 按升序列出仍打开的 fd（普通文件）。 */
            if sub == 26 {
                let mut fd: i64 = 0;
                let rc = unsafe { wenkernel_proc_task_fd_nth(pid as u32, index as u32, &mut fd) };
                if rc != 0 {
                    return 1;
                }
                if fd < 0 || fd as u64 >= PROC_FD_MAX {
                    return 1;
                }
                let mut s = String::new();
                let _ = write!(s, "{}", fd);
                return put_dirent(
                    name_out,
                    s.as_bytes(),
                    out_ino,
                    out_type,
                    pid_fdinfo_ino(pid, fd as u64),
                    NODE_FILE,
                );
            }
            /* M13：/proc/<pid>/task 按 tid 升序列出线程组内的每个任务。 */
            if sub == 21 {
                let mut tid_raw: i64 = 0;
                let rc =
                    unsafe { wenkernel_proc_task_thread_nth(pid as u32, index as u32, &mut tid_raw) };
                if rc != 0 || tid_raw <= 0 {
                    return 1;
                }
                let tid = unsafe { local_pid(tid_raw as u64) };
                if tid == 0 {
                    return 1;
                }
                let mut s = String::new();
                let _ = write!(s, "{}", tid);
                return put_dirent(
                    name_out,
                    s.as_bytes(),
                    out_ino,
                    out_type,
                    pid_dir_ino(tid),
                    NODE_DIR,
                );
            }
            /* M12：/proc/<pid>/ns 列出 8 条魔链。 */
            if sub == 10 {
                let i = index as usize;
                if i >= NS_KINDS.len() {
                    return 1;
                }
                return put_dirent(
                    name_out,
                    NS_KINDS[i],
                    out_ino,
                    out_type,
                    pid_ns_ino(pid, i),
                    NODE_SYMLINK,
                );
            }
            return -20;
        }
        return -20;
    }
    /* 根目录：FILES + self + 各存活 pid 目录（索引序稳定按 pid_at 枚举序，
     * 进程增删后索引重排——与 Linux 相同的枚举竞态语义）。
     * M12：pid_at 给的是全局号，输出与 inode 编码都用调用方命名空间的局部号；
     * 不在本命名空间可见的任务直接跳过（Linux 同样不列出）。 */
    let nfiles = FILES.len() as u64 + 3;
    if index >= nfiles {
        let pi = (index - nfiles) as u32;
        let g = unsafe { wenkernel_proc_pid_at(pi) };
        if g <= 0 {
            return 1;
        }
        let pid = unsafe { local_pid(g as u64) };
        if pid == 0 {
            return 1;
        }
        let mut s = String::new();
        let _ = write!(s, "{}", pid);
        return put_dirent(
            name_out,
            s.as_bytes(),
            out_ino,
            out_type,
            pid_dir_ino(pid),
            NODE_DIR,
        );
    }
    if index == FILES.len() as u64 {
        return put_dirent(name_out, b"self", out_ino, out_type, SELF_DIR_INO, NODE_DIR);
    }
    if index == FILES.len() as u64 + 1 {
        return put_dirent(name_out, b"sys", out_ino, out_type, SYS_DIR_INO, NODE_DIR);
    }
    if index == FILES.len() as u64 + 2 {
        return put_dirent(
            name_out,
            b"pressure",
            out_ino,
            out_type,
            PRESSURE_DIR_INO,
            NODE_DIR,
        );
    }
    put_dirent(
        name_out,
        FILES[index as usize],
        out_ino,
        out_type,
        FIRST_FILE + index,
        NODE_FILE,
    )
}

unsafe extern "C" fn op_create(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
    _typ: u32,
    _out_ino: *mut u64,
) -> i32 {
    -38 // ENOSYS：procfs 只读
}

unsafe extern "C" fn op_unlink(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
) -> i32 {
    -38 // ENOSYS：procfs 只读
}

unsafe extern "C" fn op_rename(
    _sb: *mut Superblock,
    _olddir_ino: u64,
    _oldname: *const u8,
    _newdir_ino: u64,
    _newname: *const u8,
    _flags: u32,
) -> i32 {
    -38 // ENOSYS：procfs 只读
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
    /* M10.4：procfs 只读，chmod/chown/truncate/utimens 由 VFS 层统一回 -EROFS。 */
    setattr: None,
    /* M13：procfs 不支持扩展属性。 */
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/// 建立 procfs 并挂载到 "/proc"（目录不存在则先创建）。返回是否成功。
pub fn register() -> bool {
    unsafe {
        wenkernel_vfs_mkdir(b"/proc\0".as_ptr());
        let sb = make_sb();
        wenkernel_vfs_mount(b"/proc\0".as_ptr(), sb) == 0
    }
}

/// 新建一个 procfs superblock（内容为全局静态，实例间共享视图）。
/// M10.11：mount(2) 用户态 `mount -t proc` 由此取实例挂到任意目录。
fn make_sb() -> *mut c_void {
    Box::leak(Box::new(Superblock {
        magic: PROC_MAGIC,
        fs_data: ptr::null_mut(),
        ops: &OPS,
        root_ino: ROOT_INO,
    })) as *mut Superblock as *mut c_void
}

/// C ABI：构造一个新 procfs superblock（syscall mount(2) "proc" 分支用）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_procfs_make_sb() -> *mut c_void {
    make_sb()
}

fn selftest() -> bool {
    unsafe {
        let fd = wenkernel_vfs_open(b"/proc/version\0".as_ptr(), 0, 0);
        if fd < 3 {
            return false;
        }
        let mut buf = [0u8; 128];
        let n = wenkernel_vfs_read(fd, buf.as_mut_ptr(), buf.len() as u64);
        wenkernel_vfs_close(fd);
        if n <= 0 {
            return false;
        }

        let mut st: Attr = core::mem::zeroed();
        if wenkernel_vfs_stat(b"/proc/uptime\0".as_ptr(), &mut st) != 0 {
            return false;
        }

        /* M10.3：/proc/self/exe —— 自检任务没有真实映像，先写入目标再恢复。
         * 覆盖 lookup 的两级（self → exe）、readlink 取目标、lstat 报类型。 */
        if wenkernel_task_set_exe(b"/init.elf\0".as_ptr()) != 0 {
            return false;
        }
        let mut lnk = [0u8; 64];
        let nl = wenkernel_vfs_readlink(
            b"/proc/self/exe\0".as_ptr(),
            lnk.as_mut_ptr(),
            lnk.len() as u64,
        );
        let mut ls: Attr = core::mem::zeroed();
        let lok = wenkernel_vfs_lstat(b"/proc/self/exe\0".as_ptr(), &mut ls) == 0
            && ls.typ == NODE_SYMLINK;
        wenkernel_task_set_exe(b"\0".as_ptr());
        if nl != 9 || &lnk[..9] != b"/init.elf" || !lok {
            return false;
        }

        /* M10.7：/proc/self/fd —— 打开一个文件后，fd 符号链接应实时可见：
         * readlink 指回打开路径，lstat 报符号链接，readdir 能列出该 fd，
         * 关闭后条目消失（再 readlink 报 ENOENT）。 */
        let vfd = wenkernel_vfs_open(b"/proc/version\0".as_ptr(), 0, 0);
        if vfd < 3 {
            return false;
        }
        let mut fpath = alloc::string::String::new();
        let _ = write!(fpath, "/proc/self/fd/{}\0", vfd);
        let mut lbuf = [0u8; 128];
        let fl = wenkernel_vfs_readlink(fpath.as_ptr(), lbuf.as_mut_ptr(), lbuf.len() as u64);
        let mut fs2: Attr = core::mem::zeroed();
        let flok = wenkernel_vfs_lstat(fpath.as_ptr(), &mut fs2) == 0
            && fs2.typ == NODE_SYMLINK;
        /* readdir：/proc/self/fd 打开为目录 fd，逐项枚举应能找到 vfd 名字。 */
        let dfd = wenkernel_vfs_open(b"/proc/self/fd\0".as_ptr(), 0, 0);
        let mut seen = false;
        let mut ebuf = [0u8; 64];
        let mut eino: u64 = 0;
        let mut etyp: u32 = 0;
        if dfd >= 3 {
            let mut i = 0u64;
            loop {
                let rc = wenkernel_vfs_getdents(
                    dfd,
                    i,
                    ebuf.as_mut_ptr(),
                    &mut eino,
                    &mut etyp,
                );
                if rc != 0 {
                    break;
                }
                let mut n = 0usize;
                while n < ebuf.len() && ebuf[n] != 0 {
                    n += 1;
                }
                let name = &ebuf[..n];
                let mut v: i64 = 0;
                let mut ok = !name.is_empty();
                for &d in name {
                    if !d.is_ascii_digit() {
                        ok = false;
                        break;
                    }
                    v = v * 10 + (d - b'0') as i64;
                }
                if ok && v == vfd {
                    seen = true;
                }
                i += 1;
            }
            wenkernel_vfs_close(dfd);
        }
        wenkernel_vfs_close(vfd);
        /* 关闭后条目应消失（vfd 之后的 fd 可能仍打开，但 vfd 本身不可再解析）。 */
        let fl2 = wenkernel_vfs_readlink(fpath.as_ptr(), lbuf.as_mut_ptr(), lbuf.len() as u64);
        if fl != 13 || &lbuf[..13] != b"/proc/version" || !flok || !seen || fl2 >= 0 {
            return false;
        }

        /* M10.18：/proc/<pid> 补全。取枚举中的第一个 pid 作样本，校验
         * stat 字段数、comm 换行、cwd/root 符号链接、environ 为空、fd 目录。 */
        let sample = wenkernel_proc_pid_at(0);
        if sample < 0 {
            return false;
        }
        let mut pstr = String::new();
        let _ = write!(pstr, "/proc/{}", sample);

        /* stat：以 "<pid> (" 开头，空格分隔字段不少于 44（Linux 为 52）。 */
        let mut spath = String::new();
        let _ = write!(spath, "{}/stat\0", pstr);
        let sfd = wenkernel_vfs_open(spath.as_ptr(), 0, 0);
        if sfd < 3 {
            return false;
        }
        let mut sbuf = [0u8; 512];
        let sn = wenkernel_vfs_read(sfd, sbuf.as_mut_ptr(), sbuf.len() as u64);
        wenkernel_vfs_close(sfd);
        if sn <= 0 {
            return false;
        }
        let stxt = &sbuf[..sn as usize];
        let mut pfx = String::new();
        let _ = write!(pfx, "{} (", sample);
        if !stxt.starts_with(pfx.as_bytes()) {
            return false;
        }
        let fields = stxt.iter().filter(|&&b| b == b' ').count() + 1;
        if fields < 44 {
            return false;
        }

        /* comm：任务名 + '\n'。 */
        let mut cpath = String::new();
        let _ = write!(cpath, "{}/comm\0", pstr);
        let cfd = wenkernel_vfs_open(cpath.as_ptr(), 0, 0);
        if cfd < 3 {
            return false;
        }
        let mut cbuf = [0u8; 32];
        let cn = wenkernel_vfs_read(cfd, cbuf.as_mut_ptr(), cbuf.len() as u64);
        wenkernel_vfs_close(cfd);
        if cn <= 0 || cbuf[cn as usize - 1] != b'\n' {
            return false;
        }

        /* cwd 是符号链接；root 的 readlink 为 "/"（单字节）。 */
        let mut wpath = String::new();
        let _ = write!(wpath, "{}/cwd\0", pstr);
        let mut wa: Attr = core::mem::zeroed();
        if wenkernel_vfs_lstat(wpath.as_ptr(), &mut wa) != 0 || wa.typ != NODE_SYMLINK {
            return false;
        }
        let mut rpath = String::new();
        let _ = write!(rpath, "{}/root\0", pstr);
        let mut rbuf = [0u8; 8];
        let rn = wenkernel_vfs_readlink(rpath.as_ptr(), rbuf.as_mut_ptr(), rbuf.len() as u64);
        if rn != 1 || rbuf[0] != b'/' {
            return false;
        }

        /* environ 恒空（未记录环境块）；fd 是目录。 */
        let mut epath = String::new();
        let _ = write!(epath, "{}/environ\0", pstr);
        let efd = wenkernel_vfs_open(epath.as_ptr(), 0, 0);
        if efd < 3 {
            return false;
        }
        let en = wenkernel_vfs_read(efd, cbuf.as_mut_ptr(), cbuf.len() as u64);
        wenkernel_vfs_close(efd);
        if en != 0 {
            return false;
        }
        let mut dpath = String::new();
        let _ = write!(dpath, "{}/fd\0", pstr);
        let mut da: Attr = core::mem::zeroed();
        if wenkernel_vfs_stat(dpath.as_ptr(), &mut da) != 0 || da.typ != NODE_DIR {
            return false;
        }

        /* M12：/proc/self/ns —— 8 条魔链，readlink 文本为 "kind:[id]"。 */
        let mut nspath = String::new();
        nspath.push_str("/proc/self/ns/mnt\0");
        let mut nsa: Attr = core::mem::zeroed();
        if wenkernel_vfs_lstat(nspath.as_ptr(), &mut nsa) != 0 || nsa.typ != NODE_SYMLINK {
            return false;
        }
        let mut nbuf = [0u8; 64];
        let nn = wenkernel_vfs_readlink(nspath.as_ptr(), nbuf.as_mut_ptr(), nbuf.len() as u64);
        if nn <= 4 || &nbuf[..5] != b"mnt:[" {
            return false;
        }
        /* /proc/self/cgroup 可读（内容随 cgroup 层级初始化，允许为空）。 */
        let mut cgpath = String::new();
        cgpath.push_str("/proc/self/cgroup\0");
        let cgfd = wenkernel_vfs_open(cgpath.as_ptr(), 0, 0);
        if cgfd < 3 {
            return false;
        }
        let mut cgbuf = [0u8; 256];
        let cgn = wenkernel_vfs_read(cgfd, cgbuf.as_mut_ptr(), cgbuf.len() as u64);
        wenkernel_vfs_close(cgfd);
        if cgn < 0 {
            return false;
        }
        /* /proc/<pid>/ns/pid 与 /proc/<pid>/cgroup 走同一条路径。 */
        let mut pnspath = String::new();
        let _ = write!(pnspath, "{}/ns/pid\0", pstr);
        let mut pnsa: Attr = core::mem::zeroed();
        if wenkernel_vfs_lstat(pnspath.as_ptr(), &mut pnsa) != 0 || pnsa.typ != NODE_SYMLINK {
            return false;
        }
        let mut pcgpath = String::new();
        let _ = write!(pcgpath, "{}/cgroup\0", pstr);
        let pcgfd = wenkernel_vfs_open(pcgpath.as_ptr(), 0, 0);
        if pcgfd < 3 {
            return false;
        }
        let pn = wenkernel_vfs_read(pcgfd, cgbuf.as_mut_ptr(), cgbuf.len() as u64);
        wenkernel_vfs_close(pcgfd);
        if pn < 0 {
            return false;
        }

        /* M31：/proc/sys 可写 sysctl 面 —— 子树、读写、校验、只读节点。 */
        let mut sa: Attr = core::mem::zeroed();
        if wenkernel_vfs_stat(b"/proc/sys/vm\0".as_ptr(), &mut sa) != 0 || sa.typ != NODE_DIR {
            return false;
        }
        if wenkernel_vfs_stat(b"/proc/sys/net/ipv4\0".as_ptr(), &mut sa) != 0
            || sa.typ != NODE_DIR
        {
            return false;
        }
        if wenkernel_vfs_stat(b"/proc/sys/net/nope\0".as_ptr(), &mut sa) == 0 {
            return false;
        }
        /* max_map_count：0644，写 "65531\n" 后回读同一规范化文本。 */
        let mmpath = b"/proc/sys/vm/max_map_count\0";
        if wenkernel_vfs_stat(mmpath.as_ptr(), &mut sa) != 0 || sa.typ != NODE_FILE {
            return false;
        }
        if (sa.mode & 0o222) == 0 {
            return false;
        }
        let f = wenkernel_vfs_open(mmpath.as_ptr(), 1, 0);
        if f < 3 {
            return false;
        }
        let w = wenkernel_vfs_write(f, b"65531\n".as_ptr(), 6);
        wenkernel_vfs_close(f);
        if w != 6 {
            return false;
        }
        let f = wenkernel_vfs_open(mmpath.as_ptr(), 0, 0);
        if f < 3 {
            return false;
        }
        let mut mb = [0u8; 32];
        let r = wenkernel_vfs_read(f, mb.as_mut_ptr(), mb.len() as u64);
        wenkernel_vfs_close(f);
        if r != 6 || &mb[..6] != b"65531\n" {
            return false;
        }
        /* 非法值 → -EINVAL（不是静默接受）。 */
        let f = wenkernel_vfs_open(mmpath.as_ptr(), 1, 0);
        if f < 3 {
            return false;
        }
        let w = wenkernel_vfs_write(f, b"abc\n".as_ptr(), 4);
        wenkernel_vfs_close(f);
        if w != -22 {
            return false;
        }
        /* 0444 节点：open 被权限位挡住（-EACCES）或 write 返回 -EROFS。 */
        let ropath = b"/proc/sys/kernel/ngroups_max\0";
        if wenkernel_vfs_stat(ropath.as_ptr(), &mut sa) != 0 || (sa.mode & 0o222) != 0 {
            return false;
        }
        let f = wenkernel_vfs_open(ropath.as_ptr(), 1, 0);
        if f >= 0 {
            let w = wenkernel_vfs_write(f, b"1\n".as_ptr(), 2);
            wenkernel_vfs_close(f);
            if w != -30 {
                return false;
            }
        }
        /* hostname 是 live 节点：写进 UTS 命名空间、回读一致，最后还原原值
         * （否则会影响后面的 hostname 相关用例）。 */
        let hnpath = b"/proc/sys/kernel/hostname\0";
        let f = wenkernel_vfs_open(hnpath.as_ptr(), 0, 0);
        if f < 3 {
            return false;
        }
        let mut hb = [0u8; 128];
        let hn = wenkernel_vfs_read(f, hb.as_mut_ptr(), hb.len() as u64);
        wenkernel_vfs_close(f);
        if hn <= 1 || hb[hn as usize - 1] != b'\n' {
            return false;
        }
        let orig = hb[..hn as usize].to_vec();
        let f = wenkernel_vfs_open(hnpath.as_ptr(), 1, 0);
        if f < 3 {
            return false;
        }
        let w = wenkernel_vfs_write(f, b"m31host\n".as_ptr(), 8);
        wenkernel_vfs_close(f);
        if w != 8 {
            return false;
        }
        let f = wenkernel_vfs_open(hnpath.as_ptr(), 0, 0);
        if f < 3 {
            return false;
        }
        let hn2 = wenkernel_vfs_read(f, hb.as_mut_ptr(), hb.len() as u64);
        wenkernel_vfs_close(f);
        if hn2 != 8 || &hb[..8] != b"m31host\n" {
            return false;
        }
        let f = wenkernel_vfs_open(hnpath.as_ptr(), 1, 0);
        if f < 3 {
            return false;
        }
        let w = wenkernel_vfs_write(f, orig.as_ptr(), orig.len() as u64);
        wenkernel_vfs_close(f);
        if w != orig.len() as i64 {
            return false;
        }

        st.typ == NODE_FILE && st.size > 0
    }
}

/// C ABI 入口：挂载 procfs 到 /proc。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_procfs_register() -> bool {
    let ok = register();
    if ok {
        unsafe {
            serial_puts_line(
                b"[procfs] mounted at /proc (version/uptime/meminfo/mounts/cpuinfo/filesystems/self/{exe,fd,ns,cgroup}/<pid>/sys{kernel,vm,fs,net})\0"
                    .as_ptr(),
            )
        };
    }
    ok
}

/// C ABI 入口：procfs 自测（/proc/version 可读、/proc/uptime 属性、
/// /proc/self/exe 的 readlink 与 lstat、/proc/self/fd 的链接/枚举/关闭消失）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_procfs_selftest() -> bool {
    selftest()
}

