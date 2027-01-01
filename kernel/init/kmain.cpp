/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/apic/ioapic.h"
#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/boot/bootparam.h"
#include "arch/x86_64/cpu/gdt.h"
#include "arch/x86_64/cpu/smbios.h"
#include "arch/x86_64/fpu/fpu.h"
#include "arch/x86_64/irq/idt.h"
#include "arch/x86_64/irq/irq.h"
#include "arch/x86_64/irq/msi.h"
#include "arch/x86_64/irq/pic.h"
#include "arch/x86_64/syscall/syscall.h"
#include "kernel/time/timer.h"
#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/mm/uspace.h"
#include "arch/x86_64/pci/pci.h"
#include "drivers/virtio/virtio_blk.h"
#include "drivers/virtio/virtio_gpu.h"
#include "drivers/virtio/virtio_net.h"
#include "drivers/virtio/virtio_rng.h"
#include "drivers/virtio/virtio_snd.h"
#include "drivers/virtio/virtio_input.h"
#include "drivers/virtio/virtio_fs.h"
#include "drivers/virtio/virtio_9p.h"
#include "drivers/ahci/ahci.h"
#include "drivers/nvme/nvme.h"
#include "drivers/e1000/e1000.h"
#include "drivers/hpet/hpet.h"
#include "drivers/ide/ide.h"
#include "drivers/ps2/ps2.h"
#include "drivers/fw_cfg/fw_cfg.h"
#include "drivers/rtc/rtc.h"
#include "drivers/drm/drm.h"
#include "drivers/fb/fb.h"
#include "drivers/vga/vga.h"
#include "drivers/usb/usb.h"
#include "kernel/blk/blkdev.h"
#include "kernel/blk/blkid.h"
#include "kernel/device/device.h"
#include "kernel/device/uevent.h"
#include "kernel/driver/guardian.h"
#include "kernel/fs/vfs.h"
#include "kernel/fs/inotify.h"
#include "kernel/fs/fanotify.h"
#include "kernel/fs/fscontext.h"
#include "kernel/fs/iouring.h"
#include "kernel/ipc/mqueue.h"
#include "kernel/time/postimer.h"
#include "kernel/security/keyring.h"
#include "kernel/fs/fuse_dev.h"
#include "kernel/fs/overlay.h"
#include "kernel/mm/dma.h"
#include "kernel/mm/memmap.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/pgref.h"
#include "kernel/mm/rmap.h"
#include "kernel/mm/ksm.h"
#include "kernel/mm/huge.h"
#include "kernel/mm/mmrange.h"
#include "kernel/fs/pagecache.h"
#include "kernel/mm/swap.h"
#include "kernel/mm/userfaultfd.h"
#include "kernel/res/wrc.h"
#include "kernel/res/wrc_account.h"
#include "kernel/sched/acct.h"
#include "kernel/sched/futex.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/security/sec.h"
#include "kernel/irq/bh.h"
#include "kernel/irq/irqwait.h"
#include "kernel/lib/io.h"
#include "kernel/lib/klog.h"
#include "kernel/tty/tty.h"
#include "kernel/tty/pty.h"
#include "net/accel.h"
#include "net/arp.h"
#include "net/dhcp.h"
#include "net/icmp.h"
#include "net/ipv4.h"
#include "net/ipv6.h"
#include "net/link.h"
#include "net/socket.h"
#include "net/tcp.h"
#include "net/udp.h"
#include "net/wifi/wifi.h"
#include "arch/x86_64/cpu/cpu.h"
#include "arch/x86_64/cpu/smp.h"

/*
 * 你说得对，但是《原神》是由米哈游自主研发的一款全新开放世界冒险游戏。
 * 游戏发生在一个被称作“提瓦特”的幻想世界，在这里，被神选中的人将被授予“神之眼”，
 * 导引元素之力。
 *
 * 你将扮演一位名为“旅行者”的神秘角色，在自由的旅行中邂逅性格各异、
 * 能力独特的同伴们，和他们一起击败强敌，找回失散的亲人——
 * 同时，逐步发掘“原神”的真相。
 */





extern "C" {
void serial_init(void);
/* M24：发行版模式登录屏交接：停日志镜像、清空全部 VT、VT1 显示欢迎行。 */
void wenkernel_fb_log_mirror(int on);
void wenkernel_fb_vt_reset(void);
void wenkernel_fb_vt_write(unsigned vt, const char* s, unsigned long n);
void serial_write_str(const char* s);
void serial_puts_line(const char* s);
void serial_write_hex(unsigned long long value);
void serial_write_dec(unsigned long long value);
void arch_init(void);
void rust_hello(void);
bool rust_heap_init(void);
bool wenkernel_tmpfs_register(void);
bool wenkernel_initramfs_init(void);
long long wenkernel_initramfs_alpine_boot_init(void);
long long wenkernel_initramfs_unpack_external(const unsigned char* buf, unsigned long long len);
bool wenkernel_devfs_register(void);
bool wenkernel_procfs_register(void);
/* M11.5：sysfs（rust/wenkernel-sys/src/sysfs.rs）。 */
bool wenkernel_sysfs_register(void);
bool wenkernel_sysfs_selftest(void);
/* M12：命名空间与 cgroup（kernel/ns/ns.cpp、kernel/cgroup 下的文件）。 */
void wenkernel_ns_init(void);
int wenkernel_ns_selftest(void);
void wenkernel_cgroup_init(void);
int wenkernel_cgroup_selftest(void);
void* wenkernel_cgroup_make_sb(int version, const char* controllers);
int wenkernel_vfs_mount(const char* path, void* sb);
int wenkernel_vfs_mkdir(const char* path);
/* M15：SysV IPC 自测（kernel/ipc/sysvipc.cpp，纯内核对象，无需用户 mm）。 */
bool wenkernel_ipc_selftest(void);
bool wenkernel_kcmp_selftest(void);
/* M11.7：evdev 自测（drivers/input/evdev.cpp，需 devfs 已挂载）。 */
int wenkernel_evdev_selftest(void);/* M11.9：uinput 自测（drivers/input/uinput.cpp，需 /dev/uinput 已可打开）。 */
int wenkernel_uinput_selftest(void);
void wenkernel_kallsyms_init(void);
/* M9.13：模块导出桥注册 + 可加载模块入口（module.rs / modexport.cpp）。 */
void wenkernel_module_exports_init(void);
long long wenkernel_module_load(const unsigned char* image,
                            unsigned long long size);
/* M29：Linux .ko 加载自测（嵌入的 wenko_hello.ko）。 */
bool wenkernel_linux_module_selftest(void);
/* M9.13：嵌入的子系统模块镜像（objcopy -I binary 嵌入，见 wbuild.toml）。 */
extern const unsigned char _binary_guardian_ko_start[];
extern const unsigned char _binary_guardian_ko_end[];
extern const unsigned char _binary_accel_ko_start[];
extern const unsigned char _binary_accel_ko_end[];
extern const unsigned char _binary_wrc_ko_start[];
extern const unsigned char _binary_wrc_ko_end[];
bool wenkernel_user_bootstrap(void);
bool wenkernel_user_bootstrap_linux(void);
bool wenkernel_user_bootstrap_vfs(const char* path, const char* const* argv, int argc);
bool wenkernel_user_entered(void);
long long wenkernel_user_exit_code(void);
/* M10.33：双 ABI Linux 号表内核自测（a975513 精简后仅恢复本条与
 * tty 行规程自测——两者覆盖 M10.32/M10.33 的回归口径）。 */
bool wenkernel_syscall_selftest(void);
/* M15 第十七批：Linux AIO（206-210/333）自测（实现在 syscall.rs）。 */
bool wenkernel_aio_selftest(void);
bool wenkernel_console_selftest(void);
/* M21：咨询文件锁自测（实现在 kernel/fs/filelock.cpp）。返回 0 = 全通过。 */
int wenkernel_filelock_selftest(void);

/* ：reboot(169) 的机器操作（实现见 kmain 定义处；均不实际返回）。 */
long long wenkernel_machine_reset(void) __attribute__((noreturn));
long long wenkernel_machine_halt(void) __attribute__((noreturn));
long long wenkernel_machine_poweroff(void) __attribute__((noreturn));

/* M10.11：磁盘根。块设备枚举（kernel/blk/blkdev.h 桥）与 ext2 只读
 * 后端（rust/wenkernel-sys/src/ext2.rs）。 */
unsigned wenkernel_blk_count(void);
int wenkernel_blk_info(unsigned index, char* name, unsigned name_len,
                   unsigned long long* sector_count, unsigned* sector_size);
int wenkernel_ext2_mount_root(unsigned blk);
int wenkernel_ext2_mount_root_rw(unsigned blk); /* M11.3：可写磁盘根（nojournal 卷）。 */
int wenkernel_ext2_clone_to_tmpfs(unsigned blk);
bool wenkernel_ext2_selftest(unsigned blk);
/* M14.2：FAT12/16/32 卷（rust/wenkernel-sys/src/fat.rs）。 */
int wenkernel_fat_mount_root(unsigned blk, unsigned rw);
bool wenkernel_fat_probe(unsigned blk);
bool wenkernel_fat_selftest(void);
/* M20：新增文件系统后端的启动自测。约定 1=PASS / 0=FAIL / -1=SKIP
 * （只读后端在镜像不合法时才 FAIL；9p 无 virtio-9p 设备时 SKIP）。 */
int wenkernel_squashfs_selftest(void);
int wenkernel_erofs_selftest(void);
int wenkernel_btrfs_selftest(void);
int wenkernel_f2fs_selftest(void);
int wenkernel_xfs_selftest(void);
int wenkernel_crypto_selftest(void);
int wenkernel_ninep_selftest(void);
int wenkernel_nfs_selftest(void);
int wenkernel_cifs_selftest(void);
/* M20.8：Ceph RBD —— 块设备后端（自测覆盖 banner/帧/握手/osdmap/crc，离线全绿）。
 * 真集群未验证：握手 tag 字节值与 mon 信封仍属推定。 */
int wenkernel_rbd_selftest(void);
/* M20.9：ext4 写路径现代化自测（metadata_csum / 64bit / jbd2 REVOKE）。 */
int wenkernel_ext4_csum_selftest(void);
/* M33：POSIX ACL 判定 + 默认 ACL 继承自测（在根 tmpfs 上建临时节点）。 */
int wenkernel_acl_selftest(void);
/* 自测期间静默 Rust 侧 klog!（预期失败路径的诊断不进正常启动日志）。 */
void wenkernel_klog_set_quiet(unsigned on);
}

namespace {

/* M10.10：reboot(169) 的机器操作（见下方 extern "C" 定义）。
 * noreturn 属性放在原型声明处（GCC 不认定义处的属性）。 */
void machine_stop(const char* msg) __attribute__((noreturn));

void machine_stop(const char* msg) {
    serial_write_str("[reboot] ");
    serial_write_str(msg);
    serial_write_str("; machine halted.\r\n");
    __asm__ volatile("cli" ::: "memory");
    for (;;) {
        __asm__ volatile("hlt");
    }
}

/* ：第二段 cpio（Alpine rootfs 启动层）解包条目数；
 * 0 表示归档缺席（占位对象）或解包失败。 */
long long g_alpine_entries = 0;

/* cmdline `init=` 指定的常驻 init 路径；发行版模式默认使用 /sbin/init。 */
char g_init_path[256] = "/bin/sh";

/* M36：/proc/cmdline 的文本副本（启动时从 boot_params 拷出）。
 * systemd PID1 的 fixup_environment() 会读 /proc/cmdline 查 TERM；
 * 文件缺失时 proc_cmdline_get_key 返回 -ENOENT，systemd 直接
 * "Failed to fix up PID 1 environment" 并冻结。 */
char g_kernel_cmdline[1024] = {0};

extern "C" const char* wenkernel_kernel_cmdline(void) {
    return g_kernel_cmdline;
}

/* 发行版开机模式由 cmdline `wenkernel_mode=dist` 启用。 */
bool g_dist_mode = false;

/* M10.11：磁盘根（cmdline `root=...`，`rootfstype` 只认 ext2/FAT 家族）。
 * g_root_blk 是解析出的块设备槽位（-1 = 无磁盘根，走 initramfs 路径）。
 * root= 隐含 dist 模式：磁盘根形态没有嵌入自测程序，开机即 exec init。
 * M14.5：root= 不再只认 `/dev/<名>`——UUID/LABEL/PARTUUID/PARTLABEL 与
 * `/dev/disk/by-*` 别名都走 blkid 解析，所以缓冲区要放得下
 * `PARTUUID=` + 36 字符 GUID（以及 UTF-8 分区名）。 */
char g_root_dev[256] = {0};
char g_swap_dev[24] = {0}; /* M11.4：swap=<name> 交换分区块设备名。 */
int g_root_blk = -1;
/* M10.14：cmdline `rw` 时磁盘根整树克隆进 tmpfs 作可写 RAM 根；缺省 `ro`
 * 保持 M10.11 的只读 ext2 根。 */
bool g_root_rw = false;
/* M14.2：磁盘根是 FAT 卷（`rootfstype=vfat|fat|msdos`）而非 ext2。FAT 后端
 * 写直达（没有 RAM 克隆形态），可写挂载被拒时回退只读。 */
bool g_root_fs_vfat = false;

/* M10.9/M10.10：从 cmdline 取 `key=value` 的 value 写入 out。
 * 访问约束沿用 tty.cpp 的 `console=` 解析：cmd_line_ptr 必须落在
 * 低 1 GiB 恒等映射内；token 级匹配（前导边界是 cmdline 起点或空格），
 * value 取到下一个空格/结尾，上限 outsz-1 字节（超长截断）。
 * 返回是否找到该 key（找不到时不写 out）。 */
bool cmdline_find_value(const boot_params* bp, const char* key, char* out, unsigned outsz) {
    if (bp == nullptr || key == nullptr || out == nullptr || outsz == 0) {
        return false;
    }
    unsigned key_len = 0;
    while (key[key_len]) {
        key_len++;
    }
    if (key_len == 0) {
        return false;
    }
    constexpr unsigned kIdentityLimit = 0x40000000u;
    const unsigned ptr = bp->hdr.cmd_line_ptr;
    if (ptr == 0 || ptr >= kIdentityLimit) {
        return false;
    }
    const char* text = reinterpret_cast<const char*>(static_cast<unsigned long long>(ptr));
    const unsigned remain = kIdentityLimit - ptr;
    const unsigned max_scan = remain < 1024u ? remain : 1024u;
    for (unsigned i = 0; i + key_len + 1 < max_scan && text[i]; ++i) {
        const bool boundary = (i == 0) || (text[i - 1] == ' ');
        if (!boundary || text[i + key_len] != '=') {
            continue;
        }
        bool match = true;
        for (unsigned k = 0; k < key_len; k++) {
            if (text[i + k] != key[k]) {
                match = false;
                break;
            }
        }
        if (!match) {
            continue;
        }
        unsigned j = i + key_len + 1;
        unsigned n = 0;
        while (j < max_scan && text[j] && text[j] != ' ' && n + 1 < outsz) {
            out[n++] = text[j++];
        }
        out[n] = '\0';
        return true;
    }
    return false;
}

/* M10.14：cmdline 的 `rw`/`ro` 开关——token 级、按出现顺序后者生效。
 * 返回 1 = 可写 RAM 根（ext2 克隆进 tmpfs），0 = 只读 ext2 根（缺省）。 */
int cmdline_root_rw(const boot_params* bp) {
    if (bp == nullptr) {
        return 0;
    }
    constexpr unsigned kIdentityLimit = 0x40000000u;
    const unsigned ptr = bp->hdr.cmd_line_ptr;
    if (ptr == 0 || ptr >= kIdentityLimit) {
        return 0;
    }
    const char* text = reinterpret_cast<const char*>(static_cast<unsigned long long>(ptr));
    const unsigned remain = kIdentityLimit - ptr;
    const unsigned max_scan = remain < 1024u ? remain : 1024u;
    int rw = 0;
    unsigned i = 0;
    while (i < max_scan && text[i]) {
        while (i < max_scan && text[i] == ' ') {
            i++;
        }
        const unsigned start = i;
        while (i < max_scan && text[i] && text[i] != ' ') {
            i++;
        }
        const unsigned n = i - start;
        if (n == 2 && text[start] == 'r' && text[start + 1] == 'w') {
            rw = 1;
        } else if (n == 2 && text[start] == 'r' && text[start + 1] == 'o') {
            rw = 0;
        }
    }
    return rw;
}


void idle_loop_forever() {
    for (;;) {
        wenkernel::ps2::mouse_poll();
        /* M9.15：回收 virtio-input 事件并重新挂队列；中断只唤醒 hlt，
         * EV_KEY 译码与 tty 注入留在 idle 上下文。 */
        wenkernel::virtio::input_poll();
        /* M9.14：ISR 入队的底半部在空闲上下文排空（net::receive 与协议栈
         * 处理不允许在处理程序内重入内核无锁结构）。 */
        wenkernel::irq::bh_run_pending();
        /* M11.10：xHCI 事件环轮询（命令/传输事件与根端口热插拔）。 */
        wenkernel::usb::poll();
        wenkernel::net::poll();
        wenkernel::net::socket_echo_poll();
        __asm__ volatile("hlt");
    }
}

/* /：bootstrap 常驻 init 进程（g_init_path，argv=[路径]，
 * busybox 依 argv[0] 的 basename 含 "init" 进入 init 模式）并 sched_start。
 * 不等待退出——init 是系统常驻，kmain 返回后进 idle 循环。
 * 返回 bootstrap 是否成功（失败由调用方决定回退路径）。 */
bool launch_persistent_init() {
    serial_puts_line("[rootfs-init] launching persistent init from rootfs (cmdline init= / default) ...");
    /* ：内核自测任务已全部退出（kmain 等待过 task_live_count 归零），
     * 重置 PID 计数让 init 拿 PID 1——busybox init 硬性检查 getpid()==1。
     * 失败（仍有存活任务）只打 WARN 不阻断：init 非 PID 1 时 busybox init
     * 会自己退出，串口能看到 `init: must be run as PID 1`。 */
    if (!wenkernel::sched::task_reset_pid_alloc()) {
        serial_puts_line("[rootfs-init] WARN: live tasks exist; PID reset skipped (init will not be PID 1)");
    }
    static const char* const init_argv[] = {g_init_path, nullptr};
    wenkernel::arch::uspace_init();
    /* 先把"要 exec 什么"整行打完再调用：bootstrap 内部会同步打印
     * `[user] loading exec ...`，旧的"结果行在前、调用在后"写法会把两条
     * 日志拼在同一行（`[rootfs-init] exec [user] loading exec /sbin/init`）。 */
    serial_write_str("[rootfs-init] exec ");
    serial_write_str(g_init_path);
    serial_write_str(" ...\r\n");
    const bool init_boot = wenkernel_user_bootstrap_vfs(g_init_path, init_argv, 1);
    serial_write_str("[rootfs-init] exec -> ");
    serial_write_str(init_boot ? "PASS (persistent)" : "FAIL");
    serial_write_str("\r\n");
    if (init_boot) {
        wenkernel::sched::sched_start();
    }
    return init_boot;
}

#if WENKERNEL_SELFTEST
/* M11.15：磁盘根可写挂载的端到端写回归用的临时路径。该文件只在
 * `wenkernel_fs_selftest=1` 时出现，且无论成败都会在测完删掉。 */
static const char* const kFsTestPath = "/wenkernel-selftest.tmp";

static int fs_test_fail(int fd, const char* why) {
    if (fd >= 0) {
        wenkernel::vfs::vfs_close(fd);
    }
    (void)wenkernel::vfs::vfs_unlink(kFsTestPath);
    serial_write_str("[ext2]   selftest detail: ");
    serial_puts_line(why);
    return 0;
}

/* M11.15：可写磁盘根的端到端写回归（cmdline `wenkernel_fs_selftest=1` 显式开启，
 * 默认不跑——它会在真实磁盘根上建删文件）。顺序：
 *   create+trunc → write 8 KiB（两个 4 KiB 块，跨 >2 个 1 KiB 块，逼出块位图/
 *   组描述符/GDT/extent 树更新与 jbd2 事务）→ close → 重开只读读回逐字节比对
 *   → stat 校验尺寸 → unlink → stat 应 -ENOENT。
 * 只读卷（rw 挂载被拒后回退只读或 RAM 克隆的形态）返回 -1 SKIP，不判 FAIL。
 * 返回值：-1 SKIP / 1 PASS / 0 FAIL。 */
static int disk_write_selftest() {
    static unsigned char s_wbuf[4096];
    static unsigned char s_rbuf[4096];
    constexpr unsigned kChunk = 4096;
    constexpr uint64_t kTotal = 8192;

    for (unsigned i = 0; i < kChunk; i++) {
        s_wbuf[i] = static_cast<unsigned char>((i * 37u + 11u) & 0xFFu);
    }

    int fd = -1;
    int rc = wenkernel::vfs::vfs_open(kFsTestPath,
                                  WENKERNEL_O_WRONLY | WENKERNEL_O_CREAT | WENKERNEL_O_TRUNC, &fd);
    if (rc != 0) {
        if (rc == -WENKERNEL_EROFS || rc == -WENKERNEL_EOPNOTSUPP || rc == -WENKERNEL_EACCES) {
            return -1; /* 卷按只读挂载，写路径无从验证 */
        }
        serial_write_str("[ext2]   selftest detail: create errno ");
        serial_write_dec(static_cast<unsigned long long>(rc < 0 ? -rc : rc));
        serial_puts_line("");
        (void)wenkernel::vfs::vfs_unlink(kFsTestPath);
        return 0;
    }

    for (unsigned n = 0; n < 2; n++) {
        const int64_t w = wenkernel::vfs::vfs_write(fd, s_wbuf, kChunk);
        if (w != static_cast<int64_t>(kChunk)) {
            serial_write_str("[ext2]   selftest detail: short write ");
            serial_write_dec(static_cast<unsigned long long>(w < 0 ? -w : w));
            serial_puts_line(" / 4096");
            return fs_test_fail(fd, "write failed");
        }
    }
    if (wenkernel::vfs::vfs_close(fd) != 0) {
        return fs_test_fail(-1, "close failed");
    }
    fd = -1;

    /* 重新打开读回（也顺带验证 inode 的块映射是从盘上重建出来的）。 */
    rc = wenkernel::vfs::vfs_open(kFsTestPath, WENKERNEL_O_RDONLY, &fd);
    if (rc != 0) {
        return fs_test_fail(-1, "reopen for read failed");
    }
    int64_t total = 0;
    while (total < static_cast<int64_t>(kTotal)) {
        const int64_t r = wenkernel::vfs::vfs_read(fd, s_rbuf, kChunk);
        if (r <= 0) {
            break;
        }
        for (int64_t i = 0; i < r; i++) {
            if (s_rbuf[i] != s_wbuf[i]) {
                serial_write_str("[ext2]   selftest detail: readback mismatch at ");
                serial_write_dec(static_cast<unsigned long long>(total + i));
                serial_puts_line("");
                return fs_test_fail(fd, "data mismatch");
            }
        }
        total += r;
    }
    if (total != static_cast<int64_t>(kTotal)) {
        return fs_test_fail(fd, "readback length mismatch");
    }
    wenkernel::vfs::vfs_close(fd);
    fd = -1;

    wenkernel_vfs_attr a{};
    if (wenkernel::vfs::vfs_stat(kFsTestPath, &a) != 0 || a.size != kTotal) {
        return fs_test_fail(-1, "stat size mismatch");
    }
    if (wenkernel::vfs::vfs_unlink(kFsTestPath) != 0) {
        return fs_test_fail(-1, "unlink failed");
    }
    wenkernel_vfs_attr gone{};
    if (wenkernel::vfs::vfs_stat(kFsTestPath, &gone) != -WENKERNEL_ENOENT) {
        return fs_test_fail(-1, "node still present after unlink");
    }
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

/* ：reboot(169) 的机器操作。
 * RESTART：8042 命令口 0x64 写 0xFE（脉冲复位），QEMU 与真机均触发 CPU
 * 硬复位；8042 无响应时兜底用空 IDT 软中断制造三重故障。HALT/POWER_OFF：
 * 无 ACPI S5，打日志后关中断停机。三者均不返回，返回值仅为满足
 * extern "C"/Rust 声明（i64 恒 0，永不真正到达）。 */
extern "C" long long wenkernel_machine_reset(void) {
    serial_puts_line("[reboot] restarting machine ...");
    io_outb(0x64, 0xFE);
    io_wait();
    static volatile unsigned long long empty_idt[2] = {0, 0};
    __asm__ volatile("cli; lidtq %0; int3" ::"m"(empty_idt) : "memory");
    for (;;) {
        __asm__ volatile("hlt");
    }
}

extern "C" long long wenkernel_machine_halt(void) {
    machine_stop("halt");
}

extern "C" long long wenkernel_machine_poweroff(void) {
    machine_stop("power-off");
}

/* M10.33/M11.1 修正：tty 行规程自测与 syscall 号表自测的 pgrp/组投递
 * 段要求 current() 是有 pid 的内核任务（alloc_task 默认 pgid = sid = pid）。
 * dist 模式下 kmain 上下文就是 idle（pid 0、pgid/sid 0），原地调用必然
 * FAIL；改为创建一个内核线程跑两条自测，kmain 在 drain 循环里等它退出
 * 后收结果（与 futex 自测线程同一模式）。 */
#if WENKERNEL_SELFTEST
static bool s_selftest_tty_ok = false;
static bool s_selftest_syscall_ok = false;
static bool s_selftest_ns_ok = false;
static bool s_selftest_cgroup_ok = false;
static bool s_selftest_pty_ok = false;

static void selftest_thread_run(void* /*arg*/) {
    s_selftest_tty_ok = wenkernel::tty::selftest();
    s_selftest_syscall_ok = wenkernel_syscall_selftest();
    /* M12：两者都需要真实任务上下文（current()->nsproxy / cg[]）。 */
    s_selftest_ns_ok = wenkernel_ns_selftest() == 0;
    s_selftest_cgroup_ok = wenkernel_cgroup_selftest() == 0;
    /* M22：pty 行规程自测（不依赖真实输入设备，纯软件状态机）。 */
    s_selftest_pty_ok = wenkernel::pty::selftest();
}
#endif /* WENKERNEL_SELFTEST */

extern "C" void kmain(struct boot_params* bp, void* efi_systab) {
    /* M11.1：最先建立 BSP 的 per-CPU GS 基址——此后所有 this_cpu()
     * （含 syscall_entry.asm 的 gs: 槽）才可用。 */
    wenkernel::arch::cpu_early_init();
    serial_init();
    serial_write_str("\r\n");
    serial_puts_line("==================================================================");
    serial_puts_line("  WenKernel");
    serial_puts_line("  asm + C + C++ + Rust  |  VFS + modules + userland + Linux ABI");
    serial_puts_line("==================================================================");

    serial_write_str("[boot] boot_params=");
    serial_write_hex((unsigned long long)bp);
    serial_write_str(" efi_systab=");
    serial_write_hex((unsigned long long)efi_systab);
    serial_write_str("\r\n");

    /* M36：保存 cmdline 文本供 /proc/cmdline 读取（低 1 GiB 恒等映射）。 */
    {
        constexpr unsigned kIdentityLimit = 0x40000000u;
        const unsigned ptr = bp ? bp->hdr.cmd_line_ptr : 0;
        if (ptr != 0 && ptr < kIdentityLimit) {
            const char* text =
                reinterpret_cast<const char*>(static_cast<unsigned long long>(ptr));
            const unsigned remain = kIdentityLimit - ptr;
            const unsigned cap = sizeof(g_kernel_cmdline) - 2;
            const unsigned max_scan = remain < cap ? remain : cap;
            unsigned n = 0;
            while (n < max_scan && text[n]) {
                g_kernel_cmdline[n] = text[n];
                n++;
            }
            g_kernel_cmdline[n] = '\0';
        }
    }

    /* ：解析 cmdline `init=`（缺省 /bin/sh）。只影响验收自测跑完后
     * 常驻启动的最终 init 进程（见 kmain 末尾），不改自测目标程序。
     * ：`wenkernel_mode=dist` 切发行版开机形态——缺省 init 改 /sbin/init
     * （busybox init 读 /etc/inittab 接管），基础设施就绪后跳过自测链。 */
    {
        char mode[32] = {0};
        if (cmdline_find_value(bp, "wenkernel_mode", mode, sizeof(mode))) {
            const char dist[] = "dist";
            unsigned i = 0;
            while (dist[i] != '\0' && mode[i] == dist[i]) {
                i++;
            }
            if (dist[i] == '\0' && mode[i] == '\0') {
                g_dist_mode = true;
            }
        }
        /* M10.11：`root=<spec>` 磁盘根。此处只记说明符（`/dev/<名>`、
         * `UUID=`、`LABEL=`、`PARTUUID=`、`PARTLABEL=`）；块设备驱动尚未
         * 探测（blk_register 在 VFS 段之前），槽位解析推迟到挂载段（M14.5
         * 起由 blkid 按名字/文件系统身份/分区身份统一解析）。
         * root= 隐含 dist 开机形态。rootfstype 认 ext2/ext3/ext4（M11.2
         * 起 ext4 extents 读兼容同走该后端），其他值仅告警不阻断。 */
        char rootfstype[32] = {0};
        if (cmdline_find_value(bp, "root", g_root_dev, sizeof(g_root_dev))) {
            g_dist_mode = true;
            if (!cmdline_find_value(bp, "rootfstype", rootfstype, sizeof(rootfstype))) {
                /* 缺省 ext2（此前误写成 "e"，导致每次都打 unsupported 告警）。 */
                const char ext2d[] = "ext2";
                for (unsigned k = 0; k < sizeof(ext2d); k++) {
                    rootfstype[k] = ext2d[k];
                }
            }
            /* M11.2：ext3/ext4 同走 ext2 后端（extents 读兼容）。
             * M14.2：vfat/fat/msdos 走 FAT 后端。 */
            static const char* const known[] = {"ext2", "ext3", "ext4",
                                               "vfat", "fat", "msdos"};
            bool known_fs = false;
            for (unsigned n = 0; n < 6 && !known_fs; n++) {
                const char* t = known[n];
                unsigned i = 0;
                while (t[i] != '\0' && rootfstype[i] == t[i]) {
                    i++;
                }
                if (t[i] == '\0' && rootfstype[i] == '\0') {
                    known_fs = true;
                }
            }
            g_root_fs_vfat = known_fs && (rootfstype[0] == 'v' || rootfstype[0] == 'f' ||
                                          rootfstype[0] == 'm');
            if (!known_fs) {
                serial_puts_line("[boot] rootfstype unsupported; trying ext2 backend anyway");
            }
            g_root_rw = cmdline_root_rw(bp) != 0;
        }
        /* M11.4：swap=<name> 只记设备名；槽位解析在块设备探测后进行
         * （swap_init 在磁盘根挂载段之后调用）。 */
        (void)cmdline_find_value(bp, "swap", g_swap_dev, sizeof(g_swap_dev));
        if (!cmdline_find_value(bp, "init", g_init_path, sizeof(g_init_path)) &&
            g_dist_mode) {
            /* dist 模式且 cmdline 未指定 init：发行版标准入口。 */
            const char sbin_init[] = "/sbin/init";
            for (unsigned i = 0; i < sizeof(sbin_init); i++) {
                g_init_path[i] = sbin_init[i];
            }
        }
    }

    /* 日志分级/模块过滤：wenkernel_loglevel=error|warn|info|debug|trace（或 0..7），
     * wenkernel_debug=vfs,tmpfs 只保留指定模块。缺省 INFO、全部模块。 */
    {
        char loglevel[16] = {0};
        char debugmods[128] = {0};
        cmdline_find_value(bp, "wenkernel_loglevel", loglevel, sizeof(loglevel));
        cmdline_find_value(bp, "wenkernel_debug", debugmods, sizeof(debugmods));
        klog_init_from_cmdline(loglevel, debugmods);
        KINFO("boot", "klog online (level=%d, modules=%s)",
              klog_get_level(), debugmods[0] ? debugmods : "*");
    }
    serial_write_str("[boot] mode=");
    serial_write_str(g_dist_mode ? "dist" : "normal");
    serial_write_str(" init=");
    serial_write_str(g_init_path);
    serial_write_str(" root_rw=");
    serial_write_str(g_root_rw ? "1" : "0");
    serial_write_str("\r\n");

    wenkernel::mm::memmap_init(bp, efi_systab);
    wenkernel::mm::pmm_init();

    serial_write_str("[pmm] managed=");
    serial_write_dec(wenkernel::mm::pmm_total_bytes() / (1024ULL * 1024ULL));
    serial_write_str(" MiB free=");
    serial_write_dec(wenkernel::mm::pmm_free_bytes() / (1024ULL * 1024ULL));
    serial_write_str(" MiB\r\n");

    /* fbcon 必须在 memmap/pmm 之后启用：mmio_map 会分配页表页。启用后所有
     * 后续日志（含 tty 控制台输出）都镜像到屏幕，真机无 COM1 时是唯一出口。 */
    if (bp == nullptr || !wenkernel::fb::init_from_screen_info(&bp->si)) {
        serial_puts_line("[fb] no linear framebuffer from bootloader; fbcon disabled");
    }

    wenkernel::arch::pagetable_init(wenkernel::mm::pmm_total_bytes());
    /* M16.1：页引用计数 / 反向映射 / VMA 属性表必须在任何用户页出现前就绪。
     * pgref 表是零初始化的（S==0 即独占），显式 init 只为把统计清零；
     * rmap 的桶表惰性建立；mmrange 是 VMA 级属性表（mlock/MADV_* 用）。 */
    wenkernel::mm::pgref_init();
    wenkernel::mm::rmap_init();
    wenkernel::mm::mmrange_init();
    wenkernel::mm::ksm_init();
    /* M17：THP 策略复位为 madvise；khugepaged 线程等调度器就绪后再惰性创建。 */
    wenkernel::mm::huge_init();
    serial_write_str("[pg] direct map base=");
    serial_write_hex(wenkernel::arch::DIRECT_MAP_BASE);
    serial_write_str("\r\n");
    serial_puts_line("[mm] bringing up Rust kernel heap (free-list over PMM)...");
    if (!rust_heap_init()) {
        serial_puts_line("[rust] heap init FAIL");
    }

    serial_puts_line("[irq] installing kernel GDT/TSS and IDT...");
    wenkernel::arch::gdt_init();
    wenkernel::arch::idt_init();
    serial_puts_line("[irq] GDT/TSS/IDT online");

    /* ：IDT/异常处理已就绪后再访问 ACPI/ECAM；映射错误可被 #PF 捕获。 */
    serial_puts_line("[acpi] discovering RSDP and parsing ACPI tables ...");
    (void)wenkernel::arch::acpi_init(efi_systab);
    serial_puts_line("[pci] enumerating PCI/PCIe configuration space ...");
    (void)wenkernel::arch::pci_init();
    /* ：SMBIOS Type 1 平台识别（BIOS/QEMU 走 legacy 锚；UEFI-only
     * 固件若未保留 legacy 结构则 SKIP，退化依赖 FADT/DSDT OEM 标识）。 */
    wenkernel::arch::smbios_init();
    const wenkernel::arch::SmbiosInfo& smbios = wenkernel::arch::smbios_info();
    if (smbios.present) {
        serial_write_str("[platform] smbios vendor=\"");
        serial_write_str(smbios.vendor);
        serial_write_str("\" product=\"");
        serial_write_str(smbios.product);
        serial_write_str("\" version=\"");
        serial_write_str(smbios.version);
        serial_write_str("\"");
        if (smbios.from_memmap) {
            serial_write_str(" (memory map)");
        }
        if (smbios.dirty_anchor) {
            serial_write_str(" (dirty anchor)");
        }
        serial_write_str("\r\n");
    } else {
        serial_puts_line(
            "[platform] smbios entry point not found (UEFI-only firmware; "
            "falling back to FADT/DSDT OEM heuristics)");
    }
    serial_write_str("[platform] surface detect -> ");
    serial_write_str(wenkernel::arch::platform_surface() ? "PASS" : "SKIP");
    serial_write_str("\r\n");

    serial_puts_line("[irq] remapping 8259 PIC to 0x20/0x28 ...");
    wenkernel::arch::pic_init();
    serial_puts_line("[irq] programming PIT @ 100 Hz and enabling IRQ0 ...");
    wenkernel::time::timer_init(100);

    /* M26：TSC 高精度时钟标定结果。0 表示 CPU 无 invariant TSC，时间接口
     * 回退到 10 ms 滴答（ping 的 RTT 会重新变成整数毫秒）。 */
    serial_write_str("[time] monotonic clock: ");
    if (wenkernel::time::timer_tsc_hz() != 0) {
        serial_write_dec(wenkernel::time::timer_tsc_hz() / 1000000ull);
        serial_puts_line(" MHz TSC (sub-microsecond)");
    } else {
        serial_puts_line("tick-based 100 Hz (TSC unavailable)");
    }

    serial_write_str("[time] waiting for 5 timer ticks ... ");
    while (wenkernel::time::timer_ticks() < 5) {
        __asm__ volatile("hlt");
    }
    serial_write_str("got ");
    serial_write_dec(wenkernel::time::timer_ticks());
    serial_write_str(" ticks\r\n");

    while (wenkernel::time::timer_ticks() < 50) {
        __asm__ volatile("hlt");
    }
    serial_write_str("[time] tick count now ");
    serial_write_dec(wenkernel::time::timer_ticks());    serial_write_str(" at ");
    serial_write_dec(wenkernel::time::timer_frequency());
    serial_write_str(" Hz\r\n");

    serial_puts_line("[apic] detecting and enabling Local APIC ...");
    __asm__ volatile("sti");
    if (wenkernel::time::timer_apic_init(100)) {
        serial_write_str("[apic] LAPIC id=");
        serial_write_dec(wenkernel::arch::lapic_id());
        serial_puts_line(", timer switched to 100 Hz via APIC");
        unsigned long long apic_t0 = wenkernel::time::timer_ticks();
        while (wenkernel::time::timer_ticks() < apic_t0 + 50) {
            __asm__ volatile("hlt");
        }
        serial_write_str("[time] APIC-driven tick count now ");
        serial_write_dec(wenkernel::time::timer_ticks());
        serial_write_str("\r\n");
    } else {
        serial_puts_line("[apic] Local APIC unavailable, staying on PIT");
    }
    __asm__ volatile("cli");

    /* RTC：读取启动时刻墙钟，供 time(2) 等换算真实 Unix 时间。 */
    serial_puts_line("[rtc] probing MC146818A RTC (CMOS 0x70/0x71) ...");
    if (rtc_init()) {
        serial_write_str("[rtc] boot wall clock epoch = ");
        serial_write_dec(static_cast<unsigned long long>(rtc_boot_epoch()));
        serial_write_str(" (");
        serial_write_dec(static_cast<unsigned long long>(rtc_read_epoch_now()));
        serial_write_str(" now)\r\n");
    } else {
        serial_puts_line("[rtc] RTC absent/invalid -> SKIP (time(2) falls back to uptime)");
    }

    /* ：I/O APIC + 统一 IRQ 核心。设备 IRQ 默认保持屏蔽，确认路由后再使能。 */
    serial_puts_line("[irq] initializing I/O APIC (PIC fallback if absent) ...");
    bool ioapic_ok = wenkernel::arch::ioapic_init();
    serial_write_str("[irq] I/O APIC -> ");
    serial_write_str(ioapic_ok ? "PASS" : "FAIL (PIC fallback)");
    serial_write_str("\r\n");
    bool irq_ok = wenkernel::arch::irq_init();
    serial_write_str("[irq] core init -> ");
    serial_write_str(irq_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    /* M9.14：MSI 向量池 + 底半部队列（ISR 只置标志/入队，重活在任务
     * 与空闲上下文跑）。 */
    const bool msi_ok = wenkernel::arch::msi_init();
    serial_write_str("[msi] core init -> ");
    serial_write_str(msi_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
    const bool bh_ok = wenkernel::irq::bh_init();
    serial_write_str("[bh] init -> ");
    serial_write_str(bh_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    /* ：基础硬件驱动批次。HPET 只读为主（不改 PIT/APIC 调度路径）；
     * PS/2 键盘 IRQ1/鼠标 IRQ12 中断驱动（M9.14，无 IRQ 时退回
     * 轮询）；fw_cfg 非 QEMU 环境静默缺席。 */
    const bool hpet_rc = wenkernel::hpet::init();
    serial_write_str("[hpet] init -> ");
    serial_write_str(hpet_rc ? "PASS" : "SKIP (no HPET table)");
    serial_write_str("\r\n");

    /* ：Surface 平台没有 legacy i8042（键盘/触摸板走 IPTS/I2C），
     * 平台识别命中时跳过 i8042 探测，避免对可能被转发到 LPC 的端口
     * 产生无意义访问。 */
    const bool surface_platform = wenkernel::arch::platform_surface();
    bool ps2_ok = false;
    if (surface_platform) {
        serial_puts_line("[ps2] probe skipped (Surface platform: no legacy i8042)");
    } else {
        serial_puts_line("[ps2] probing i8042 controller / keyboard / mouse ...");
        ps2_ok = wenkernel::ps2::init();
    }
    serial_write_str("[ps2] controller -> ");
    serial_write_str(ps2_ok ? "PASS" : "SKIP (absent)");
    serial_write_str("\r\n");

    const bool fwcfg_rc = wenkernel::fwcfg::init();
    serial_write_str("[fwcfg] init -> ");
    serial_write_str(fwcfg_rc ? "PASS" : "SKIP (not present)");
    serial_write_str("\r\n");

    /* 第二批：VGA 文本控制台探测。无 tty 接入，串口日志不受影响。 */
    serial_puts_line("[vga] probing VGA text window at 0xB8000 ...");
    const bool vga_ok = wenkernel::vga::init();
    serial_write_str("[vga] text window -> ");
    serial_write_str(vga_ok ? "PASS" : "SKIP (absent)");
    serial_write_str("\r\n");

    /* M9.13：模块子系统前移至此（Rust 堆已就绪，早于 net/accel 自测、
     * device_init 的 Guardian 首次使用与 WRC enable）。先建 kallsyms 与
     * 导出桥，再加载嵌入的三个子系统模块（guardian / accel / wrc），
     * trampoline 的 ops 表随后生效；加载失败时各子系统走降级路径。 */
    serial_puts_line("[mod] initializing module subsystem (kallsyms + ELF64 loader) ...");
    wenkernel_kallsyms_init();
    wenkernel_module_exports_init();

    /* M29：Linux .ko 加载自测（低地址恒等映射分配 + .modinfo/__this_module/
     * init_module + printk/kmalloc 导出）。放在子系统模块之前，失败时不会
     * 与 guardian/accel/wrc 的 FAIL 混在一起。 */
#if WENKERNEL_SELFTEST
    {
        serial_puts_line(
            "[mod] linux .ko loader selftest (embedded wenko_hello.ko) ...");
        /* M29 修正：Linux 模块的 init_module 在 Linux 上运行于开中断的进程
         * 上下文，wenko_hello 用 jiffies 自旋等自己的 timer/work 跑完，而
         * jiffies 由时钟中断推进。kmain 此时仍是 cli（sched_start 之前），
         * 中断不开则滴答停摆、自旋永不退出。这里临时开中断，测完按入口 IF
         * 恢复，不改变后续初始化依赖的关中断状态。 */
        unsigned long iflags = 0;
        __asm__ volatile("pushfq; popq %0; sti" : "=r"(iflags)::"memory");
        const bool linux_ko_ok = wenkernel_linux_module_selftest();
        if ((iflags & 0x200ul) == 0) {
            __asm__ volatile("cli" ::: "memory");
        }
        serial_write_str("[mod] linux .ko selftest -> ");
        serial_write_str(linux_ko_ok ? "PASS" : "FAIL");
        serial_write_str("\r\n");
    }
#endif /* WENKERNEL_SELFTEST */

    {
        const long long mod_guardian_rc =
            wenkernel_module_load(_binary_guardian_ko_start,
                                  static_cast<unsigned long long>(
                                      _binary_guardian_ko_end -
                                      _binary_guardian_ko_start));
        const long long mod_accel_rc =
            wenkernel_module_load(_binary_accel_ko_start,
                                  static_cast<unsigned long long>(
                                      _binary_accel_ko_end -
                                      _binary_accel_ko_start));
        const long long mod_wrc_rc =
            wenkernel_module_load(_binary_wrc_ko_start,
                                  static_cast<unsigned long long>(
                                      _binary_wrc_ko_end -
                                      _binary_wrc_ko_start));
        const bool mod_guardian_ok = mod_guardian_rc == 0;
        const bool mod_accel_ok = mod_accel_rc == 0;
        const bool mod_wrc_ok = mod_wrc_rc == 0;
        serial_write_str("[mod] subsystem modules guardian/accel/wrc -> ");
        serial_write_str(
            (mod_guardian_ok && mod_accel_ok && mod_wrc_ok) ? "PASS" : "FAIL");
        serial_write_str(" (guardian=");
        serial_write_str(mod_guardian_ok ? "up" : "down");
        serial_write_str(", accel=");
        serial_write_str(mod_accel_ok ? "up" : "down");
        serial_write_str(", wrc=");
        serial_write_str(mod_wrc_ok ? "up" : "down");
        serial_write_str(")\r\n");

        /* 加载器只回负 errno、本身不打印任何东西（wenkernel_module_load ->
         * module.rs::load）。不在这里把返回值打出来的话，三个模块全 down 时
         * 串口日志里没有任何可定位的信息，下游 [guardian]/[net] accelerator/
         * [wrc] 那一串 FAIL 也看不出是同一根因。 */
        const auto print_mod_rc = [](long long rc) {
            if (rc < 0) {
                serial_write_str("-");
                serial_write_dec(static_cast<unsigned long long>(-rc));
            } else {
                serial_write_dec(static_cast<unsigned long long>(rc));
            }
        };
        serial_write_str("[mod] load results: guardian=");
        print_mod_rc(mod_guardian_rc);
        serial_write_str(", accel=");
        print_mod_rc(mod_accel_rc);
        serial_write_str(", wrc=");
        print_mod_rc(mod_wrc_rc);
        serial_write_str(" (0=ok; 8=ENOEXEC 2=ENOENT 符号未导出 "
                         "95=ENOTSUP 重定位 12=ENOMEM 22=EINVAL 5=EIO init)\r\n");
        if (!(mod_guardian_ok && mod_accel_ok && mod_wrc_ok)) {
            serial_write_str("[mod] NOTE: 子系统模块未加载时，[guardian] selftest、"
                             "[net] accelerator self-test 与 [wrc] 四行 FAIL 都是"
                             "同一条根因的下游，不是独立故障\r\n");
        }
    }

    /* ：链路层必须在 device_init() 之前初始化，驱动 probe 时注册接口。 */
    serial_puts_line("[net] initializing ethernet link layer (loopback) ...");
    bool net_link_ok = wenkernel::net::init();
    serial_write_str("[net] link layer -> ");
    serial_write_str(net_link_ok ? "PASS" : "FAIL");
    serial_write_str(" (ifaces=");
    serial_write_dec(wenkernel::net::if_count());
    serial_write_str(", links=");
    serial_write_dec(wenkernel::net::link_up_count());
    serial_write_str(")\r\n");

    /* ：无线子系统在驱动 probe 之前就绪，无线驱动经 wifi::register_dev
     * 注册为普通 NetInterface。无真实硬件时仅初始化，不注册接口。 */
    const bool wifi_init_ok = wenkernel::wifi::init();
    serial_write_str("[wifi] subsystem init -> ");
    serial_write_str(wifi_init_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    /* M9.12：网络加速器自测（假驱动，多队列/满队列/DMA 生命周期/回退）。 */
#if WENKERNEL_SELFTEST
    const bool net_accel_ok =
        net_link_ok && wenkernel::net::accel::selftest();
    serial_write_str("[net] accelerator self-test -> ");
    serial_write_str(net_accel_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */

    wenkernel::virtio::register_blk_driver();
    wenkernel::virtio::register_net_driver();
    wenkernel::virtio::register_rng_driver();
    wenkernel::virtio::register_input_driver();
    wenkernel::virtio::register_gpu_driver();
    /* M23：virtio-snd（PCI 0x1AF4:0x1059），无设备时不命中。 */
    wenkernel::virtio::register_snd_driver();
    /* M11.13：virtio-fs（PCI 0x1AF4:0x105A），无设备时不命中。 */
    wenkernel::virtio::register_fs_driver();
    /* M20.4：virtio-9p（PCI 0x1AF4:0x1009/0x1049），无设备时不命中。 */
    wenkernel::virtio::register_9p_driver();
    wenkernel::ahci::register_driver();
    wenkernel::ide::register_driver();
    wenkernel::nvme::register_driver();
    wenkernel::e1000::register_driver();
    /* M11.10：xHCI（class 0x0C/0x03/0x30）；无控制器时 probe 不命中。 */
    wenkernel::usb::register_driver();
    serial_puts_line("[dev] registering PCI devices and probing drivers ...");
    bool dev_ok = wenkernel::device::device_init();
    serial_write_str("[dev] device model -> ");
    serial_write_str(dev_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    /* M9.15：virtio-input 键盘（QEMU `-device virtio-keyboard-pci`）。
     * 无设备时 SKIP；有设备时验证键码/修饰键/Ctrl 译码与队列挂载。 */
#if WENKERNEL_SELFTEST
    const int input_st = wenkernel::virtio::input_selftest();
    serial_write_str("[virtio] input self-test -> ");
    serial_write_str(input_st > 0 ? "PASS" : (input_st < 0 ? "SKIP" : "FAIL"));
    serial_write_str("\r\n");

    /* M11.13：virtio-fs 设备探测（无设备 SKIP；FUSE 协议由 Rust 侧实现）。 */
    const int virtiofs_st = wenkernel::virtio::fs_selftest();
    serial_write_str("[virtiofs] device -> ");
    serial_write_str(virtiofs_st > 0 ? "PASS" : "SKIP");
    serial_write_str("\r\n");

    /* M20.4：virtio-9p 传输层自测（发一条 Tversion 并校验 Rversion）。
     * 无 virtio-9p 设备时 SKIP；有设备但协议失败才是 FAIL。 */
    {
        const int p9_st = wenkernel::virtio::virtio_9p_selftest();
        serial_write_str("[9p] transport -> ");
        serial_write_str(p9_st > 0 ? "PASS" : (p9_st < 0 ? "SKIP" : "FAIL"));
        serial_write_str("\r\n");
    }
#endif /* WENKERNEL_SELFTEST */

    /* M11.2：DRM/KMS-lite（virtio-gpu 优先、fbcon 32bpp 兜底）。
     * 必须在设备 probe 之后（后端就绪）、devfs 挂载之前（card0 可见性）。 */
    wenkernel::drm::init();
#if WENKERNEL_SELFTEST
    const int drm_st = wenkernel::drm::selftest();
    serial_write_str("[drm] self-test -> ");
    if (drm_st > 0) {
        serial_write_str("PASS");
    } else if (drm_st < 0) {
        serial_write_str("SKIP");
    } else {
        serial_write_str("FAIL");
    }
    serial_write_str("\r\n");

    const bool guardian_ok = wenkernel::guardian::selftest();
    serial_write_str("[guardian] self-test -> ");
    serial_write_str(guardian_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */
    wenkernel::guardian::log_summary();

    /* M9.14：中断驱动化基础设施自测（无硬件依赖，每次 boot 全跑）。 */
#if WENKERNEL_SELFTEST
    const bool msi_st = wenkernel::arch::msi_selftest();
    serial_write_str("[msi] core self-test -> ");
    serial_write_str(msi_st ? "PASS" : "FAIL");
    serial_write_str("\r\n");
    const bool irqwait_st = wenkernel::irq::irqwait_selftest();
    serial_write_str("[irqwait] self-test -> ");
    serial_write_str(irqwait_st ? "PASS" : "FAIL");
    serial_write_str("\r\n");
    const bool bh_st = wenkernel::irq::bh_selftest();
    serial_write_str("[bh] self-test -> ");
    serial_write_str(bh_st ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */

    /* 块设备验收（默认关闭；QEMU 用 grub 的 "QEMU device test" 菜单或 cmdline
     * `wenkernel_blk_selftest=1` 显式开启）。selftest 已改为无损（blk 层共享的
     * blk_selftest_rw：对最后一个 LBA 读原内容 → 写 pattern → 比对 → 写回原
     * 内容 → 比对），对真机 OS 盘开启也不会毁 GPT 备份头；`wenkernel_blk_fault=1`
     * 注入一次 I/O 错误，验证 Guardian recover -> 驱动 reset 后设备仍可读。 */
#if WENKERNEL_SELFTEST
    char blk_selftest_flag[8] = {0};
    if (cmdline_find_value(bp, "wenkernel_blk_selftest", blk_selftest_flag,
                           sizeof(blk_selftest_flag)) &&
        blk_selftest_flag[0] == '1') {
        int rc = wenkernel::virtio::blk_selftest();
        serial_write_str("[virtio] blk self-test -> ");
        serial_write_str(rc > 0 ? "PASS" : (rc < 0 ? "SKIP" : "FAIL"));
        serial_write_str("\r\n");
        rc = wenkernel::ahci::selftest();
        serial_write_str("[sata] self-test -> ");
        serial_write_str(rc > 0 ? "PASS" : (rc < 0 ? "SKIP" : "FAIL"));
        serial_write_str("\r\n");
        rc = wenkernel::ide::selftest();
        serial_write_str("[ide] self-test -> ");
        serial_write_str(rc > 0 ? "PASS" : (rc < 0 ? "SKIP" : "FAIL"));
        serial_write_str("\r\n");
        rc = wenkernel::nvme::selftest();
        serial_write_str("[nvme] self-test -> ");
        serial_write_str(rc > 0 ? "PASS" : (rc < 0 ? "SKIP" : "FAIL"));
        serial_write_str("\r\n");
    }

    char blk_fault_flag[8] = {0};
    if (cmdline_find_value(bp, "wenkernel_blk_fault", blk_fault_flag,
                           sizeof(blk_fault_flag)) &&
        blk_fault_flag[0] == '1') {
        const int rc = wenkernel::blk::blk_fault_recover_selftest();
        serial_write_str("[blk] fault recover self-test -> ");
        serial_write_str(rc > 0 ? "PASS" : (rc < 0 ? "SKIP" : "FAIL"));
        serial_write_str("\r\n");
    }
#endif /* WENKERNEL_SELFTEST */

    /* M14.1：MBR/GPT 分区表解析。必须晚于所有块设备驱动的 probe（设备已注册），
     * 早于根挂载（`root=/dev/vda2` 按名字解析槽位）与 swap 启用。整盘裸设备
     * （无分区表）保持既有行为，不产生任何新设备。 */
    {
#if WENKERNEL_SELFTEST
        serial_write_str("[blk] partition parser self-test -> ");
        serial_puts_line(wenkernel::blk::part_selftest() ? "PASS" : "FAIL");
#endif
        const unsigned parts = wenkernel::blk::part_scan_all();
        serial_write_str("[blk] partitions -> ");
        serial_write_dec(parts);
        serial_write_str(parts > 0 ? "\r\n" : " (none; whole disks only)\r\n");
    }

#if WENKERNEL_SELFTEST
    /* M14.5：块设备身份解析（root=UUID/LABEL/PARTUUID/PARTLABEL）。自测在
     * 内存盘上构造 ext2/FAT 超级块与人工分区身份，不碰真实磁盘。 */
    serial_write_str("[blk] blkid self-test -> ");
    serial_puts_line(wenkernel::blk::blkid_selftest() ? "PASS" : "FAIL");

    /* M14.2：FAT 后端自测。在临时内存盘上就地格式化（FAT16 + FAT12 两遍），
     * 再走一遍创建/写入/读回/readdir/长名/子目录扩容/改名/截断/删除。
     * 完全不碰真实磁盘，所以无条件运行。 */
    serial_write_str("[vfat] backend self-test -> ");
    serial_puts_line(wenkernel_fat_selftest() ? "PASS" : "FAIL");
#endif /* WENKERNEL_SELFTEST */

    /* M14.3：loop 设备自测的镜像文件建在 tmpfs 根上，必须等 `vfs_init()` +
     * tmpfs 注册之后才能跑——它原先放在这里（块设备自测段内），此时根文件
     * 系统还不存在，`open("/loop-selftest.img", O_CREAT)` 必然失败，所以每次
     * boot 都打 SKIP。现移到 `[vfs] mounting tmpfs at /` 之后（见该处）。 */

    /* ：先验证与硬件无关的 loopback 链路，再验证 virtio-net 的真实 TX。 */
    serial_write_str("[net] interfaces after probe: ifaces=");
    serial_write_dec(wenkernel::net::if_count());
    serial_write_str(", links=");
    serial_write_dec(wenkernel::net::link_up_count());
    serial_write_str("\r\n");


    /* ：virtio-rng（熵源）与 e1000（8254x 以太网）批次的运行期验证。 */


    /* 第二批：AHCI/IDE 检测与 virtio-gpu 自测（设备缺失时 SKIP）。 */
    /* ：NVMe（Surface 真机盘；QEMU `-device nvme`）。 */

    /* ：IPv4/ARP/UDP。协议栈在设备 probe 之后初始化，给首个物理
     * 接口配置 QEMU user-net 的静态地址；无网卡时只保留 loopback。 */
    serial_puts_line("[net] initializing IPv4/ARP/UDP stack ...");
    const bool ipv4_init_ok = wenkernel::net::ipv4_init();
    serial_write_str("[net] ipv4 stack -> ");
    serial_write_str(ipv4_init_ok ? "PASS" : "FAIL");
    serial_write_str(" (ifaces=");
    serial_write_dec(wenkernel::net::if_count());
    serial_write_str(", links=");
    serial_write_dec(wenkernel::net::link_up_count());
    serial_write_str(")\r\n");

    /* M10.20：DHCP 客户端报文构造/解析单元自测（不发包、不依赖设备）。 */
#if WENKERNEL_SELFTEST
    const int dhcp_st = wenkernel::net::dhcp_selftest();
    serial_write_str("[dhcp] self-test -> ");
    serial_write_str(dhcp_st > 0 ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    /* M10.24：ICMP echo 代答 + raw socket（loopback，不依赖物理链路）。 */
    const int icmp_st = wenkernel::net::icmp_selftest();
    serial_write_str("[net] icmp self-test -> ");
    serial_write_str(icmp_st > 0 ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */

    /* M35：IPv6（链路本地/RA/邻居发现/ICMPv6/UDP6）。 */
    const bool ipv6_init_ok = wenkernel::net::ipv6_init();
    serial_write_str("[net] ipv6 stack -> ");
    serial_write_str(ipv6_init_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

#if WENKERNEL_SELFTEST
    const int ipv6_st = wenkernel::net::ipv6_selftest();
    serial_write_str("[net] ipv6 self-test -> ");
    serial_write_str(ipv6_st > 0 ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */

    /* M10.17 DNS 排查结论（已收敛，探针移除）：musl 报 EAI_AGAIN 而内核
     * 收发正常，根因是 QEMU slirp 转发的宿主 DNS 偶发慢过 musl 默认 5s
     * 超时；镜像侧 resolv.conf 已注入 options timeout:30 attempts:5。 */


    /* ：串口 TTY 行规程。必须在 IRQ 核心就绪后、调度器启动前注册 RX IRQ。 */
    serial_puts_line("[tty] initializing serial console line discipline ...");
    bool tty_ok = wenkernel::tty::init(bp);
    serial_write_str("[tty] console init -> ");
    serial_write_str(tty_ok ? "PASS" : "FAIL (input disabled, log output continues)");
    serial_write_str("\r\n");

    /* M22：pty 槽表清零。不依赖任何设备——/dev/ptmx 的 open 才分配实例。 */
    serial_puts_line("[pty] initializing pseudo-terminal pool (16 slots) ...");
    wenkernel::pty::init();

    /* ：FPU 策略必须在 sched_init 之前确定（idle 槽也要初始化）。 */
    serial_puts_line("[fpu] detecting x87/SSE/FXSR and per-task context ...");
    bool fpu_ok = wenkernel::arch::fpu::init();
    serial_write_str("[fpu] context policy -> ");
    serial_write_str(fpu_ok ? "PASS (enabled)" : "PASS (disabled)");
    serial_write_str("\r\n");

    /* M12：命名空间与 cgroup 必须在任务创建前就绪——task_created 会读
     * nsproxy 与 cg[] 槽位，提前创建避免首个任务走 nullptr 退化路径。
     * 两者都是幂等初始化。 */
    serial_puts_line("[ns] creating default namespaces (uts/ipc/mnt/pid/net/user/cgroup/time) ...");
    wenkernel_ns_init();
    serial_puts_line("[cgroup] creating unified (v2) root hierarchy ...");
    wenkernel_cgroup_init();

    serial_puts_line("[sched] bringing up EEVDF scheduler ...");
    wenkernel::sched::sched_init();
    serial_write_str("[sched] created ");
    serial_write_dec(wenkernel::sched::task_live_count());
    serial_puts_line(" kernel threads; starting preemption ...");

    wenkernel::sched::sched_start();

    while (wenkernel::sched::task_live_count() > 0) {
        __asm__ volatile("hlt");
    }
    serial_puts_line("[sched] all kernel threads finished");

#if WENKERNEL_SELFTEST
    const bool wrc_selftest_ok = wenkernel::wrc::selftest();
    serial_write_str("[wrc] core self-test -> ");
    serial_write_str(wrc_selftest_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */
    /* selftest 结尾会 re-init 并保留并发用例的组/配额状态，这里不能用
     * init() 判定控制器可用（必返回 AlreadyInitialized）；ready() 即就绪。 */
    const bool wrc_init_ok =
        wenkernel::wrc::ready() || wenkernel::wrc::init() == wenkernel::wrc::WrcOk;
    serial_write_str("[wrc] controller -> ");
    serial_write_str(wrc_init_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    const bool wrc_account_ok =
        wrc_init_ok && wenkernel::wrc::account::enable();
    serial_write_str("[wrc] accounting hooks -> ");
    serial_write_str(wrc_account_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#if WENKERNEL_SELFTEST
    const bool wrc_account_selftest_ok =
        wrc_account_ok && wenkernel::wrc::account::selftest();
    serial_write_str("[wrc] accounting self-test -> ");
    serial_write_str(wrc_account_selftest_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    /* M16.1：内存管理新面自测（pgref 引用计数 / RMAP 反向映射 / VMA 属性表 /
     * 页缓存）。全部自带假数据，不依赖磁盘；pagecache 用内存假后端。 */
    serial_write_str("[pgref] self-test -> ");
    serial_puts_line(wenkernel::mm::pgref_selftest() ? "PASS" : "FAIL");
    serial_write_str("[rmap] self-test -> ");
    serial_puts_line(wenkernel::mm::rmap_selftest() ? "PASS" : "FAIL");
    serial_write_str("[ksm] self-test -> ");
    serial_puts_line(wenkernel::mm::ksm_selftest() ? "PASS" : "FAIL");
    serial_write_str("[mmrange] self-test -> ");
    serial_puts_line(wenkernel::mm::mmrange_selftest() ? "PASS" : "FAIL");
    /* M17：THP 自测（建/查/拆/折叠/销毁 + 整块回收）。必须在 kmain 上下文跑，
     * 此处调度器未就绪，huge_selftest 不创建 khugepaged 线程。 */
    serial_write_str("[huge] self-test -> ");
    serial_puts_line(wenkernel::mm::huge_selftest() ? "PASS" : "FAIL");
    /* M18：userfaultfd 自测（ctx 池、API 协商、独立根上的注册/零页/UFFD 写
     * 保护/解注册、无注册时 #PF 钩子放行）。此处调度器未就绪，自测不阻塞。 */
    serial_write_str("[uffd] self-test -> ");
    serial_puts_line(wenkernel::mm::userfaultfd_selftest() ? "PASS" : "FAIL");
    serial_write_str("[pcache] self-test -> ");
    serial_puts_line(wenkernel::pcache::selftest() ? "PASS" : "FAIL");
#endif /* WENKERNEL_SELFTEST */

    serial_puts_line("[syscall] installing SYSCALL/SYSRET MSRs (dual ABI) ...");
    wenkernel::arch::syscall_init();
    serial_write_str("[syscall] LSTAR=");
    serial_write_hex(wenkernel::arch::syscall_entry_address());
    serial_write_str("\r\n");

#if WENKERNEL_SELFTEST
    /* M10.33：恢复两条被 a975513 摘掉的自测——tty 行规程自测的 M10.33 段
     * 依赖 current() 的 pgid/sid（前台组/控制会话校验），syscall 号表自测的
     * M10.33 段依赖组投递与 ioctl TIOCSPGRP/TIOCGPGRP，两者都必须在调度器
     * 启动、内核任务上下文有效之后运行（原位置在 sched_init 之前，届时
     * wenkernel_task_pgid() 为 0 会让前台组断言必 FAIL）。失败只打 FAIL 行，
     * 不阻断启动。 */
    serial_puts_line("[tty] running line-discipline self-test (line/edit/EOF/ISIG/pgrp) ...");
    serial_puts_line("[syscall] running dual-ABI dispatch self-test ...");
    /* 见 kmain 前的 selftest_thread_run 注释：两条自测的 pgrp/组投递段
     * 要求 current() 是有 pid 的内核任务，dist 模式下 kmain 上下文是
     * idle（pid 0），故放进内核线程跑并等它退出（drain 循环），随后
     * 再打印两条结果。线程创建失败时原地降级直跑（结果大概率 FAIL，
     * 但不阻断启动）。 */
    s_selftest_tty_ok = false;
    s_selftest_syscall_ok = false;
    s_selftest_ns_ok = false;
    s_selftest_cgroup_ok = false;
    s_selftest_pty_ok = false;
    if (wenkernel::sched::task_create_kernel(selftest_thread_run, nullptr, "selftest", 0) != nullptr) {
        while (wenkernel::sched::task_live_count() > 0) {
            __asm__ volatile("hlt");
        }
    } else {
        selftest_thread_run(nullptr);
    }
    serial_write_str("[tty] line-discipline self-test -> ");
    serial_write_str(s_selftest_tty_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    serial_write_str("[syscall] self-test -> ");
    serial_write_str(s_selftest_syscall_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");

    /* M12：命名空间与 cgroup 自测（在线程里跑，需任务上下文）。 */
    serial_write_str("[ns] self-test -> ");
    serial_write_str(s_selftest_ns_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
    serial_write_str("[cgroup] self-test -> ");
    serial_write_str(s_selftest_cgroup_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
    serial_write_str("[pty] self-test -> ");
    serial_write_str(s_selftest_pty_ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */

    serial_puts_line("[vfs] mounting tmpfs at / ...");
    wenkernel::vfs::vfs_init();
    if (wenkernel_tmpfs_register()) {
        /* M20.8：把 blk_register 交给 Rust 侧的 RBD 客户端（ceph.rs）。
         * 钩子必须在任何 rbd attach 之前装好；只是存一个函数指针，
         * 没有设备也不会做任何事。 */
        wenkernel_blk_install_rbd_hook();
#if WENKERNEL_SELFTEST
        /* M14.3：loop 设备自测（镜像文件 = tmpfs 上的一个普通文件）。必须
         * 在根 tmpfs 挂好之后，且要在磁盘根替换根之前跑——否则镜像文件所在
         * 的超级块会被换掉，重新打开读回那一步就找不到文件了。 */
        wenkernel::blk::loop_selftest();
        /* M19：进程记账自测（在根 tmpfs 上建 /acct-selftest.log，写一条
         * 合成 acct_v3 记录并读回校验；必须在根文件系统可用之后）。 */
        serial_write_str("[acct] self-test -> ");
        serial_puts_line(wenkernel::sched::acct_selftest() ? "PASS" : "FAIL");
        /* M20.1：overlayfs 自测（tmpfs 上建 lower/upper/merge 三个目录，
         * 跑「下层遮蔽 → 写入 copy-up → 删除白障」全链）。必须紧跟在根
         * tmpfs 挂载之后、磁盘根替换根之前——自测目录就建在根 tmpfs 上，
         * 换根后那三条路径会落到别的超级块里。 */
        {
            const int ovl_st = wenkernel_overlay_selftest();
            serial_write_str("[overlay] self-test -> ");
            serial_write_str(ovl_st > 0 ? "PASS" : (ovl_st < 0 ? "SKIP" : "FAIL"));
            serial_write_str("\r\n");
        }
        /* M20：新文件系统后端自测。全部在根 tmpfs 上建临时挂载点，
         * 所以必须排在磁盘根替换根之前。只读后端各自构造内存镜像并
         * 经 wenkernel_blk_testimage_register 注册后挂载，跑完自行 release。 */
        {
            struct FsSelfTest {
                const char* name;
                int (*fn)(void);
            };
            const FsSelfTest cases[] = {
                {"squashfs", wenkernel_squashfs_selftest},
                {"erofs", wenkernel_erofs_selftest},
                {"btrfs", wenkernel_btrfs_selftest},
                {"f2fs", wenkernel_f2fs_selftest},
                {"xfs", wenkernel_xfs_selftest},
                {"9p", wenkernel_ninep_selftest},
                {"nfs", wenkernel_nfs_selftest},
                {"cifs", wenkernel_cifs_selftest},
                {"crypto", wenkernel_crypto_selftest},
                {"ext4-csum", wenkernel_ext4_csum_selftest},
                {"acl", wenkernel_acl_selftest},
                {"rbd", wenkernel_rbd_selftest},
            };
            /* 自测会故意喂坏镜像/坏协议走拒绝分支，Rust 侧的 klog! 只用于
             * 失败定位；这里在自测区间静默，结果仍由下方汇总行报告。 */
            wenkernel_klog_set_quiet(1);
            for (const FsSelfTest& c : cases) {
                const int st = c.fn();
                serial_write_str("[");
                serial_write_str(c.name);
                serial_write_str("] self-test -> ");
                serial_write_str(st > 0 ? "PASS" : (st < 0 ? "SKIP" : "FAIL"));
                serial_write_str("\r\n");
            }
            wenkernel_klog_set_quiet(0);
        }
#endif /* WENKERNEL_SELFTEST */
        /* hostfwd 验收：有物理链路时在 guest:46200 常驻一个
         * 单连接回显服务；主机通过 WENKERNEL_TCP_HOSTFWD=46200 连接。 */
        if (wenkernel::net::link_up_count() > 0) {
            const int echo = wenkernel::net::socket_echo_start(46200);
            serial_write_str("[net] tcp echo service 0.0.0.0:46200 -> ");
            serial_write_str(echo >= 0 ? "PASS" : "FAIL");
            serial_write_str("\r\n");
        } else {
            serial_puts_line("[net] tcp echo service -> SKIP (no link)");
        }

        /* M10.11/M14.5：磁盘根挂载。root= 说明符（`/dev/<名>`、`UUID=`、
         * `LABEL=`、`PARTUUID=`、`PARTLABEL=` 与 `/dev/disk/by-*` 别名）统一
         * 由 blkid 解析成块设备槽位；ext2 后端替换根 superblock（原 tmpfs 根
         * 被丢弃，dcache 清空）；M10.14 的 `rw` 形态改为 ext2 整树克隆进
         * tmpfs 后重挂根（可写 RAM 根，写不持久化）。成功后 devfs/procfs 照常
         * 挂载，init 从磁盘根 exec，且 initramfs/alpine 灌入被跳过；设备缺席/
         * 身份未命中/ext2 魔数不符/mount 或克隆失败时清 g_root_blk/g_root_dev
         * 回退 initramfs 根（本段必须先于 initramfs 段执行，否则失败后无灌入
         * 可回退）。 */
        if (g_root_dev[0] != 0) {
            char root_name[24] = {0};
            bool by_identity = false;
            const int slot = wenkernel::blk::root_resolve(
                g_root_dev, root_name, sizeof(root_name), &by_identity);
            serial_write_str("[rootfs] disk root device ");
            if (by_identity) {
                serial_write_str(g_root_dev);
                if (slot >= 0) {
                    /* 身份形态补上解析结果。 */
                    serial_write_str(" -> /dev/");
                    serial_write_str(root_name);
                }
            } else {
                /* 名字形态保持 M10.11 的日志格式（裸名也补 /dev/），
                 * test-qemu.sh 的 diskroot 用例按它做断言。 */
                const char* nm = g_root_dev;
                if (nm[0] == '/' && nm[1] == 'd' && nm[2] == 'e' && nm[3] == 'v' &&
                    nm[4] == '/') {
                    nm += 5;
                }
                serial_write_str("/dev/");
                serial_write_str(nm);
            }
            if (slot < 0) {
                /* 一块盘都没有 ≠ 配错设备：前者是没挂盘（正常回退 initramfs），
                 * 后者才是配置/驱动问题。别把两种情况都打成 FAIL。 */
                const unsigned nblk = wenkernel_blk_count();
                serial_puts_line(nblk == 0 ? " -> SKIP (no block devices)"
                                           : " -> FAIL (no matching block device)");
                if (nblk != 0) {
                    /* 身份未命中时把每个设备的 UUID/卷标/分区身份打出来，
                     * 真机上不用再猜是拼写错还是根本没探测到。 */
                    wenkernel::blk::blkid_log_devices();
                }
                g_root_dev[0] = 0;
            } else {
                /* M14.2：rootfstype 决定后端；缺省/unsupported 时 ext2 魔数不符
                 * 再试 FAT —— U 盘上的 ESP 是 FAT，不该因为没写 rootfstype 就
                 * 起不来。FAT 根只有写直达形态（没有 RAM 克隆）。 */
                const unsigned bslot = static_cast<unsigned>(slot);
                bool use_vfat = false;
                bool fs_ok = false;
                if (g_root_fs_vfat) {
                    use_vfat = true;
                    fs_ok = wenkernel_fat_probe(bslot);
                    if (!fs_ok) {
                        serial_puts_line(" -> FAIL (not a FAT filesystem)");
                    }
                } else {
                    /* 注意：这个接口名为 selftest，但实际是探测 ext2 超级块
                     * 魔数（根挂载路径必需），不属于 WENKERNEL_SELFTEST 开关。 */
                    fs_ok = wenkernel_ext2_selftest(bslot);
                    if (!fs_ok) {
                        if (wenkernel_fat_probe(bslot)) {
                            use_vfat = true;
                            fs_ok = true;
                            serial_puts_line(" -> ext2 magic absent; using vfat backend");
                        } else {
                            serial_puts_line(" -> FAIL (neither ext2 nor FAT)");
                        }
                    }
                }
                if (!fs_ok) {
                    g_root_dev[0] = 0;
                } else {
                g_root_blk = slot;
                int mrc;
                const char* how;
                if (use_vfat) {
                    if (g_root_rw) {
                        /* FAT 写直达：没有日志可拒，失败即真的挂不上。 */
                        mrc = wenkernel_fat_mount_root(bslot, 1);
                        how = "vfat writable disk root (write-through)";
                        if (mrc != 0) {
                            serial_puts_line(" -> rw mount refused, falling back to read-only vfat");
                            mrc = wenkernel_fat_mount_root(bslot, 0);
                            how = "vfat read-only (rw fallback)";
                        }
                    } else {
                        mrc = wenkernel_fat_mount_root(bslot, 0);
                        how = "vfat read-only";
                    }
                } else if (g_root_rw) {
                    /* M11.3/M11.12：优先可写磁盘根（写直达落盘）。带 journal 的
                     * 卷由 prepare_rw 先装载/重放 jbd2 日志，日志不可用或卷带写
                     * 路径不维护的特性位（metadata_csum/64bit/meta_bg）时返回
                     * -EROFS，这里回退 RAM 克隆（M10.14 语义），最后只读。 */
                    mrc = wenkernel_ext2_mount_root_rw(static_cast<unsigned>(slot));
                    how = "ext2/ext4 writable disk root (write-through)";
                    if (mrc != 0) {
                        serial_puts_line(" -> rw mount refused, falling back to RAM clone");
                        mrc = wenkernel_ext2_clone_to_tmpfs(static_cast<unsigned>(slot));
                        how = "ext2 -> tmpfs RAM root, writable (fallback)";
                        if (mrc != 0) {
                            serial_puts_line(" -> clone FAIL, falling back to read-only ext2");
                            mrc = wenkernel_ext2_mount_root(static_cast<unsigned>(slot));
                            how = "ext2 read-only, clone fallback";
                        }
                    }
                } else {
                    mrc = wenkernel_ext2_mount_root(static_cast<unsigned>(slot));
                    how = "ext2 read-only";
                }
                serial_write_str(" -> ");
                serial_write_str(mrc == 0 ? "PASS" : "FAIL");
                serial_write_str(" (");
                serial_write_str(how);
                serial_write_str(", blk slot ");
                serial_write_dec(static_cast<unsigned long long>(slot));
                serial_puts_line(")");
                /* M11.15：可写磁盘根的端到端写回归（cmdline 显式开启）。只读
                 * 挂载/克隆形态返回 SKIP——写路径没有可写的落盘位置可验。 */
#if WENKERNEL_SELFTEST
                if (mrc == 0) {
                    char fs_flag[8] = {0};
                    if (cmdline_find_value(bp, "wenkernel_fs_selftest", fs_flag,
                                           sizeof(fs_flag)) &&
                        fs_flag[0] == '1') {
                        const int st = disk_write_selftest();
                        serial_write_str("[ext2] fs write self-test -> ");
                        serial_puts_line(st < 0 ? "SKIP (read-only mount)"
                                                : (st > 0 ? "PASS" : "FAIL"));
                    }
                }
#endif /* WENKERNEL_SELFTEST */
                if (mrc != 0) {
                    g_root_blk = -1;
                    g_root_dev[0] = 0;
                }
                }
            }
        }

        /* M16.1：页缓存回写线程 kflushd。与 kswapd 一样必须在调度器起来之后
         * 创建；脏页回写是后台行为，不依赖 swap 是否存在。 */
        wenkernel::pcache::start_flush_thread();

        /* M11.4：swap 分区启用。swap=<name>（可带 /dev/ 前缀）按名匹配已注册
         * 块设备槽位，首个 512B 为头部（magic "WENKERN1" + slot 数），缺席时
         * 首次挂载就地格式化（无 mkswap 工具）。必须位于块设备探测之后——
         * 挂在此处（磁盘根段之后）；失败不阻断启动（swap 是可选设施）。 */
        if (g_swap_dev[0] != 0) {
            const char* swname = g_swap_dev;
            if (g_swap_dev[0] == '/' && g_swap_dev[1] == 'd' && g_swap_dev[2] == 'e' &&
                g_swap_dev[3] == 'v' && g_swap_dev[4] == '/') {
                swname = g_swap_dev + 5;
            }
            unsigned sw_len = 0;
            while (swname[sw_len]) {
                sw_len++;
            }
            int sw_slot = -1;
            const unsigned sw_nblk = wenkernel_blk_count();
            for (unsigned i = 0; i < sw_nblk; i++) {
                char nm[24] = {0};
                unsigned long long secs = 0;
                unsigned ssz = 0;
                if (wenkernel_blk_info(i, nm, sizeof(nm), &secs, &ssz) == 0) {
                    unsigned j = 0;
                    while (j < sizeof(nm) && nm[j] != 0 && nm[j] == swname[j]) {
                        j++;
                    }
                    if (j == sw_len && (j >= sizeof(nm) || nm[j] == 0)) {
                        sw_slot = static_cast<int>(i);
                        break;
                    }
                }
            }
            if (sw_slot < 0) {
                serial_puts_line("[swap] no such block device -> FAIL");
            } else {
                serial_write_str("[swap] init on /dev/");
                serial_write_str(swname);
                serial_write_str(" -> ");
                const bool sw_ok = wenkernel::mm::swap_init(static_cast<unsigned>(sw_slot));
                serial_puts_line(sw_ok ? "PASS" : "FAIL");
                /* M11.8：swap 有了之后拉起 kswapd（水位以下批量换出）。 */
                if (sw_ok) {
                    serial_write_str("[swap] kswapd -> ");
                    serial_puts_line(wenkernel::mm::swap_start_background() ? "PASS" : "FAIL");
                }
            }
        }

        /* M10.11：磁盘根挂载成功时跳过 initramfs/alpine 灌入——根由 ext2
         * 提供；挂载失败时 g_root_blk/g_root_dev 已清零，照常走 initramfs。 */
        if (g_root_blk >= 0) {
            serial_puts_line("[initramfs] unpack -> SKIP (disk root)");
            serial_puts_line("[rootfs] alpine boot cpio -> SKIP (disk root)");
        } else {
        serial_puts_line("[initramfs] unpacking cpio archive into tmpfs root ...");
        (void)wenkernel_initramfs_init();

        /* ：可选的第二段归档（Alpine rootfs 启动层）。
         * 必须在 devfs/procfs 挂载之前解包：alpine 树自带空的 /dev、/proc，
         * 挂载点驻留独立 fs，晚于挂载解包会把 tmpfs 节点写进被遮蔽的目录。
         * 归档覆盖其同名条目（/bin/busybox、/lib/ld-musl-x86_64.so.1 改为
         * alpine 树版本）；缺席时占位对象解出 0 条目 -> SKIP。
         * ：bootloader 传入的**外部 initrd**（hdr.ramdisk_image/size）优先：
         * 校验 newc 魔数、size sanity 与直接映射覆盖范围后经 direct_map()
         * 解包；成功即**替代**嵌入段（g_alpine_entries 记外部条目数，后续
         * rootfs-boot/rootfs-tools 逻辑不变）。外部缺席/校验失败时回退嵌入段，
         * 嵌入层保留为 QEMU -kernel 直启等无 bootloader initrd 场景的回退。 */
        bool ext_initrd_ok = false;
        if (bp != nullptr) {
            const unsigned ext_phys = bp->hdr.ramdisk_image;
            const unsigned ext_size = bp->hdr.ramdisk_size;
            if (ext_size == 0 || ext_phys == 0) {
                serial_puts_line("[initrd] external initrd -> SKIP (bootloader passed none)");
            } else if (ext_size > 512u * 1024u * 1024u) {
                serial_puts_line("[initrd] external initrd -> SKIP (size exceeds 512 MiB sanity)");
            } else if (static_cast<unsigned long long>(ext_phys) + ext_size >
                       wenkernel::mm::pmm_total_bytes()) {
                serial_puts_line("[initrd] external initrd -> SKIP (beyond direct-mapped RAM)");
            } else {
                const unsigned char* ext_buf = reinterpret_cast<const unsigned char*>(
                    wenkernel::arch::direct_map(static_cast<uint64_t>(ext_phys)));
                const long long ext_n = wenkernel_initramfs_unpack_external(ext_buf, ext_size);
                if (ext_n > 0) {
                    ext_initrd_ok = true;
                    g_alpine_entries = ext_n;
                    serial_write_str("[initrd] external initrd @");
                    serial_write_hex(ext_phys);
                    serial_write_str(" len=");
                    serial_write_dec(ext_size);
                    serial_write_str(" entries -> ");
                    serial_write_dec(static_cast<unsigned long long>(ext_n));
                    serial_puts_line(" PASS");
                } else {                    serial_puts_line("[initrd] external initrd -> SKIP (not a newc cpio archive)");
                }
            }
        }
        if (!ext_initrd_ok) {
            g_alpine_entries = wenkernel_initramfs_alpine_boot_init();
        }
        serial_write_str("[rootfs] alpine boot cpio entries -> ");
        serial_write_dec(static_cast<unsigned long long>(g_alpine_entries));
        serial_write_str(g_alpine_entries > 0 ? " PASS\r\n" : " SKIP\r\n");
        }

        serial_puts_line("[devfs] mounting devfs at /dev ...");
        bool dev_m = wenkernel_devfs_register();
        serial_write_str("[devfs] mount -> ");
        serial_write_str(dev_m ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        {
            const bool con_st = wenkernel_console_selftest();
            serial_write_str("[console] user ABI self-test -> ");
            serial_write_str(con_st ? "PASS" : "FAIL");
            serial_write_str("\r\n");
        }

        serial_puts_line("[procfs] mounting procfs at /proc ...");
        bool proc_m = wenkernel_procfs_register();
        serial_write_str("[procfs] mount -> ");
        serial_write_str(proc_m ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M11.5：sysfs 必须在 devfs/procfs 之后挂载（属性内容实时生成）。 */
        serial_puts_line("[sysfs] mounting sysfs at /sys ...");
        bool sys_m = wenkernel_sysfs_register();
        serial_write_str("[sysfs] mount -> ");
        serial_write_str(sys_m ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M12：cgroup。sysfs 只读、无法在其下 mkdir，因此统一层级（v2）挂
         * 在 /cgroup，v1 各控制器挂 /cgroup1/<controller>——Linux 惯例的
         * /sys/fs/cgroup 需要可写 sysfs（记偏差，见 docs/cgroup.md）。 */
        {
            /* 磁盘根是持久的：上一轮挂载已建过 /cgroup 与 /cgroup1/*，所以
             * mkdir 返回 -EEXIST 视为成功（此前只看 ==0，导致第二轮启动
             * 两个 cgroup 挂载都误报 FAIL 且根本没挂上）。 */
            const int cg_mk = wenkernel_vfs_mkdir("/cgroup");
            bool cg_ok = (cg_mk == 0 || cg_mk == -WENKERNEL_EEXIST);
            if (cg_ok) {
                void* sb = wenkernel_cgroup_make_sb(2, nullptr);
                cg_ok = sb != nullptr && wenkernel_vfs_mount("/cgroup", sb) == 0;
            }
            serial_write_str("[cgroup] mount cgroup2 at /cgroup -> ");
            serial_write_str(cg_ok ? "PASS" : "FAIL");
            serial_write_str("\r\n");

            const int v1_mk = wenkernel_vfs_mkdir("/cgroup1");
            bool v1_ok = (v1_mk == 0 || v1_mk == -WENKERNEL_EEXIST);
            static const char* const kV1[] = {"cpu", "memory", "pids", "cpuset"};
            static const char* const kV1Path[] = {
                "/cgroup1/cpu", "/cgroup1/memory", "/cgroup1/pids", "/cgroup1/cpuset"};
            for (int i = 0; v1_ok && i < 4; ++i) {
                const int sub_mk = wenkernel_vfs_mkdir(kV1Path[i]);
                if (sub_mk != 0 && sub_mk != -WENKERNEL_EEXIST) {
                    v1_ok = false;
                    break;
                }
                void* sb = wenkernel_cgroup_make_sb(1, kV1[i]);
                if (!sb || wenkernel_vfs_mount(kV1Path[i], sb) != 0) v1_ok = false;
            }
            serial_write_str("[cgroup] mount cgroup v1 (cpu/memory/pids/cpuset) -> ");
            serial_write_str(v1_ok ? "PASS" : "FAIL");
            serial_write_str("\r\n");
        }

        /* M11.13：有 virtio-fs 设备时挂到 /host（tag 由 device config 读）。 */
        {
            const int host_rc = wenkernel::virtio::fs_mount_at("/host");
            serial_write_str("[virtiofs] mount /host -> ");
            serial_write_str(host_rc > 0 ? "PASS" : (host_rc < 0 ? "SKIP" : "FAIL"));
            if (host_rc > 0) {
                serial_write_str(" (tag=");
                serial_write_str(wenkernel::virtio::fs_tag());
                serial_write_str(")");
            }
            serial_write_str("\r\n");
        }

#if WENKERNEL_SELFTEST
        /* M11.13：/dev/fuse 连接表自测（无守护进程，只查槽位/反查）。 */
        (void)wenkernel_fuse_dev_selftest();

        /* M11.6：uevent 自测（netlink KOBJECT_UEVENT 广播面）。 */
        int uevent_rc = wenkernel::device::uevent_selftest();
        serial_write_str("[uevent] self-test -> ");
        serial_write_str(uevent_rc == 1 ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M11.7：evdev 自测依赖 devfs 的 /dev/input/eventN 已可打开。 */
        int evdev_rc = wenkernel_evdev_selftest();
        serial_write_str("[evdev] self-test -> ");
        serial_write_str(evdev_rc == 1 ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M11.9：uinput 自测（UI_DEV_SETUP/EV_KEY 注入/回灌读/LED/destroy）。 */
        int uinput_rc = wenkernel_uinput_selftest();
        serial_write_str("[uinput] self-test -> ");
        serial_write_str(uinput_rc == 1 ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M11.10：xHCI 控制器自测（无控制器 SKIP）。 */
        const int usb_rc = wenkernel::usb::selftest();
        serial_write_str("[usb] self-test -> ");
        serial_write_str(usb_rc == 1 ? "PASS" : (usb_rc == 0 ? "FAIL" : "SKIP"));
        serial_write_str("\r\n");

        /* M11.5：sysfs 自测（class/net、class/tty、block、devices 属性）。 */
        bool sys_st = wenkernel_sysfs_selftest();
        serial_write_str("[sysfs] self-test -> ");
        serial_write_str(sys_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M13：安全子系统自测（caps/seccomp/bpf/landlock 四块）。
         * 必须晚于 tmpfs 挂根——landlock 的 add_rule 要经 VFS 取绝对路径。 */
        const int sec_rc = wenkernel::security::sec_selftest();
        serial_write_str("[sec] self-test -> ");
        serial_write_str(sec_rc == 1 ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15：SysV IPC 自测（信号量/消息队列/共享段；shmat 在内核上下文
         * 无用户 mm，只验参数校验路径，真实挂接由用户态用例覆盖）。 */
        bool ipc_st = wenkernel_ipc_selftest();
        serial_write_str("[ipc] self-test -> ");
        serial_write_str(ipc_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第三批：inotify 自测（真造文件/unlink 驱动 watch → 事件 →
         * rm_watch 全链；与上面同处 tmpfs 注册成功之后，根目录可用）。 */
        const bool inotify_st = wenkernel::vfs::inotify_selftest();
        serial_write_str("[inotify] self-test -> ");
        serial_write_str(inotify_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第十三批：file handle 自测（取句柄 → 按句柄打开 → 核对 inode）。 */
        const bool handle_st = wenkernel::vfs::vfs_handle_selftest();
        serial_write_str("[handle] self-test -> ");
        serial_write_str(handle_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第十二批：fanotify 自测（建实例 → 标记 → 打开对象投 FAN_OPEN
         * → 读一条 24 字节元数据并核对 mask/fd）。 */
        const bool fanotify_st = wenkernel_fanotify_selftest();
        serial_write_str("[fanotify] self-test -> ");
        serial_write_str(fanotify_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第十四批：新 mount API 的 fs_context 生命周期（只测字段存取与
         * 释放，不真挂载——真挂载要靠用户在 QEMU 里跑 mount 工具）。 */
        const bool fsctx_st = wenkernel_fscontext_selftest();
        serial_write_str("[fsctx] self-test -> ");
        serial_write_str(fsctx_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第十五批：io_uring 的 ring 记账（params 回填、NOP 的 CQE、
         * 未知 opcode 的错误 CQE、register 明确拒绝）。不碰用户态 mmap。 */
        const bool iouring_st = wenkernel::vfs::iouring_selftest();
        serial_write_str("[iouring] self-test -> ");
        serial_write_str(iouring_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M21：咨询文件锁自测（同属主重入、跨属主冲突、区间分裂、flock 与
         * fcntl 族隔离、关闭 fd/进程退出时的释放）。锁表按 (sb,ino) 记账，
         * 自测用的合成超级块不落盘，故放在根 tmpfs 可用之后即可。 */
        {
            const int flock_st = wenkernel_filelock_selftest();
            serial_write_str("[filelock] self-test -> ");
            serial_write_str(flock_st == 0 ? "PASS" : "FAIL");
            serial_write_str("\r\n");
        }

        /* M15 第十七批：Linux AIO（206-210/333）走 handle_linux 全链的自测
         * （参数校验、NOOP/未知 opcode/坏 fd 的事件结果、真文件 PWRITE→
         * PREAD、PWRITEV 向量路径、环满 -EAGAIN、坏句柄）。 */
        const bool aio_st = wenkernel_aio_selftest();
        serial_write_str("[aio] linux self-test -> ");
        serial_write_str(aio_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第六批：POSIX per-process 定时器自测。全部用 SIGEV_NONE，*/
        /* 启动链里不真投信号；到期推进靠手工调用 posix_timer_tick()。 */
        const bool ptimer_st = wenkernel::time::posix_timer_selftest();
        serial_write_str("[ptimer] self-test -> ");
        serial_write_str(ptimer_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第六批：POSIX 消息队列自测（建/复用/优先级出队/属性/unlink）。 */
        const bool mqueue_st = wenkernel_mqueue_selftest();
        serial_write_str("[mqueue] self-test -> ");
        serial_write_str(mqueue_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第九批：内核密钥环自测（建环/add_key/search/read/describe/
         * 更新/revoke/unlink/clear）。 */
        const bool keyring_st = wenkernel::security::keyring_selftest();
        serial_write_str("[keyring] self-test -> ");
        serial_write_str(keyring_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");

        /* M15 第十一批：kcmp(312) 自测（同对象比较 + 查不到 pid + 不支持的
         * 类型）。 */
        const bool kcmp_st = wenkernel_kcmp_selftest();
        serial_write_str("[kcmp] self-test -> ");
        serial_write_str(kcmp_st ? "PASS" : "FAIL");
        serial_write_str("\r\n");
#endif /* WENKERNEL_SELFTEST */
    } else {
        serial_puts_line("[vfs] tmpfs registration FAIL");
    }

    /* [mod] 段已前移至 net::init 之前（M9.13，早于三子系统首次使用）。 */
    arch_init();
    rust_hello();

    /* M11.1：SMP bring-up 放在所有自测之后——此前行为与单核完全一致；
     * AP 只参与其后的用户态任务调度与中断处理。 */
    wenkernel::arch::smp_init();


    /* M24：发行版模式把启动日志留在串口，图形窗口清屏后落到干净登录屏。
     * 必须在 launch_persistent_init() 之前：init/fork/getty 的输出此后只走
     * 行规程并画在各自 VT 上，不会再被启动日志覆盖。 */
    if (g_dist_mode && wenkernel::fb::present()) {
        wenkernel_fb_log_mirror(0);
        wenkernel_fb_vt_reset();
        wenkernel::fb::set_colors(0xD8D8D8u, 0x000000u);
        /* M25：登录屏用 ANSI 上色（fbcon 已支持 SGR）。内核这边只放一行
         * 身份标识：真正的欢迎语在 /etc/issue 里，由 getty 打到每个 VT 上，
         * 六个终端因此都有同样的彩色抬头。 */
        static const char kLoginHeader[] =
            "\x1b[1;36mWenKernel 2.0\x1b[0m \x1b[90m(x86_64 macro-kernel)\x1b[0m\r\n"
            "\r\n";
        wenkernel_fb_vt_write(0, kLoginHeader, sizeof(kLoginHeader) - 1);
    }


    if ((g_alpine_entries > 0 || g_root_blk >= 0) && launch_persistent_init()) {
        serial_puts_line("[init] user-space init started; entering idle loop");
    } else {
        serial_puts_line("[init] no usable rootfs/init; entering idle loop");
        if (g_dist_mode && wenkernel::fb::present()) {
            static const char kNoInit[] =
                "\x1b[1;31m[kernel]\x1b[0m no usable init/rootfs "
                "\x1b[90m(see serial log)\x1b[0m\r\n";
            wenkernel_fb_vt_write(0, kNoInit, sizeof(kNoInit) - 1);
        }
    }
    idle_loop_forever();
}

