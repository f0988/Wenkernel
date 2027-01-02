/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/fs/vfs.h"
#include "kernel/fs/poll_wq.h"
#include "kernel/fs/filelock.h"
#include "kernel/fs/posix_acl.h"
#include "kernel/fs/inotify.h"
#include "kernel/fs/fanotify.h"
#include "kernel/fs/fscontext.h"
#include "kernel/fs/iouring.h"
#include "kernel/ipc/mqueue.h"
#include "kernel/fs/pagecache.h"
#include "kernel/mm/userfaultfd.h"
#include "config/serial.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/memory.h"
#include "kernel/res/wrc_account.h"
#include "kernel/security/bpf.h"
#include "kernel/security/caps.h"
#include "kernel/security/landlock.h"
#include "kernel/sched/task.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/wait_queue.h"
#include "kernel/sched/signal.h"
#include "kernel/tty/tty.h"
#include "kernel/tty/pty.h"
#include "drivers/fb/fb.h"
#include "net/socket.h"

/* M10.12：Rust syscall 侧的 epoll 表清槽回调（fd 关闭时调用）。 */
extern "C" long wenkernel_syscall_epoll_release(long slot);

/* M15：时钟源（rust/wenkernel-sys/src/time.rs 实现）。timerfd 的 CLOCK_REALTIME
 * 以 RTC 启动纪元 + uptime 折算；MONOTONIC 只用 uptime。频率为 0 时
 * （定时器尚未初始化）按 0 处理，调用方得到「永不到期」而不是除零。 */
extern "C" unsigned long long wenkernel_timer_frequency(void);
extern "C" unsigned long long wenkernel_uptime_ticks(void);
extern "C" long long wenkernel_rtc_boot_epoch(void);

/* M11.8：打开文件描述回收钩子（drivers/input/evdev.cpp 实现）。FileObj 引用
 * 计数归零时调用，token 见 fileobj_token_of()；实现须能在无输入设备时安全空转。 */
extern "C" void wenkernel_input_file_release(unsigned long long token);

/* M11.8：devfs inode → evdev 设备槽（-1 = 非 evdev），由 Rust devfs 提供。 */
extern "C" int wenkernel_devfs_evdev_index(unsigned long long ino);

/* M24：devfs inode → VT 号（0..5 = tty1..tty6，0xFFFF/0xFFFE = 跟随语义，
 * -1 = 非 tty 节点），由 Rust devfs 提供。open 成功后据此绑定
 * Task.console_ctx，见 vfs_open 里 fo->inode 赋值之后的绑定块。 */
extern "C" int wenkernel_devfs_vt_index(unsigned long long ino);
extern "C" int wenkernel_devfs_fb_index(unsigned long long ino);

/* M11.8：evdev 每打开文件描述独立队列与 EVIOCGRAB 独占（drivers/input/evdev.cpp）。
 * token 由 fileobj_token_of() 生成；读写/轮询在 VFS 层按 token 分派。 */
extern "C" int wenkernel_evdev_client_attach(int index, unsigned long long token);
extern "C" long wenkernel_evdev_client_read(int index, unsigned long long token, void* buf,
                                        unsigned len, bool nonblock);
extern "C" unsigned wenkernel_evdev_client_poll(int index, unsigned long long token,
                                            unsigned events);

/* M11.7：devfs 后端的 poll 分派。字符设备（evdev）就绪与否由设备层判定，
 * 不能像普通文件一样恒报可读。 */
extern "C" long wenkernel_devfs_poll(unsigned long long ino, unsigned long events);

/* M11.2 续：devfs inode → DRM card0（1 = 是，0 = 否），由 Rust devfs 提供。 */
extern "C" int wenkernel_devfs_drm_card(unsigned long long ino);

/* M11.2 续：DRM 每打开文件描述的事件队列（vblank / flip-complete）。
 * 与 evdev 同款 token 方案：attach 在 open 时占位，read/poll 按 token
 * 取各自队列，最后一个引用关闭时 file_release 回收。 */
extern "C" int wenkernel_drm_client_attach(unsigned long long token);
extern "C" long long wenkernel_drm_event_read(unsigned long long token, void* buf,
                                          unsigned long long len,
                                          unsigned long long nonblock);
extern "C" unsigned wenkernel_drm_event_poll(unsigned long long token, unsigned events);
extern "C" unsigned long long wenkernel_drm_client_seq(unsigned long long token);
extern "C" void wenkernel_drm_file_release(unsigned long long token);
/* dma-buf fd 归还 GEM 句柄引用（PRIME_HANDLE_TO_FD 的对称面）。 */
extern "C" void wenkernel_drm_dmabuf_release(int handle);

/* M11.9：/dev/uinput（用户态创建虚拟输入设备）。
 * 每打开文件描述一份实例，write 注入 input_event、read 取驱动回灌
 * （EV_LED/EV_REP）。C++ 侧见 drivers/input/uinput.{h,cpp}。 */
extern "C" int wenkernel_devfs_uinput(unsigned long long ino);
extern "C" int wenkernel_uinput_open(unsigned long long token);
extern "C" void wenkernel_uinput_release(unsigned long long token);
extern "C" long long wenkernel_uinput_write(unsigned long long token, const void* buf,
                                        unsigned len);
extern "C" long long wenkernel_uinput_read(unsigned long long token, void* buf,
                                       unsigned len);
extern "C" unsigned wenkernel_uinput_poll(unsigned long long token, unsigned events);

/* M11.13：/dev/fuse（FUSE 传输后端之一）。打开文件描述即一条 FUSE 连接，
 * daemon 侧 read/write 走 connect 表；VFS 的 read/write/poll 同样按 token
 * 分派到对应连接。 */
extern "C" int wenkernel_devfs_fuse(unsigned long long ino);
extern "C" int wenkernel_fuse_dev_open(unsigned long long token);
extern "C" void wenkernel_fuse_dev_release(unsigned long long token);
extern "C" long long wenkernel_fuse_dev_read(unsigned long long token, void* buf,
                                         unsigned long long len, int nonblock);
extern "C" long long wenkernel_fuse_dev_write(unsigned long long token, const void* buf,
                                          unsigned long long len);
extern "C" unsigned wenkernel_fuse_dev_poll(unsigned long long token, unsigned events);
/* umount 时交还 FUSE 后端状态（实现在 rust/wenkernel-sys/src/fuse.rs）。 */
extern "C" int wenkernel_fuse_umount(void* sb);
/* M12.1：/proc/<pid>/ns/<kind> 魔链识别。 */
extern "C" int wenkernel_ns_lookup_link(const char* path, unsigned long long* out_id);

namespace wenkernel::vfs {

/* M30：本文件后段定义的路径工具，挂载代码（bind/move/传播）要用，先声明。
 * 注意这两者在匿名 namespace 之外（vfs_normalize 是 static 内部链接），
 * 所以声明也必须放在这里，不能放进下面的匿名 namespace。 */
static int vfs_normalize(const char* path, char* out, uint64_t outsz);
int vfs_resolve_ex(const char* path, Inode* out, bool follow_last);
namespace {

/* M30：bind mount 让挂载点数量暴涨（systemd 一次启动就要几十个：
 * /proc /sys /dev /dev/pts /dev/shm /run /run/lock /tmp /sys/fs/cgroup
 * 加上每个服务的 PrivateTmp/ProtectSystem 绑定）。16 个不够用，提到 64。
 * 每张表 64 * sizeof(Mount) ≈ 19 KiB，17 张表约 330 KiB 静态 BSS。 */
constexpr int MAX_MOUNTS = 64;
constexpr int MAX_DEPTH  = 32;
constexpr uint64_t kDevfsMagic = 0x0000'1cd1ULL; /* M36：Linux DEVTMPFS_MAGIC */

/* M10.2：符号链接跟随的总次数上限与路径缓冲区大小。
 * Linux 的 MAXSYMLINKS 是 40，这里沿用同一量级；超出返回 -WENKERNEL_ELOOP。
 * VFS_PATH_MAX 是展开后完整路径的上限（含结尾 0）；解析在栈上用两个缓冲
 * 就地重写，所以它直接决定 vfs_resolve 的栈占用，不要随手调大。
 * VFS_SYMLINK_MAX 是单个链接目标的上限，Alpine 的链接目标都远小于它。 */
constexpr int MAX_SYMLINK_FOLLOWS = 40;
constexpr int VFS_PATH_MAX = 2048;
constexpr int VFS_SYMLINK_MAX = 512;

/* ---- M8.6：per-task fd 与文件对象 ----
 * fd 表 Size 与 kernel/sched/task.h 的 TASK_FD_MAX 一致：0/1/2 为 console
 * 占位对象，3..255 动态分配。
 * 文件对象带引用计数，fork 共享、execve 保留。 */

constexpr int MAX_FILEOBJS = 1024;
constexpr int MAX_PIPES    = 64;
constexpr int PIPE_BUF_SIZE = 1024;
constexpr int FDS_MAX      = 256;
static_assert(FDS_MAX == sched::TASK_FD_MAX, "FDS_MAX must match FdTable capacity");

enum FileKind {
    KIND_FILE = 0,
    KIND_CONSOLE = 1,
    KIND_PIPE_READ = 2,
    KIND_PIPE_WRITE = 3,
    KIND_SOCKET = 4,
    KIND_EPOLL = 5,   /* M10.12：epoll 实例（Rust 侧 EPOLLS 表持有内容） */
    KIND_DMABUF = 6,  /* M11.2 续：PRIME 导出的 dma-buf fd（携带 GEM 句柄） */
    KIND_EVENTFD = 7, /* eventfd(2)：64 位内核计数器 + 等待队列 */
    KIND_NSFS = 8,    /* M12.1：/proc/<pid>/ns/<kind> 魔链打开的命名空间 fd */
    KIND_BPF = 9,      /* M13：bpf(2) 的 map/prog fd（携带内核不透明句柄） */
    KIND_LANDLOCK = 10, /* M13：landlock 规则集 fd（携带内核不透明句柄） */
    KIND_TIMERFD = 11,  /* M15：timerfd(2)：到期计数器，read 返回 u64 次数 */
    KIND_SIGNALFD = 12, /* M15：signalfd(2)：从待决位图读 signalfd_siginfo */
    KIND_INOTIFY = 13,  /* M15：inotify 实例（watch 与事件队列在 inotify.cpp） */
    KIND_MQUEUE = 15,  /* M15 第六批：POSIX 消息队列 fd（队列记账在 kernel/ipc/mqueue.cpp） */
    KIND_FANOTIFY = 16, /* M15 第十二批：fanotify 实例（标记与事件队列在 fanotify.cpp） */
    KIND_FSCONTEXT = 17, /* M15 第十四批：新 mount API 的 fs_context */
    KIND_MOUNTFD = 18,   /* M15 第十四批：新 mount API 的分离挂载句柄 */
    KIND_PIDFD = 14,     /* M15 第四批：pidfd（只为转发信号/取 fd/等退出） */
    KIND_IOURING = 19,  /* M15 batch 15: io_uring instance (ring state in iouring.cpp) */
    KIND_USERFAULTFD = 20, /* M18: userfaultfd (ctx/range state in kernel/mm/userfaultfd.cpp) */
    KIND_PTY_MASTER = 21, /* M22：/dev/ptmx 打开出的主设备端（pty_slot 索引） */
    KIND_PTY_SLAVE = 22,  /* M22：/dev/pts/N 打开的从设备端（pty_slot 索引） */
};

struct Pipe {
    bool used;
    int readers;
    int writers;
    unsigned rpos;
    unsigned wpos;
    unsigned count;
    unsigned char buf[PIPE_BUF_SIZE];
    sched::WaitQueue read_waiters;
    sched::WaitQueue write_waiters;
};

struct FileObj {
    bool used;
    int kind;
    int refs;
    /* M11.8：槽位世代号。token = (gen << 32) | 槽下标，供 evdev 抓取/uinput
     * 这类「打开文件描述级」状态做身份标识；槽位复用后世代号自增，旧
     * token 立即失效（防 ABA）。0 表示从未分配的槽位。 */
    uint32_t gen;
    Inode inode;        /* kind=FILE 有效 */
    uint64_t offset;
    uint32_t flags;
    Pipe* pipe;         /* kind=PIPE_* 有效 */
    int socket_id;      /* kind=KIND_SOCKET 有效 */
    /* M11.8：evdev 设备槽（-1 = 非 evdev）。打开时由 devfs inode 判定并占位
     * 客户端，读/轮询据此按 token 走各自的队列。 */
    int evdev;
    /* M11.2 续：DRM card0（1 = 是，-1 = 否）。打开时占位事件客户端，
     * read/poll 按 token 走该描述自己的 vblank 事件队列。
     * drm_seq 是 open 时记下的客户端序号：客户端槽位按 token 复用，旧 fd
     * 关掉后同 token 会被新描述占住，read/poll/ioctl 前复验序号才能分辨。 */
    int drm;
    uint64_t drm_seq;
    /* M11.2 续：KIND_DMABUF 携带的 GEM 句柄（-1 = 无）。mmap(fd) 据此
     * 直接映射 dumb 的 DMA 页。 */
    int dmabuf;
    /* M11.9：/dev/uinput（1 = 是，-1 = 否）。write/read/poll 按 token 走
     * 该描述的 uinput 实例。 */
    int uinput;
    /* M11.13：/dev/fuse（1 = 是，-1 = 否）。读写/poll 经连接表与 daemon 交互。 */
    int fuse;
    /* eventfd：64 位计数器、EFD_SEMAPHORE 模式与读写等待队列。fork/dup 共享
     * 同一 FileObj，因此计数与等待队列随打开文件描述共享（Linux 语义）。 */
    uint64_t event_count;
    bool event_semaphore;
    sched::WaitQueue event_read_waiters;
    sched::WaitQueue event_write_waiters;
    /* M12.1：KIND_NSFS 的命名空间类型与 id（setns 用）。 */
    int ns_kind;
    uint64_t ns_id;
    /* M13：KIND_BPF / KIND_LANDLOCK 携带的内核不透明句柄（map/prog/规则集）。
     * 句柄只在 security 模块与 VFS 之间传递，从不落用户态；fd 关闭时按
     * kind 交回 security 释放。 */
    void* sec_obj;
    /* M13：sec_obj 的对象类型（1=BPF map，2=BPF prog，0=非 bpf）。 */
    int sec_type;
    /* M10.3：打开时的规范化绝对路径。fchdir/dirfd 靠它重建目录路径；
     * 上限与 sched 的 TASK_CWD_MAX 一致（cwd 本身就写不下更长的路径）。
     * 目录改名/删除后字符串不会跟着变，属已知限制。 */
    char path[256];
    /* M16.1：memfd 密封位（fcntl F_ADD_SEALS/F_GET_SEALS 的存储）。
     * 只有 memfd_create(MFD_ALLOW_SEALING) 建出来的描述 sealable=true，
     * 普通文件的 F_ADD_SEALS 一律 -EPERM（与 Linux 一致）。 */
    uint32_t seals;
    bool sealable;
    /* M15：timerfd 状态。timer_next_ns 是「对应时钟基准」下的绝对到期时刻；
     * timer_expirations 是已到期但尚未被 read 取走的次数。到期在每次
     * read/poll 时按当前 uptime 惰性推进（无中断回调，故不遗漏计数）。 */
    int timer_clock;          /* 0 = CLOCK_REALTIME，1 = CLOCK_MONOTONIC */
    bool timer_armed;
    uint64_t timer_next_ns;
    uint64_t timer_interval_ns;
    uint64_t timer_expirations;
    /* M15：signalfd 关注集（bit = sig-1）。读时取 sig_pending & mask & blocked，
     * 与 Linux 一致：只有被阻塞的信号才能从 signalfd 取走。 */
    uint64_t sigfd_mask;
    /* M15：inotify 实例槽号（inotify.cpp 的 g_insts 下标，-1 = 非 inotify）。 */
    int inotify_slot;
    int mq_slot;       /* M15 第六批：KIND_MQUEUE 的队列槽号 */
    int fanotify_slot; /* M15 第十二批：KIND_FANOTIFY 的实例槽号 */
    int fsctx_slot;    /* M15 第十四批：KIND_FSCONTEXT 的上下文槽号 */
    int mountfd_slot;  /* M15 第十四批：KIND_MOUNTFD 的分离挂载槽号 */
    int iouring_slot;   /* M15 batch 15: KIND_IOURING ring slot */
    /* M15 第四批：pidfd 指向的内核全局 pid（-1 = 非 pidfd）。目标退出后
     * 该号可能被复用，因此 poll 只按「当前是否还能找到这个任务」判定。 */
    long pidfd_pid;
    /* M18：userfaultfd 上下文槽号（kernel/mm/userfaultfd.cpp 的 g_ctxs 下标）。 */
    int uffd_slot;
    /* M22：pty 槽号（kernel/tty/pty.cpp 的 g_ptys 下标，-1 = 非 pty）。
     * 主/从由 kind 区分；读写与 ioctl 都转发到 C++ pty 层。 */
    int pty_slot;
};

/* M16.1：F_SEAL_* 位（uapi/linux/fcntl.h）与 vfs.cpp 内的卷访问入口。 */
constexpr uint32_t SEAL_SEAL = 0x1;
constexpr uint32_t SEAL_SHRINK = 0x2;
constexpr uint32_t SEAL_GROW = 0x4;
constexpr uint32_t SEAL_WRITE = 0x8;
constexpr uint32_t SEAL_FUTURE_WRITE = 0x10;
constexpr uint32_t SEAL_ALL = 0x1F;

/* fd 的路径份上限：fchdir 要把路径放进任务 cwd（TASK_CWD_MAX），
 * 所以打开路径超过它就无法保证 fchdir 可用，直接拒绝。 */
constexpr int FO_PATH_MAX = 256;

struct Mount {
    bool used;
    uint64_t parent_sb;
    uint64_t parent_ino;
    wenkernel_vfs_superblock* child;
    /* M28：子挂载的根 inode 覆盖（0 = 用 child->root_ino）。pivot_root 把
     * 旧根 bind 到 put_old 时，旧根可能不是该超级块的 root_ino。 */
    uint64_t child_root_ino;
    /* M30：子挂载根 inode 的节点类型。bind mount 可以绑文件（容器的
     * /etc/hosts 就是），此时解析到该挂载点后不能假定是目录。0 = 目录。 */
    uint32_t child_root_type;
    /* M30：传播类型（WENKERNEL_PROP_*）与 shared/slave 的 peer 组号。 */
    uint32_t prop;
    uint32_t peer_group;
    /* M30：延迟卸载标记（MNT_DETACH 且仍被引用）。摘出解析视图但超级块
     * 与子挂载留给仍在用它的 fd。 */
    bool detached;
    /* M36：pivot_root(".", ".") 叠在新根同路径上的旧根层。它与新根共用
     * mp_path，但新根路径下的子挂载属于新根，卸载这层时不能级联摘掉。 */
    bool pivot_overlay;
    /* M13：挂载点绝对路径（挂载时记录）。/proc/<pid>/mountinfo 需要它；
     * 挂载表本身只存 (父超级块, 父 inode)，没有反向的 inode → 路径映射，
     * 事后重建要遍历整棵树，因此在这里留一份文本。 */
    char mp_path[FO_PATH_MAX];
    /* M36：子文件系统内部的挂载根路径（mountinfo 第 4 列）。普通挂载为 "/"，
     * bind 挂载记录源路径在源文件系统内的相对路径；recursive bind 的子挂载
     * 沿用源挂载的 root_path。 */
    char root_path[FO_PATH_MAX];
};

struct MountPoint {
    bool used;
    Inode inode; /* 挂载点所在目录 */
    wenkernel_vfs_superblock* child;
};

struct VfsMountTable {
    Mount m[MAX_MOUNTS];
    wenkernel_vfs_superblock* root;
    /* M30：命名空间根（"/"）的传播类型。根不是挂载表里的条目（它由
     * vfs_mount_root 直接设置），所以单独存一份：mountinfo 与
     * "mount --make-rshared /" 都要用。 */
    uint32_t root_prop;
    uint32_t root_group;
};

/* M12.1：挂载命名空间。默认表在启动时使用；unshare(CLONE_NEWNS) 克隆一份，
 * 子超级块仍共享（Linux 语义）。表用静态池，避免在卸载/退出路径分配内存。 */
constexpr int MAX_MOUNT_TABLES = 16;
VfsMountTable g_default_mounts;
VfsMountTable g_mount_tables[MAX_MOUNT_TABLES];
bool g_mount_table_used[MAX_MOUNT_TABLES];

/* 由 kernel/ns/ns.cpp 提供：当前任务挂载表（无命名空间时为 nullptr）。 */
extern "C" void* wenkernel_ns_current_mount_table(void);

VfsMountTable* g_table_override = nullptr;
VfsMountTable* cur_table() {
    if (g_table_override) return g_table_override;
    void* p = wenkernel_ns_current_mount_table();
    return p ? static_cast<VfsMountTable*>(p) : &g_default_mounts;
}
wenkernel_vfs_superblock*& root_sb() { return cur_table()->root; }
Mount* mounts() { return cur_table()->m; }

/* M30：字符串原语定义在本文件匿名 namespace 的靠后位置，先声明。 */
int str_len(const char* s);
void mem_cpy(void* d, const void* s, uint64_t n);
bool str_eq(const char* a, const char* b);
void str_cpy(char* d, const char* s);

/* M30：peer 组号发号器。shared/slave 每次转换取一个新组号；组号只在进程内
 * 比较，语义与 Linux 的 peer group id 相同（同组 = 同一个传播源）。 */
uint32_t g_next_peer_group = 1;

uint32_t alloc_peer_group() {
    uint32_t g = g_next_peer_group++;
    if (g == 0) g = g_next_peer_group++; /* 0 保留给「无组」 */
    return g;
}

/* M30：挂载点的根 inode —— bind 之后未必等于 child->root_ino。 */
uint64_t mount_root_ino(const Mount& m) {
    return m.child_root_ino ? m.child_root_ino : (m.child ? m.child->root_ino : 0);
}

/* M30：挂载点根 inode 的节点类型（bind 文件时是 FILE，其余按目录）。 */
uint32_t mount_root_type(const Mount& m) {
    return m.child_root_type ? m.child_root_type : WENKERNEL_NODE_DIR;
}

/* M30：abs 是 prefix 本身或其子孙（按 '/' 分量边界）。prefix="/" 恒真。 */
bool path_is_under(const char* abs, const char* prefix) {
    if (!abs || !prefix) return false;
    uint64_t pl = (uint64_t)str_len(prefix);
    if (pl == 1 && prefix[0] == '/') return true;
    for (uint64_t i = 0; i < pl; i++) {
        if (abs[i] != prefix[i]) return false;
    }
    return abs[pl] == '\0' || abs[pl] == '/';
}

/* M30：path 相对 prefix 的后缀；prefix="/" 时返回以 '/' 开头的整串。 */
const char* path_suffix_of(const char* path, const char* prefix) {
    uint64_t pl = (uint64_t)str_len(prefix);
    if (pl == 1 && prefix[0] == '/') return path;
    if (path[pl] == '\0') return "";
    return path + pl;
}

/* M30：把 suffix 拼到 base 后面写进 out（base="/" 时不叠加斜杠）。
 * 返回 0 或 -WENKERNEL_ENAMETOOLONG。 */
int path_join(const char* base, const char* suffix, char* out, uint64_t cap) {
    uint64_t bl = (uint64_t)str_len(base);
    uint64_t sl = (uint64_t)str_len(suffix);
    bool base_is_root = (bl == 1 && base[0] == '/');
    if (base_is_root) {
        if (sl + 1 > cap) return -WENKERNEL_ENAMETOOLONG;
        mem_cpy(out, suffix, sl + 1);
        return 0;
    }
    if (bl + sl + 1 > cap) return -WENKERNEL_ENAMETOOLONG;
    mem_cpy(out, base, bl);
    mem_cpy(out + bl, suffix, sl + 1);
    return 0;
}

/* M30：找 attach 点 (sb, ino) 上的挂载条目；没有返回 -1。 */
int mount_idx_at(wenkernel_vfs_superblock* sb, uint64_t ino) {
    int last = -1;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        const Mount& m = mounts()[i];
        if (m.used && !m.detached && m.parent_sb == (uint64_t)(uintptr_t)sb
            && m.parent_ino == ino) {
            last = i; /* 同一点多层叠挂：取最新插入的顶层 */
        }
    }
    return last;
}

/* M30：abs 所在的最近一层挂载条目（路径前缀最长者）；在根之下返回 -1。 */
int enclosing_mount_idx(const char* abs) {
    int best = -1;
    uint64_t best_len = 0;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        const Mount& m = mounts()[i];
        if (!m.used || m.detached) continue;
        const char* p = m.mp_path;
        if (!p[0] || !path_is_under(abs, p)) continue;
        uint64_t l = (uint64_t)str_len(p);
        if (l > best_len || (l == best_len && i > best)) {
            best = i;
            best_len = l;
        }
    }
    return best;
}

/* M30：往表 t 里插一条挂载（不做路径解析，调用方已解析）。
 * 返回 0 或负 errno（ENOSPC / ENAMETOOLONG）。 */
int mount_insert(VfsMountTable* t, uint64_t parent_sb, uint64_t parent_ino,
                 wenkernel_vfs_superblock* child, uint64_t root_ino, uint32_t root_type,
                 const char* mp_path, const char* root_path = "/") {
    if (!t || !child || !mp_path) return -WENKERNEL_EINVAL;
    int slot = -1;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        if (!t->m[i].used) { slot = i; break; }
    }
    if (slot < 0) return -WENKERNEL_ENOSPC;
    Mount& m = t->m[slot];
    m.used = true;
    m.parent_sb = parent_sb;
    m.parent_ino = parent_ino;
    m.child = child;
    m.child_root_ino = root_ino;
    m.child_root_type = root_type;
    /* 新建挂载一律 private，与 Linux 一致（父挂载是 shared 时的传播由
     * propagate_mount_event 负责复制到 peer，而不是让新挂载继承组）。 */
    m.prop = WENKERNEL_PROP_PRIVATE;
    m.peer_group = 0;
    m.detached = false;
    m.pivot_overlay = false;
    uint64_t pl = (uint64_t)str_len(mp_path);
    if (pl + 1 > sizeof(m.mp_path)) {
        m.used = false;
        return -WENKERNEL_ENAMETOOLONG;
    }
    mem_cpy(m.mp_path, mp_path, pl + 1);
    const char* rp = (root_path && root_path[0]) ? root_path : "/";
    uint64_t rl = (uint64_t)str_len(rp);
    if (rl + 1 > sizeof(m.root_path)) {
        m.used = false;
        return -WENKERNEL_ENAMETOOLONG;
    }
    mem_cpy(m.root_path, rp, rl + 1);
    return 0;
}


FileObj g_fileobjs[MAX_FILEOBJS];
Pipe g_pipes[MAX_PIPES];
void* g_fallback_fds[FDS_MAX]; /* 无任务上下文（内核 selftest）时的 fd 表 */
unsigned long long g_fallback_cloexec[(FDS_MAX + 63) / 64]; /* 后备 fd 表的 FD_CLOEXEC 位图 */

inline bool irq_enabled() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    return (flags & (1ULL << 9)) != 0;
}
void irq_off() { __asm__ volatile("cli" ::: "memory"); }
void irq_on() { __asm__ volatile("sti" ::: "memory"); }

FileObj* fileobj_alloc(int kind) {
    for (int i = 0; i < MAX_FILEOBJS; i++) {
        if (!g_fileobjs[i].used) {
            FileObj* fo = &g_fileobjs[i];
            fo->used = true;
            fo->kind = kind;
            fo->refs = 1;
            /* 世代号只增不减；槽位首次分配时从 0 起算为 1。 */
            fo->gen = fo->gen + 1u;
            if (fo->gen == 0u) {
                fo->gen = 1u;
            }
            fo->offset = 0;
            fo->flags = 0;
            fo->pipe = nullptr;
            fo->socket_id = -1;
            fo->evdev = -1;
            fo->drm = -1;
            fo->dmabuf = -1;
            fo->uinput = -1;
            fo->fuse = -1;
            fo->event_count = 0;
            fo->event_semaphore = false;
            fo->ns_kind = -1;
            fo->ns_id = 0;
            fo->sec_obj = nullptr;
            fo->sec_type = 0;
            fo->seals = 0;
            fo->sealable = false;
            /* M15：事件 fd 的槽位复用复位（不复位会让新 fd 继承上一个
             * 描述的到期时刻/关注集）。 */
            fo->timer_clock = 1;
            fo->timer_armed = false;
            fo->timer_next_ns = 0;
            fo->timer_interval_ns = 0;
            fo->timer_expirations = 0;
            fo->sigfd_mask = 0;
            fo->inotify_slot = -1;
            fo->mq_slot = -1;
            fo->pidfd_pid = -1;
            fo->fanotify_slot = -1;
            fo->fsctx_slot = -1;
    fo->iouring_slot = -1;
            fo->mountfd_slot = -1;
            fo->uffd_slot = -1;
            fo->pty_slot = -1;
            sched::wait_queue_init(&fo->event_read_waiters);
            sched::wait_queue_init(&fo->event_write_waiters);
            fo->inode.sb = nullptr;
            fo->inode.ino = 0;
            fo->inode.type = 0;
            fo->path[0] = 0;
            return fo;
        }
    }
    return nullptr;
}

/* M11.8：FileObj 槽位 → 不透明 token（世代号 << 32 | 槽下标）。
 * 同一个打开文件描述的所有 fd（dup/fork）共享同一 token，槽位复用后
 * 世代号自增使旧 token 失效；无效/未分配的槽位返回 0。 */
unsigned long long fileobj_token_of(FileObj* fo) {
    if (!fo || !fo->used || fo->gen == 0u) {
        return 0ULL;
    }
    const unsigned long long slot = static_cast<unsigned long long>(fo - g_fileobjs);
    return (static_cast<unsigned long long>(fo->gen) << 32) | slot;
}

/* 释放一个文件对象引用；归零时回收，pipe 端还要更新计数并唤醒对端。
 * refs 必须是原子的：dup 出来的两个 fd 可以被两个线程同时 close，
 * 非原子的 `--refs` 会让双方都读到 1，都执行 teardown（socket/pipe
 * 双重关闭、对已释放槽位操作）。 */
extern "C" int wenkernel_ext2_reclaim_orphan(void* sb, unsigned long long ino);

/* 该 inode 是否仍有其它打开的文件描述（FileObj refs > 0）。 */
static bool inode_still_open(const void* sb, uint64_t ino) {
    for (int i = 0; i < MAX_FILEOBJS; i++) {
        const FileObj& f = g_fileobjs[i];
        if (f.used && f.kind == KIND_FILE && f.inode.sb == sb &&
            f.inode.ino == ino && f.refs > 0) {
            return true;
        }
    }
    return false;
}

void fileobj_put(FileObj* fo) {
    if (!fo || !fo->used) return;
    if (__atomic_sub_fetch(&fo->refs, 1, __ATOMIC_ACQ_REL) > 0) return;
    if (fo->kind == KIND_SOCKET) {
        if (fo->socket_id >= 0) {
            (void)wenkernel::net::socket_close(fo->socket_id);
        }
        fo->socket_id = -1;
    }
    /* M10.12：epoll 实例释放时通知 Rust 侧清表（socket_id 复用作 epoll 槽号）。 */
    if (fo->kind == KIND_EPOLL) {
        if (fo->socket_id >= 0) {
            (void)wenkernel_syscall_epoll_release(fo->socket_id);
        }
        fo->socket_id = -1;
    }
    if (fo->kind == KIND_PIPE_READ || fo->kind == KIND_PIPE_WRITE) {
        Pipe* p = fo->pipe;
        if (p) {
            const bool was_enabled = irq_enabled();
            irq_off();
            if (fo->kind == KIND_PIPE_READ) {
                p->readers--;
            } else {
                p->writers--;
            }
            const bool wake_writers = p->readers == 0;
            const bool wake_readers = p->writers == 0;
            /* Wake while IRQs are still disabled so the pipe slot cannot be
             * reused and its queues reinitialized before the waiters detach. */
            if (wake_writers) sched::wait_queue_wake_all(&p->write_waiters);
            if (wake_readers) sched::wait_queue_wake_all(&p->read_waiters);
            if (wake_writers || wake_readers) wenkernel_poll_signal();
            if (p->readers == 0 && p->writers == 0) {
                p->used = false;
            }
            if (was_enabled) irq_on();
        }
    }
    /* M11.2 续：dma-buf fd 关闭时归还 GEM 句柄引用（PRIME 对称面）。
     * 必须在槽位复用之前完成，否则引用的句柄号会被新分配的对象解释。 */
    if (fo->kind == KIND_DMABUF && fo->dmabuf >= 0) {
        wenkernel_drm_dmabuf_release(fo->dmabuf);
        fo->dmabuf = -1;
    }
    /* M11.8：打开文件描述级状态的回收钩子（evdev 抓取/uinput 虚拟设备）。
     * 只在最后一个引用消失时触发一次；dup/fork 共享引用计数天然覆盖。
     * 钩子实现必须能在任意上下文安全空转（早期启动时尚无输入设备）。 */
    wenkernel_input_file_release(fileobj_token_of(fo));
    /* M11.2 续：DRM 事件客户端回收（vblank 队列/事件订阅）。 */
    wenkernel_drm_file_release(fileobj_token_of(fo));
    /* M11.9：/dev/uinput 实例回收（已创建的虚拟设备随之注销）。 */
    if (fo->uinput == 1) {
        wenkernel_uinput_release(fileobj_token_of(fo));
        fo->uinput = -1;
    }
    /* M11.13：/dev/fuse 连接回收（已 mount 的连接保留槽位，见 fuse_dev.cpp）。 */
    if (fo->fuse == 1) {
        wenkernel_fuse_dev_release(fileobj_token_of(fo));
        fo->fuse = -1;
    }
    /* eventfd 没有对端：最后一个引用消失时唤醒所有等待者，避免阻塞的
     * read/write 永远停在已释放的等待队列上。 */
    if (fo->kind == KIND_EVENTFD) {
        const bool was_enabled = irq_enabled();
        irq_off();
        sched::wait_queue_wake_all(&fo->event_read_waiters);
        sched::wait_queue_wake_all(&fo->event_write_waiters);
        if (was_enabled) irq_on();
    }
    /* M15：inotify 实例随最后一个引用回收（watch 与积压事件一起丢弃），
     * 并给普通文件补一条 IN_CLOSE_WRITE/IN_CLOSE_NOWRITE——打开时记下了
     * 是否可写（O_WRONLY/O_RDWR），这里按它区分两种关闭事件。 */
    if (fo->kind == KIND_INOTIFY) {
        const bool was_enabled = irq_enabled();
        irq_off();
        inotify_inst_release(fo->inotify_slot);
        sched::wait_queue_wake_all(&fo->event_read_waiters);
        if (was_enabled) irq_on();
        fo->inotify_slot = -1;
    } else if (fo->kind == KIND_MQUEUE) {
        /* 最后一个 fd 关闭且已 mq_unlink 的队列在 mqueue_close 里被释放。 */
        ipc::mqueue_close(fo->mq_slot);
        fo->mq_slot = -1;
    } else if (fo->kind == KIND_FSCONTEXT) {
        /* M15 第十四批：上下文随 fd 回收；cb 里的挂载句柄独立记账。 */
        const bool was_enabled = irq_enabled();
        irq_off();
        fsctx_release(fo->fsctx_slot);
        if (was_enabled) irq_on();
        fo->fsctx_slot = -1;
    } else if (fo->kind == KIND_MOUNTFD) {
        const bool was_enabled = irq_enabled();
        irq_off();
        mountfd_release(fo->mountfd_slot);
        if (was_enabled) irq_on();
        fo->mountfd_slot = -1;
    } else if (fo->kind == KIND_IOURING) {
        /* M15 batch 15: ring pages go away with the last reference. */
        const bool was_enabled = irq_enabled();
        irq_off();
        iouring_release(fo->iouring_slot);
        if (was_enabled) irq_on();
        fo->iouring_slot = -1;
    } else if (fo->kind == KIND_FANOTIFY) {
        /* M15 第十二批：实例随最后一个引用回收，唤醒可能的阻塞读者。 */
        const bool was_enabled = irq_enabled();
        irq_off();
        fanotify_inst_release(fo->fanotify_slot);
        sched::wait_queue_wake_all(&fo->event_read_waiters);
        if (was_enabled) irq_on();
        fo->fanotify_slot = -1;
    } else if (fo->kind == KIND_USERFAULTFD) {
        /* M18：ctx 释放 = 摘掉本 ctx 的全部注册、还原写保护位、唤醒所有缺页者。 */
        const bool was_enabled = irq_enabled();
        irq_off();
        wenkernel::mm::userfaultfd_ctx_release(fo->uffd_slot);
        if (was_enabled) irq_on();
        fo->uffd_slot = -1;
    } else if (fo->kind == KIND_PTY_MASTER || fo->kind == KIND_PTY_SLAVE) {
        /* M22：pty 端随最后一个引用释放。master 先关则 slave 读到 EIO，
         * slave 全关则 master 读到 EOF；两侧都归零后槽位回收。 */
        if (fo->pty_slot >= 0) {
            (void)wenkernel_pty_release(fo->pty_slot, fo->kind == KIND_PTY_MASTER ? 1 : 0);
            fo->pty_slot = -1;
        }
    } else if (fo->kind == KIND_FILE && fo->path[0] == '/') {
        const bool wrote = (fo->flags & (WENKERNEL_O_WRONLY | WENKERNEL_O_RDWR)) != 0;
        inotify_notify_path(fo->path, wrote ? kInCloseWrite : kInCloseNowrite, 0, nullptr, 0);
        /* fanotify 关闭事件按 inode 投递（事件里不带名字）。 */
        fanotify_notify_ino(fo->inode.ino,
                            wrote ? kFanCloseWrite : kFanCloseNowrite, fo->path);
    }
    /* M13：bpf / landlock 句柄随最后一个引用释放。 */
    if (fo->sec_obj != nullptr) {
        if (fo->kind == KIND_BPF) {
            wenkernel_sec_bpf_obj_put(fo->sec_type, fo->sec_obj);
        } else if (fo->kind == KIND_LANDLOCK) {
            wenkernel_sec_landlock_put(fo->sec_obj);
        }
        fo->sec_obj = nullptr;
    }
    /* M21：打开文件描述回收——撤销该 OFD 的 flock/OFD 锁（它们属于打开文件
     * 描述，最后一个引用消失才释放），并顺手清掉本线程组的传统记录锁作为
     * 兜底（正常路径由 vfs_close 的 filelock_posix_close 逐 fd 释放）。
     * 必须在 fo->used 复位之前做，token 才还有效。 */
    filelock_file_closing(fo->inode.sb, fo->inode.ino, fileobj_token_of(fo),
                          filelock_current_tgid());
    /* 已删除/被覆盖的孤儿 inode：最后一个打开引用消失后回收块与 inode
     * （此时页缓存已无使用者，先回写淘汰再释放，避免 inode 号复用串页）。 */
    if (fo->kind == KIND_FILE && fo->inode.sb != nullptr &&
        !inode_still_open(fo->inode.sb, fo->inode.ino)) {
        (void)wenkernel_ext2_reclaim_orphan(fo->inode.sb, fo->inode.ino);
    }
    fo->used = false;
    fo->pipe = nullptr;
}

/* 当前任务的 fd 表（无任务时退化到全局后备表，供内核自检使用）。 */
void** current_fds() {
    sched::Task* t = sched::current();
    if (t && t->fdtab) {
        return (void**)t->fdtab->fds;
    }
    return g_fallback_fds;
}

unsigned long long* current_cloexec() {
    sched::Task* t = sched::current();
    if (t && t->fdtab) return t->fdtab->cloexec;
    return g_fallback_cloexec;
}

inline bool cloexec_test(const unsigned long long* bits, int fd) {
    return (bits[fd >> 6] & (1ULL << (fd & 63))) != 0;
}
inline void cloexec_set(unsigned long long* bits, int fd, bool on) {
    const unsigned long long m = 1ULL << (fd & 63);
    if (on) bits[fd >> 6] |= m;
    else bits[fd >> 6] &= ~m;
}

/* fd 表锁（全局一把）。
 *
 * CLONE_FILES 让同一线程组的多个线程共享一张 fd 表，`fd_alloc` 的
 * 「扫最小空槽再写」在无锁时是两步：两个线程可能都判同一个槽为空，
 * 后写者覆盖先写者（前者拿到的 fd 实际指向另一个文件）。`close` 与
 * `open` 并发时同理会漏掉槽位清空。表本身很小（32 项），一把全局锁
 * 足够，也避免为每张表各配一把锁带来的生命周期问题。
 *
 * 阻塞路径**不得**持锁睡眠：`fileobj_ref()` 只在锁内取指针 + 加引用，
 * 引用在锁外随 IO 一起存活，最后由 `fileobj_put` 归还。 */
int s_fd_lock = 0;

inline unsigned long long fd_irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags) : : "memory");
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void fd_irq_restore(unsigned long long flags) {
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

inline unsigned long long fd_lock_acquire() {
    unsigned long long spins = 0;
    for (;;) {
        const unsigned long long flags = fd_irq_save();
        if (!__atomic_test_and_set(&s_fd_lock, __ATOMIC_ACQUIRE)) {
            return flags;
        }
        fd_irq_restore(flags);
        __asm__ volatile("pause" ::: "memory");
        if (++spins == 200000000ULL) {
            serial_write_str("[vfs] fd_lock spin stuck\r\n");
        }
    }
}

inline void fd_lock_release(unsigned long long flags) {
    __atomic_store_n(&s_fd_lock, 0, __ATOMIC_RELEASE);
    fd_irq_restore(flags);
}

int fd_alloc(void** fds, void* fo) {
    /* POSIX/Linux：新 fd 必须是**编号最小**的空闲槽，包括 0/1/2。
     * 不能从 3 开始扫——`close(0); open("/dev/null")` 必须拿回 0，
     * busybox ash 给后台作业重定向 stdin 时正是这么用的（它检查返回值
     * 是否等于 0，否则报 "can't open '/dev/null'"，而 errno 还是 0）。
     * 任务的 0/1/2 在 vfs_task_fds_init 里已被 console 占位对象填满，
     * 只有显式 close 之后才会空出来，这正是需要复用的情形。 */
    const unsigned long long flags = fd_lock_acquire();
    for (int i = 0; i < FDS_MAX; i++) {
        if (!fds[i]) {
            fds[i] = fo;
            cloexec_set(current_cloexec(), i, false);
            fd_lock_release(flags);
            wenkernel::wrc::account::fd_allocated();
            return i;
        }
    }
    fd_lock_release(flags);
    return -1;
}

void* fd_get(int fd) {
    if (fd < 0 || fd >= FDS_MAX) return nullptr;
    const unsigned long long flags = fd_lock_acquire();
    void* p = current_fds()[fd];
    fd_lock_release(flags);
    return p;
}

/* 取一个强引用（阻塞 IO 入口用）：fd 表锁内确认槽位仍指向一个活着的
 * 文件对象并 refs++。close 与阻塞读并发时，对象会活到读结束，不会在
 * 读的中途被回收复用。用完必须 fileobj_put。 */
FileObj* fileobj_ref(int fd) {
    if (fd < 0 || fd >= FDS_MAX) return nullptr;
    const unsigned long long flags = fd_lock_acquire();
    FileObj* fo = (FileObj*)current_fds()[fd];
    if (fo != nullptr && fo->used) {
        __atomic_add_fetch(&fo->refs, 1, __ATOMIC_ACQ_REL);
    } else {
        fo = nullptr;
    }
    fd_lock_release(flags);
    return fo;
}

bool str_eq(const char* a, const char* b) {
    while (*a && *b) {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return *a == *b;
}

bool mem_eq(const void* a, const void* b, uint64_t n) {
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (uint64_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return false;
    }
    return true;
}

/* M10.2：符号链接展开需要就地重写路径缓冲，所以自实现长度/拷贝/移动。
 * mem_move 对重叠区间按方向选择遍历顺序（向前搬时从后往前），mem_cpy 不保证。 */
int str_len(const char* s) {
    int n = 0;
    while (s[n]) n++;
    return n;
}

void mem_cpy(void* d, const void* s, uint64_t n) {
    memcpy(d, s, n);
}

/* 带 NUL 结尾的字符串拷贝（含 NUL）；d 有 fo 路径等固定上限，调用方先自查。 */
void str_cpy(char* d, const char* s) {
    uint64_t n = (uint64_t)str_len(s) + 1;
    mem_cpy(d, s, n);
}

void mem_move(void* d, const void* s, uint64_t n) {
    memmove(d, s, n);
}

/* M30：查找挂载点，返回子挂载 + 根 inode + 根 inode 类型。bind 一个普通文件后
 * 挂载点的类型是 FILE 而不是 DIR；若解析时一律当 DIR，stat() 会报告错误类型、
 * open 会按目录继续 lookup。detached（MNT_DETACH 留下的）条目不再被解析看见。 */
bool find_mount_xt(wenkernel_vfs_superblock* sb, uint64_t ino,
                   wenkernel_vfs_superblock** out, uint64_t* out_root_ino,
                   uint32_t* out_root_type) {
    int found = -1;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (m.used && !m.detached && m.parent_sb == (uint64_t)(uintptr_t)sb
            && m.parent_ino == ino) {
            found = i;
        }
    }
    if (found < 0) return false;
    Mount& m = mounts()[found];
    *out = m.child;
    if (out_root_ino) *out_root_ino = mount_root_ino(m);
    if (out_root_type) *out_root_type = mount_root_type(m);
    return true;
}

/* M28：查找挂载点，并返回子挂载的根 inode（pivot_root 的 bind 根可能不是
 * child->root_ino）。 */
bool find_mount_ex(wenkernel_vfs_superblock* sb, uint64_t ino,
                   wenkernel_vfs_superblock** out, uint64_t* out_root_ino) {
    return find_mount_xt(sb, ino, out, out_root_ino, nullptr);
}

/* 在挂载表中查找 (sb, ino) 是否为挂载点，返回子超级块。 */
bool find_mount(wenkernel_vfs_superblock* sb, uint64_t ino, wenkernel_vfs_superblock** out) {
    return find_mount_ex(sb, ino, out, nullptr);
}

/* ---- 路径（dentry）缓存 ----
 * 缓存 (sb, 父目录 ino, 名字) -> (子 ino, 类型)，避免对后端重复 lookup
 * （tmpfs 为线性扫描、procfs 为动态合成，代价不低）。开放寻址 + 线性探测，
 * 表满时覆盖 hash 槽；lookup 校验三键全等，陈旧条目至多导致 miss，不会错误命中。
 * 挂载点变化会清空全表以保持一致性；新建目录项不再无条件清空缓存。 */
constexpr int DCACHE_SIZE = 256;

struct DCacheEntry {
    bool used;
    uint64_t sb;
    uint64_t parent_ino;
    char name[WENKERNEL_VFS_NAME_MAX];
    uint64_t ino;
    uint32_t type;
};

DCacheEntry g_dcache[DCACHE_SIZE];
uint64_t g_dcache_hits = 0;

uint64_t dcache_hash(uint64_t sb, uint64_t parent_ino, const char* name) {
    uint64_t h = 14695981039346656037ULL; /* FNV-1a 64 位 */
    for (int i = 0; i < 8; i++) {
        h ^= (sb >> (i * 8)) & 0xFF;
        h *= 1099511628211ULL;
    }
    for (int i = 0; i < 8; i++) {
        h ^= (parent_ino >> (i * 8)) & 0xFF;
        h *= 1099511628211ULL;
    }
    while (*name) {
        h ^= (unsigned char)*name++;
        h *= 1099511628211ULL;
    }
    return h;
}

bool dcache_lookup(wenkernel_vfs_superblock* sb, uint64_t parent_ino, const char* name,
                   uint64_t* out_ino, uint32_t* out_type) {
    uint64_t h = dcache_hash((uint64_t)(uintptr_t)sb, parent_ino, name);
    for (int probe = 0; probe < DCACHE_SIZE; probe++) {
        DCacheEntry& e = g_dcache[(h + (uint64_t)probe) % DCACHE_SIZE];
        /* acquire 读 used：store 侧先写字段、最后 release 置 used，
         * 避免 SMP 下命中「used=true 但 name/ino 还是旧值」的半初始化条目。 */
        if (!__atomic_load_n(&e.used, __ATOMIC_ACQUIRE)) return false;
        if (e.sb == (uint64_t)(uintptr_t)sb && e.parent_ino == parent_ino &&
            str_eq(e.name, name)) {
            *out_ino = e.ino;
            *out_type = e.type;
            g_dcache_hits++;
            return true;
        }
    }
    return false;
}

void dcache_store(wenkernel_vfs_superblock* sb, uint64_t parent_ino, const char* name,
                  uint64_t ino, uint32_t type) {
    uint64_t h = dcache_hash((uint64_t)(uintptr_t)sb, parent_ino, name);
    int victim = -1;
    for (int probe = 0; probe < DCACHE_SIZE; probe++) {
        uint64_t idx = (h + (uint64_t)probe) % DCACHE_SIZE;
        DCacheEntry& e = g_dcache[idx];
        if (!e.used) {
            victim = (int)idx;
            break;
        }
        if (e.sb == (uint64_t)(uintptr_t)sb && e.parent_ino == parent_ino &&
            str_eq(e.name, name)) {
            victim = (int)idx; /* 已有同键条目：原地更新 */
            break;
        }
    }
    if (victim < 0) victim = (int)(h % DCACHE_SIZE); /* 表满：覆盖 hash 槽 */

    DCacheEntry& e = g_dcache[victim];
    /* 先摘掉旧条目，再写新字段，最后 release 置 used。读者要么看到
     * used=false（按 miss 走后端 lookup），要么看到完整的新条目。 */
    __atomic_store_n(&e.used, false, __ATOMIC_RELEASE);
    e.sb = (uint64_t)(uintptr_t)sb;
    e.parent_ino = parent_ino;
    int i = 0;
    while (name[i] && i < WENKERNEL_VFS_NAME_MAX - 1) {
        e.name[i] = name[i];
        i++;
    }
    e.name[i] = 0;
    e.ino = ino;
    e.type = type;
    __atomic_store_n(&e.used, true, __ATOMIC_RELEASE);
}

void dcache_clear() {
    for (int i = 0; i < DCACHE_SIZE; i++) g_dcache[i].used = false;
}

unsigned long long dcache_hit_count() { return (unsigned long long)g_dcache_hits; }

/* 将路径拆出父目录（写入 dir）与最后分量（返回指向 path 内偏移）。
 * 没有 '/' 的相对名（如 "at-rel.txt"）父目录是当前工作目录，不能填成 "/"：
 * 空串交给 vfs_resolve 会按 cwd 展开（见 vfs_resolve_ex），填 "/" 则会让
 * unlink/rmdir/link/symlink/mkdir/rename 把裸相对名错解析到根目录。 */
const char* split_parent(const char* path, char* dir, int dirsz) {
    int last = -1;
    for (int i = 0; path[i]; i++) {
        if (path[i] == '/') last = i;
    }
    if (last < 0) {
        dir[0] = 0;
        return path;
    }
    int n = 0;
    for (int i = 0; i <= last; i++) {
        if (n < dirsz - 1) dir[n++] = path[i];
    }
    dir[n] = 0;
    return path + last + 1;
}

/* M13：DAC 判定（capabilities + fsuid/fsgid，取代 M10.21 的 euid==0 全放行）。
 * - 判定用 fsuid/fsgid（不是 euid/egid），与 Linux 一致；setuid 只改 euid，
 *   文件访问身份由 setfsuid(2) 单独调整。
 * - CAP_DAC_OVERRIDE 越过 r/w；x 仍需目标上存在至少一个执行位（Linux 同款），
 *   目录的搜索权不受此限。
 * - CAP_DAC_READ_SEARCH 越过 r 与目录搜索权，但不给 w。
 * - 段选择与 Linux 一致：owner 命中用 0700 段、否则组命中用 0070 段、
 *   否则 0007 段；首个命中即用，不叠加。
 * - M33：存在 system.posix_acl_access 时改由 ACL 判定（acl_check），
 *   mode 段完全不再参与；ACL 损坏按 -EIO 拒绝。
 * - getattr 失败/缺失时保守放行（只读伪文件系统不给权限面）。
 * 返回 0 或 -WENKERNEL_EACCES。 */
int vfs_permission(const Inode& in, bool want_r, bool want_w, bool want_x) {
    if (!in.sb || !in.sb->ops || !in.sb->ops->getattr) {
        return 0;
    }
    struct wenkernel_vfs_attr attr = {};
    if (in.sb->ops->getattr(in.sb, in.ino, &attr) != 0) {
        return 0;
    }
    const bool any_x = (attr.mode & 0111u) != 0;
    const bool is_dir = (attr.type == WENKERNEL_NODE_DIR);
    if (security::current_has_cap(security::CAP_DAC_OVERRIDE)) {
        if (!want_x || any_x || is_dir) {
            return 0;
        }
    }
    if (security::current_has_cap(security::CAP_DAC_READ_SEARCH)) {
        if (!want_w && (!want_x || any_x || is_dir)) {
            return 0;
        }
    }
    /* M33：有 access ACL 时完全取代三段 mode 位判定（能力放行已在上方完成，
     * 与 Linux 的 generic_permission 顺序一致）。ACL 内容损坏按 -EIO 拒绝，
     * 不能退化成「没有 ACL」——否则坏属性等于静默放开权限。 */
    {
        Acl acl;
        const int ar = acl_load(in, kAclAccessName, &acl);
        if (ar == 0) return acl_check(attr, acl, want_r, want_w, want_x);
        /* 只有「确实没有 ACL」才回退 mode 位；ACL 存在但读坏/内容不合规时失败
         * 关闭（Linux 也把 get_inode_acl 的错误直接返回，不会退化成 mode 判定）。 */
        if (ar != -WENKERNEL_ENODATA && ar != -WENKERNEL_EOPNOTSUPP) return -WENKERNEL_EIO;
    }
    const unsigned fsuid = security::current_fsuid();
    const unsigned fsgid = security::current_fsgid();
    uint32_t bits;
    if (attr.uid == fsuid) {
        bits = (attr.mode >> 6) & 7u;
    } else if (attr.gid == fsgid) {
        bits = (attr.mode >> 3) & 7u;
    } else {
        bits = attr.mode & 7u;
    }
    if (want_r && (bits & 4u) == 0) return -WENKERNEL_EACCES;
    if (want_w && (bits & 2u) == 0) return -WENKERNEL_EACCES;
    if (want_x && (bits & 1u) == 0) return -WENKERNEL_EACCES;
    return 0;
}

/* M13：Landlock 强制点。abs 必须是已规范化的绝对路径。 */
int ll_guard(const char* abs, uint32_t access) {
    if (!abs || !abs[0]) return 0;
    return security::landlock_check(abs, access);
}

/* M13：sticky 位（S_ISVTX）对删除/改名的约束：只有目录属主、文件属主或
 * 拥有 CAP_FOWNER 的调用者才能删/改该目录下的条目。返回 0 或 -WENKERNEL_EPERM。 */
int sticky_check(const Inode& dir_inode, const struct wenkernel_vfs_attr& victim, bool have_victim) {
    struct wenkernel_vfs_attr dattr = {};
    if (!dir_inode.sb || !dir_inode.sb->ops || !dir_inode.sb->ops->getattr) return 0;
    if (dir_inode.sb->ops->getattr(dir_inode.sb, dir_inode.ino, &dattr) != 0) return 0;
    if ((dattr.mode & 01000u) == 0) return 0;
    if (security::current_has_cap(security::CAP_FOWNER)) return 0;
    const unsigned fsuid = security::current_fsuid();
    if (dattr.uid == fsuid) return 0;
    if (have_victim && victim.uid == fsuid) return 0;
    return -WENKERNEL_EPERM;
}

/* M13：读一个已规范化绝对路径对应的属性（父目录判定用）。 */
bool stat_abs(const char* abs, struct wenkernel_vfs_attr* out) {
    if (!abs || !abs[0] || !out) return false;
    Inode in;
    if (vfs_resolve(abs, &in) != 0) return false;
    if (!in.sb || !in.sb->ops || !in.sb->ops->getattr) return false;
    struct wenkernel_vfs_attr a = {};
    if (in.sb->ops->getattr(in.sb, in.ino, &a) != 0) return false;
    *out = a;
    return true;
}

/* M13：setgid 目录继承（Linux 语义）。
 * - 父目录带 S_ISGID 时，新建条目的组取父目录的组；
 * - 新建的**子目录**自身也带 S_ISGID（继续向下继承）；
 * - 调用者无 CAP_FSETID 时不给新文件保留 setuid/setgid 位。
 * 尽力而为：后端无 setattr（只读伪文件系统）时静默跳过。 */
void apply_dir_inheritance(const char* parent_abs, const char* child_abs, bool child_is_dir,
                           uint32_t* child_mode_io) {
    struct wenkernel_vfs_attr pa = {};
    if (!stat_abs(parent_abs, &pa)) return;
    if ((pa.mode & 02000u) == 0) return;
    Inode ci;
    if (vfs_resolve(child_abs, &ci) != 0) return;
    if (!ci.sb || !ci.sb->ops || !ci.sb->ops->setattr) return;
    struct wenkernel_vfs_setattr sa = {};
    sa.valid = WENKERNEL_ATTR_GID;
    sa.gid = pa.gid;
    if (child_is_dir && security::current_has_cap(security::CAP_FSETID)) {
        const uint32_t base = (child_mode_io && *child_mode_io) ? *child_mode_io : 0755u;
        sa.valid |= WENKERNEL_ATTR_MODE;
        sa.mode = base | 02000u;
        if (child_mode_io) *child_mode_io = sa.mode;
    }
    (void)ci.sb->ops->setattr(ci.sb, ci.ino, &sa);
}

/* M13：创建类操作的 Landlock 访问位（按节点类型选 MAKE_*）。 */
uint32_t ll_make_bit(uint32_t node_type) {
    switch (node_type) {
    case WENKERNEL_NODE_DIR:
        return security::LL_FS_MAKE_DIR;
    case WENKERNEL_NODE_CHARDEV:
        return security::LL_FS_MAKE_CHAR;
    case WENKERNEL_NODE_BLOCKDEV:
        return security::LL_FS_MAKE_BLOCK;
    case WENKERNEL_NODE_SYMLINK:
        return security::LL_FS_MAKE_SYM;
    case WENKERNEL_NODE_SOCKET:
        return security::LL_FS_MAKE_SOCK;
    default:
        return security::LL_FS_MAKE_REG;
    }
}

} // namespace

/* ---- M8.6：每任务 fd 表 / dup / pipe ---- */

void vfs_task_fds_init(void** fds) {
    for (int i = 0; i < FDS_MAX; i++) fds[i] = nullptr;
    /* 0/1/2 共享同一 console 对象（stdin/stdout/stderr）。 */
    FileObj* c = fileobj_alloc(KIND_CONSOLE);
    if (c) {
        c->refs = 3;
        fds[0] = c;
        fds[1] = c;
        fds[2] = c;
        wenkernel::wrc::account::fd_allocated();
        wenkernel::wrc::account::fd_allocated();
        wenkernel::wrc::account::fd_allocated();
    }
}

void vfs_task_fds_fork(void* const* parent, void** child) {
    for (int i = 0; i < FDS_MAX; i++) {
        child[i] = parent[i];
        if (parent[i]) {
            __atomic_add_fetch(&((FileObj*)parent[i])->refs, 1, __ATOMIC_ACQ_REL);
            wenkernel::wrc::account::fd_allocated();
        }
    }
}

void vfs_task_fds_release(void** fds) {
    for (int i = 0; i < FDS_MAX; i++) {
        void* slot = nullptr;
        {
            const unsigned long long flags = fd_lock_acquire();
            slot = fds[i];
            fds[i] = nullptr;
            fd_lock_release(flags);
        }
        if (slot) {
            fileobj_put((FileObj*)slot);
            wenkernel::wrc::account::fd_released();
        }
    }
}

long vfs_dup(long fd) {
    const unsigned long long flags = fd_lock_acquire();
    void** fds = current_fds();
    FileObj* fo = (fd >= 0 && fd < FDS_MAX) ? (FileObj*)fds[fd] : nullptr;
    if (!fo || !fo->used) {
        fd_lock_release(flags);
        return -WENKERNEL_EBADF;
    }
    int nfd = -1;
    for (int i = 0; i < FDS_MAX; i++) {
        if (!fds[i]) {
            fds[i] = fo;
            nfd = i;
            break;
        }
    }
    if (nfd >= 0) {
        cloexec_set(current_cloexec(), nfd, false);
        __atomic_add_fetch(&fo->refs, 1, __ATOMIC_ACQ_REL);
    }
    fd_lock_release(flags);
    if (nfd < 0) return -WENKERNEL_EMFILE;
    wenkernel::wrc::account::fd_allocated();
    return (long)nfd;
}

long vfs_dup2(long oldfd, long newfd) {
    if (newfd < 0 || newfd >= FDS_MAX || oldfd < 0 || oldfd >= FDS_MAX) {
        return -WENKERNEL_EBADF;
    }
    if (oldfd == newfd) {
        FileObj* same = (FileObj*)fd_get((int)oldfd);
        return (same && same->used) ? newfd : -WENKERNEL_EBADF;
    }
    FileObj* old = nullptr;
    {
        const unsigned long long flags = fd_lock_acquire();
        void** fds = current_fds();
        FileObj* fo = (FileObj*)fds[oldfd];
        if (!fo || !fo->used) {
            fd_lock_release(flags);
            return -WENKERNEL_EBADF;
        }
        old = (FileObj*)fds[newfd];
        fds[newfd] = fo;
        cloexec_set(current_cloexec(), (int)newfd, false); /* dup2 清除 FD_CLOEXEC */
        __atomic_add_fetch(&fo->refs, 1, __ATOMIC_ACQ_REL);
        fd_lock_release(flags);
    }
    if (old) {
        fileobj_put(old);
    } else {
        wenkernel::wrc::account::fd_allocated();
    }
    return newfd;
}

/* F_DUPFD/F_DUPFD_CLOEXEC：返回 >= minfd 的最小空闲 fd。
 * minfd 可以是 0..2——Linux 不保留标准流编号，close 之后的槽位可复用。 */
long vfs_dup_from(long fd, long minfd) {
    int start = (int)(minfd < 0 ? 0 : minfd);
    if (start >= FDS_MAX) return -WENKERNEL_EINVAL;
    const unsigned long long flags = fd_lock_acquire();
    void** fds = current_fds();
    FileObj* fo = (fd >= 0 && fd < FDS_MAX) ? (FileObj*)fds[fd] : nullptr;
    if (!fo || !fo->used) {
        fd_lock_release(flags);
        return -WENKERNEL_EBADF;
    }
    int got = -1;
    for (int i = start; i < FDS_MAX; i++) {
        if (!fds[i]) {
            fds[i] = fo;
            cloexec_set(current_cloexec(), i, false);
            __atomic_add_fetch(&fo->refs, 1, __ATOMIC_ACQ_REL);
            got = i;
            break;
        }
    }
    fd_lock_release(flags);
    if (got < 0) return -WENKERNEL_EMFILE;
    wenkernel::wrc::account::fd_allocated();
    return (long)got;
}

long vfs_pipe(long* out2) {
    if (!out2) return -WENKERNEL_EINVAL;
    Pipe* p = nullptr;
    for (int i = 0; i < MAX_PIPES; i++) {
        if (!g_pipes[i].used) {
            p = &g_pipes[i];
            break;
        }
    }
    if (!p) return -WENKERNEL_EMFILE;
    p->used = true;
    p->readers = 1;
    p->writers = 1;
    p->rpos = 0;
    p->wpos = 0;
    p->count = 0;
    sched::wait_queue_init(&p->read_waiters);
    sched::wait_queue_init(&p->write_waiters);

    FileObj* r = fileobj_alloc(KIND_PIPE_READ);
    FileObj* w = fileobj_alloc(KIND_PIPE_WRITE);
    if (!r || !w) {
        if (r) fileobj_put(r);
        if (w) fileobj_put(w);
        p->used = false;
        return -WENKERNEL_EMFILE;
    }
    r->pipe = p;
    w->pipe = p;

    void** fds = current_fds();
    int rfd = fd_alloc(fds, r);
    if (rfd < 0) {
        fileobj_put(r);
        fileobj_put(w);
        p->used = false;
        return -WENKERNEL_EMFILE;
    }
    int wfd = fd_alloc(fds, w);
    if (wfd < 0) {
        fds[rfd] = nullptr;
        wenkernel::wrc::account::fd_released();
        fileobj_put(r);
        fileobj_put(w);
        p->used = false;
        return -WENKERNEL_EMFILE;
    }
    out2[0] = rfd;
    out2[1] = wfd;
    return 0;
}

void vfs_init() {
    for (int i = 0; i < MAX_MOUNTS; i++) mounts()[i].used = false;
    for (int i = 0; i < MAX_MOUNT_TABLES; i++) g_mount_table_used[i] = false;
    for (int i = 0; i < MAX_FILEOBJS; i++) g_fileobjs[i].used = false;
    for (int i = 0; i < MAX_PIPES; i++) g_pipes[i].used = false;
    for (int i = 0; i < FDS_MAX; i++) g_fallback_fds[i] = nullptr;
    /* 启动上下文（idle/kmain）没有 fdtab，走这张后备表。它也必须占住
     * 0/1/2：否则 fd_alloc 按 POSIX 返回最小空闲号时，内核自测第一次
     * open 就拿到 0，而所有自测都用 `fd < 3` 判失败（更糟的是 fd 1 被
     * 文件占用后，后续内核日志/自测输出会写进那个文件）。 */
    vfs_task_fds_init(g_fallback_fds);
    dcache_clear();
    root_sb() = nullptr;
}

int vfs_mount_root(wenkernel_vfs_superblock* sb) {
    if (!sb || !sb->ops) return -WENKERNEL_EINVAL;
    dcache_clear(); /* 根变化使既有解析结果失效 */
    root_sb() = sb;
    /* M30：新根的传播属性回到 private（Linux 的默认；启动时 tmpfs 根不需要
     * 向外传播任何东西，systemd 之后自己会 make-rshared /）。 */
    cur_table()->root_prop = WENKERNEL_PROP_PRIVATE;
    cur_table()->root_group = 0;
    return 0;
}

/* M30：abs 处的传播上下文——anchor 是最近的封套挂载点路径（根挂载为 "/"），
 * group 是该挂载的共享组；group==0 表示这次事件不外传（private/slave/unbindable）。 */
static void propagation_ctx(const char* abs, const char** anchor, uint32_t* group) {
    int idx = enclosing_mount_idx(abs);
    if (idx < 0) {
        *anchor = "/";
        *group = (cur_table()->root_prop == WENKERNEL_PROP_SHARED) ? cur_table()->root_group : 0;
        return;
    }
    *anchor = mounts()[idx].mp_path[0] ? mounts()[idx].mp_path : "/";
    *group = (mounts()[idx].prop == WENKERNEL_PROP_SHARED) ? mounts()[idx].peer_group : 0;
}

/* M30：在一个 peer 锚点上复制一次挂载事件。peer_anchor="/" 表示根挂载。 */
static void propagate_one_peer(const char* peer_anchor, const char* abs, const char* suffix,
                               wenkernel_vfs_superblock* child, uint64_t root_ino,
                               uint32_t root_type, uint32_t new_group, const char* root_path) {
    char peer_path[VFS_PATH_MAX];
    if (path_join(peer_anchor, suffix, peer_path, sizeof(peer_path)) != 0) return;
    if (str_eq(peer_path, abs)) return; /* 就是事件发生的那一条，不复制到自己身上 */
    Inode pin;
    if (vfs_resolve_ex(peer_path, &pin, false) != 0) return;
    if (mount_idx_at(pin.sb, pin.ino) >= 0) return; /* peer 上已有挂载，跳过 */
    if (mount_insert(cur_table(), (uint64_t)(uintptr_t)pin.sb, pin.ino, child, root_ino,
                     root_type, peer_path, root_path) != 0) {
        return;
    }
    int ni = mount_idx_at(pin.sb, pin.ino);
    if (ni >= 0) {
        mounts()[ni].prop = WENKERNEL_PROP_SHARED;
        mounts()[ni].peer_group = new_group;
    }
}

/* M36：跨挂载命名空间的传播。每个命名空间是挂载表的副本，克隆时 peer 组号原样
 * 复制，因此同一 peer 组在不同表里的挂载互为 peer（Linux 的跨 ns 传播语义）。
 * 在指定表（cur_table() 已切到 t）的 peer 锚点上复制一次挂载事件。 */
static void propagate_one_peer_in_table(const char* peer_anchor, const char* suffix,
                                        wenkernel_vfs_superblock* child, uint64_t root_ino,
                                        uint32_t root_type, uint32_t new_group,
                                        const char* root_path) {
    char peer_path[VFS_PATH_MAX];
    if (path_join(peer_anchor, suffix, peer_path, sizeof(peer_path)) != 0) return;
    Inode pin;
    if (vfs_resolve_ex(peer_path, &pin, false) != 0) return;
    if (mount_idx_at(pin.sb, pin.ino) >= 0) return; /* peer 上已有挂载，跳过 */
    if (mount_insert(cur_table(), (uint64_t)(uintptr_t)pin.sb, pin.ino, child, root_ino,
                     root_type, peer_path, root_path) != 0) {
        return;
    }
    int ni = mount_idx_at(pin.sb, pin.ino);
    if (ni >= 0) {
        mounts()[ni].prop = WENKERNEL_PROP_SHARED;
        mounts()[ni].peer_group = new_group;
    }
}

/* 把 cur_table() 里的挂载事件复制到其它活动挂载表里同组 peer 的对应路径。 */
static void propagate_to_other_tables(const char* abs, uint32_t group, const char* anchor,
                                      wenkernel_vfs_superblock* child, uint64_t root_ino,
                                      uint32_t root_type, uint32_t new_group,
                                      const char* root_path) {
    if (!group || !child) return;
    const char* suffix = path_suffix_of(abs, anchor);
    VfsMountTable* self = cur_table();
    VfsMountTable* tables[MAX_MOUNT_TABLES + 1];
    int nt = 0;
    tables[nt++] = &g_default_mounts;
    for (int i = 0; i < MAX_MOUNT_TABLES; i++) {
        if (g_mount_table_used[i]) tables[nt++] = &g_mount_tables[i];
    }
    for (int ti = 0; ti < nt; ti++) {
        VfsMountTable* t = tables[ti];
        if (t == self || !t->root) continue;
        g_table_override = t;
        dcache_clear(); /* dcache 以路径为键，换表后不能复用旧条目 */
        if (t->root_prop == WENKERNEL_PROP_SHARED && t->root_group == group) {
            propagate_one_peer_in_table("/", suffix, child, root_ino, root_type, new_group, root_path);
        }
        for (int i = 0; i < MAX_MOUNTS; i++) {
            Mount& m = t->m[i];
            if (!m.used || m.detached) continue;
            if (m.prop != WENKERNEL_PROP_SHARED || m.peer_group != group) continue;
            propagate_one_peer_in_table(m.mp_path[0] ? m.mp_path : "/", suffix, child, root_ino,
                                        root_type, new_group, root_path);
        }
        g_table_override = nullptr;
        dcache_clear();
    }
}

/* M30：把一次挂载事件复制到共享组的每个 peer，返回新 peer 组号（0 = 没传播）。
 * Linux 语义：shared 父挂载下新建的挂载自身也成为一个新 peer 组的成员，这样
 * 继续在它上面挂载还能再往外传一层。 */
static uint32_t propagate_mount_event(const char* abs, uint32_t group, const char* anchor,
                                      wenkernel_vfs_superblock* child, uint64_t root_ino,
                                      uint32_t root_type, const char* root_path = "/") {
    if (!group) return 0;
    uint32_t new_group = alloc_peer_group();
    const char* suffix = path_suffix_of(abs, anchor);
    if (cur_table()->root_prop == WENKERNEL_PROP_SHARED && cur_table()->root_group == group) {
        propagate_one_peer("/", abs, suffix, child, root_ino, root_type, new_group, root_path);
    }
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached) continue;
        if (m.prop != WENKERNEL_PROP_SHARED || m.peer_group != group) continue;
        propagate_one_peer(m.mp_path[0] ? m.mp_path : "/", abs, suffix, child, root_ino, root_type,
                           new_group, root_path);
    }
    propagate_to_other_tables(abs, group, anchor, child, root_ino, root_type, new_group, root_path);
    return new_group;
}

/* M36：systemd 的 mount_nofollow() 先打开 O_PATH fd，再把目标写成
 * /proc/self/fd/<n> 调 mount(2)/mount_setattr(2)。该路径是 procfs 魔链，
 * 而挂载表按路径字符串记账，不解析魔链会记错 mp_path（后续 umount/MS_MOVE
 * 按字符串找槽就失败）。这里把 self/thread-self 的 fd 路径换回真实路径。 */
/* 解析 /proc/self/fd/<n> 或 /proc/thread-self/fd/<n> 的 fd 号（非此形态 -1）。 */
static int parse_self_fd_path(const char* abs) {
    static const char self_pfx[] = "/proc/self/fd/";
    static const char self_thr_pfx[] = "/proc/thread-self/fd/";
    const char* p = nullptr;
    const int sl = str_len(abs);
    if (sl > (int)(sizeof(self_pfx) - 1)
        && mem_eq(abs, self_pfx, sizeof(self_pfx) - 1)) {
        p = abs + sizeof(self_pfx) - 1;
    } else if (sl > (int)(sizeof(self_thr_pfx) - 1)
               && mem_eq(abs, self_thr_pfx, sizeof(self_thr_pfx) - 1)) {
        p = abs + sizeof(self_thr_pfx) - 1;
    }
    if (!p) return -1;
    uint64_t fd = 0;
    int n = 0;
    while (*p >= '0' && *p <= '9' && n < 6) {
        fd = fd * 10 + (uint64_t)(*p - '0');
        p++;
        n++;
    }
    if (n == 0 || *p != 0 || fd >= (uint64_t)FDS_MAX) return -1;
    return (int)fd;
}

/* 按 fd 的 inode 在挂载表里反查它所在的挂载点路径：O_PATH fd 打开的是挂载点
 * 根（例如 /dev），fo->path 可能已过时，但 inode 反查总能对到当前槽位。 */
static bool fd_inode_mount_path(FileObj* fo, char* out, uint64_t cap) {
    if (!fo || fo->kind != KIND_FILE || !fo->inode.sb) return false;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached || !m.child) continue;
        if (m.child != fo->inode.sb) continue;
        if (mount_root_ino(m) != fo->inode.ino) continue;
        if (!m.mp_path[0] || (uint64_t)str_len(m.mp_path) + 1 > cap) continue;
        str_cpy(out, m.mp_path);
        return true;
    }
    return false;
}

/* 把 /proc/self/fd/<n> 目标换成挂载表记账用的真实路径。 */
static bool resolve_proc_fd_path(const char* abs, char* out, uint64_t cap) {
    const int fd = parse_self_fd_path(abs);
    if (fd < 0) return false;
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo || fo->kind != KIND_FILE) return false;
    if (fd_inode_mount_path(fo, out, cap)) return true;
    if (fo->path[0] && (uint64_t)str_len(fo->path) + 1 <= cap) {
        str_cpy(out, fo->path);
        return true;
    }
    return false;
}

int vfs_mount(const char* path, wenkernel_vfs_superblock* sb) {
    if (!sb || !sb->ops || !root_sb() || !path) return -WENKERNEL_EINVAL;

    Inode in;
    int rc = vfs_resolve(path, &in);
    if (rc != 0) return rc;
    if (in.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    char abs[VFS_PATH_MAX];
    rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return rc;
    {
        char real[VFS_PATH_MAX];
        if (resolve_proc_fd_path(abs, real, sizeof(real))) str_cpy(abs, real);
    }

    vfs_mounts_gc();
    /* M36：Linux 允许同一挂载点叠挂（mount(2) 直接把新层盖在旧层上），
     * systemd 的凭据工作区会连续在 /dev/shm 上尝试 tmpfs/ramfs/tmpfs。 */

    const char* anchor = "/";
    uint32_t group = 0;
    propagation_ctx(abs, &anchor, &group);

    rc = mount_insert(cur_table(), (uint64_t)(uintptr_t)in.sb, in.ino, sb, 0, WENKERNEL_NODE_DIR, abs);
    if (rc != 0) return rc;
    dcache_clear(); /* 挂载点变化会影响路径解析结果 */
    if (group) {
        uint32_t ng = propagate_mount_event(abs, group, anchor, sb, 0, WENKERNEL_NODE_DIR);
        int slot = mount_idx_at(in.sb, in.ino);
        if (slot >= 0 && ng) {
            mounts()[slot].prop = WENKERNEL_PROP_SHARED;
            mounts()[slot].peer_group = ng;
        }
    }
    return 0;
}

/* M30：bind 挂载（MS_BIND / MS_BIND|MS_REC）。
 * 复用源 superblock，根 inode 就是 src 解析出来的那个节点——所以 bind 一个
 * 子目录、甚至一个普通文件都合法，与 Linux 一致（文件 bind 让 /etc/resolv.conf
 * 这种单文件覆盖成为可能，容器与 systemd 都依赖它）。
 * recursive=true 时把 src 之下已有的每个挂载照搬一份到 dst 下的同一相对位置，
 * 按路径升序处理保证父先于子。 */
int vfs_bind_mount(const char* src, const char* dst, bool recursive) {
    if (!src || !dst || !root_sb()) return -WENKERNEL_EINVAL;

    char abs_src[VFS_PATH_MAX];
    char abs_dst[VFS_PATH_MAX];
    int rc = vfs_normalize(src, abs_src, sizeof(abs_src));
    if (rc != 0) return rc;
    rc = vfs_normalize(dst, abs_dst, sizeof(abs_dst));
    if (rc != 0) return rc;
    {
        char real[VFS_PATH_MAX];
        if (resolve_proc_fd_path(abs_src, real, sizeof(real))) str_cpy(abs_src, real);
        if (resolve_proc_fd_path(abs_dst, real, sizeof(real))) str_cpy(abs_dst, real);
    }

    Inode si;
    rc = vfs_resolve(abs_src, &si);
    if (rc != 0) return rc;

    Inode di;
    rc = vfs_resolve(abs_dst, &di);
    if (rc != 0) return rc;
    /* 类型必须匹配：目录只能 bind 到目录，文件只能 bind 到文件。Linux
     * do_loopback 用 d_is_dir 双边比较，两个方向都报 -ENOTDIR，这里照抄。 */
    if ((si.type == WENKERNEL_NODE_DIR) != (di.type == WENKERNEL_NODE_DIR)) {
        return -WENKERNEL_ENOTDIR;
    }

    vfs_mounts_gc();

    const char* anchor = "/";
    uint32_t group = 0;
    propagation_ctx(abs_dst, &anchor, &group);

    /* M36：mountinfo 的 root 字段——bind 源在源文件系统内的路径。
     * 优先沿最长的同 superblock 封套挂载拼接（这样 bind 一个 bind 后的子目录
     * 会得到嵌套后的路径），找不到封套时相对根文件系统就是 abs_src 本身。 */
    char bind_root[FO_PATH_MAX];
    {
        int best = -1;
        uint64_t best_len = 0;
        for (int i = 0; i < MAX_MOUNTS; i++) {
            Mount& m = mounts()[i];
            if (!m.used || m.detached || m.child != si.sb) continue;
            if (!path_is_under(abs_src, m.mp_path)) continue;
            uint64_t l = (uint64_t)str_len(m.mp_path);
            if (l > best_len) {
                best_len = l;
                best = i;
            }
        }
        if (best >= 0) {
            const Mount& bm = mounts()[best];
            const char* suf = path_suffix_of(abs_src, bm.mp_path);
            const char* base = bm.root_path[0] ? bm.root_path : "/";
            if (path_join(base, suf, bind_root, sizeof(bind_root)) != 0 || !bind_root[0]) {
                str_cpy(bind_root, "/");
            }
        } else {
            if ((uint64_t)str_len(abs_src) + 1 > sizeof(bind_root)) {
                return -WENKERNEL_ENAMETOOLONG;
            }
            str_cpy(bind_root, abs_src);
        }
    }

    rc = mount_insert(cur_table(), (uint64_t)(uintptr_t)di.sb, di.ino, si.sb, si.ino, si.type,
                      abs_dst, bind_root);
    if (rc != 0) return rc;
    int slot = mount_idx_at(di.sb, di.ino);
    dcache_clear();
    if (group && slot >= 0) {
        uint32_t ng = propagate_mount_event(abs_dst, group, anchor, si.sb, si.ino, si.type, bind_root);
        if (ng) {
            mounts()[slot].prop = WENKERNEL_PROP_SHARED;
            mounts()[slot].peer_group = ng;
        }
    }

    if (!recursive) return 0;

    /* 收集 src 之下的既有挂载，按 mp_path 长度升序（父先于子）。 */
    int order[MAX_MOUNTS];
    int cnt = 0;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached || i == slot) continue;
        if (!m.mp_path[0] || str_eq(m.mp_path, abs_src)) continue;
        if (!path_is_under(m.mp_path, abs_src)) continue;
        order[cnt++] = i;
    }
    for (int a = 1; a < cnt; a++) {
        int key = order[a];
        int bl = str_len(mounts()[key].mp_path);
        int b = a - 1;
        while (b >= 0 && str_len(mounts()[order[b]].mp_path) > bl) {
            order[b + 1] = order[b];
            b--;
        }
        order[b + 1] = key;
    }
    for (int a = 0; a < cnt; a++) {
        Mount& sub = mounts()[order[a]];
        char sub_dst[VFS_PATH_MAX];
        const char* suffix = path_suffix_of(sub.mp_path, abs_src);
        if (path_join(abs_dst, suffix, sub_dst, sizeof(sub_dst)) != 0) continue;
        Inode pi;
        if (vfs_resolve_ex(sub_dst, &pi, false) != 0) continue;
        wenkernel_vfs_superblock* sub_child = sub.child;
        uint64_t sub_ino = mount_root_ino(sub);
        uint32_t sub_type = mount_root_type(sub);
        char sub_root[FO_PATH_MAX];
        str_cpy(sub_root, sub.root_path[0] ? sub.root_path : "/");
        rc = mount_insert(cur_table(), (uint64_t)(uintptr_t)pi.sb, pi.ino, sub_child, sub_ino,
                          sub_type, sub_dst, sub_root);
        if (rc != 0) continue;
        const char* sub_anchor = "/";
        uint32_t sub_group = 0;
        propagation_ctx(sub_dst, &sub_anchor, &sub_group);
        if (sub_group) {
            uint32_t ng = propagate_mount_event(sub_dst, sub_group, sub_anchor, sub_child, sub_ino,
                                               sub_type, sub_root);
            int ni = mount_idx_at(pi.sb, pi.ino);
            if (ni >= 0 && ng) {
                mounts()[ni].prop = WENKERNEL_PROP_SHARED;
                mounts()[ni].peer_group = ng;
            }
        }
    }
    dcache_clear();
    return 0;
}

/* M30：MS_MOVE。src 必须是一个挂载点；dst 必须存在且其上没有挂载。
 * src 之下的挂载随父一起搬走（重写 mp_path 前缀），不允许把挂载搬进自己的
 * 子树（那会造出环）。 */
int vfs_move_mount_path(const char* src, const char* dst) {
    if (!src || !dst || !root_sb()) return -WENKERNEL_EINVAL;

    char abs_src[VFS_PATH_MAX];
    char abs_dst[VFS_PATH_MAX];
    int rc = vfs_normalize(src, abs_src, sizeof(abs_src));
    if (rc != 0) return rc;
    rc = vfs_normalize(dst, abs_dst, sizeof(abs_dst));
    if (rc != 0) return rc;
    {
        char real[VFS_PATH_MAX];
        if (resolve_proc_fd_path(abs_src, real, sizeof(real))) str_cpy(abs_src, real);
        if (resolve_proc_fd_path(abs_dst, real, sizeof(real))) str_cpy(abs_dst, real);
    }
    if (str_eq(abs_src, "/")) return -WENKERNEL_EINVAL; /* 根挂载不可搬 */
    if (path_is_under(abs_dst, abs_src)) return -WENKERNEL_EINVAL;

    vfs_mounts_gc();
    int idx = -1;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached) continue;
        if (m.mp_path[0] && str_eq(m.mp_path, abs_src)) {
            idx = i;
            break;
        }
    }
    if (idx < 0) return -WENKERNEL_EINVAL; /* src 不是挂载点 */

    Inode di;
    rc = vfs_resolve(abs_dst, &di);
    if (rc != 0) return rc;
    if (di.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    if (mount_idx_at(di.sb, di.ino) >= 0) return -WENKERNEL_EBUSY;

    /* M36：移动前先取目标位置所在挂载的传播上下文（移动后 abs_dst 本身就成了
     * 挂载点，enclosing_mount_idx 会查到它自己）。 */
    const char* prop_anchor = "/";
    uint32_t prop_group = 0;
    propagation_ctx(abs_dst, &prop_anchor, &prop_group);

    Mount& self = mounts()[idx];
    uint64_t pl = (uint64_t)str_len(abs_dst);
    if (pl + 1 > sizeof(self.mp_path)) return -WENKERNEL_ENAMETOOLONG;
    mem_cpy(self.mp_path, abs_dst, pl + 1);
    self.parent_sb = (uint64_t)(uintptr_t)di.sb;
    self.parent_ino = di.ino;

    /* 子挂载随后按新前缀重写。abs_src 是本地副本、不会被上面的写回改掉，所以
     * 逐个就地重写即可；后缀先拷进小缓冲，避免 path_suffix_of 的结果与写目标重叠。
     * （不预先算满表的新路径：那份缓冲是 MAX_MOUNTS*FO_PATH_MAX = 16 KiB，
     * 内核栈只有 64 KiB，不值得。） */
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached || i == idx) continue;
        if (!m.mp_path[0] || !path_is_under(m.mp_path, abs_src)) continue;
        char sfx[FO_PATH_MAX];
        str_cpy(sfx, path_suffix_of(m.mp_path, abs_src));
        char np[FO_PATH_MAX];
        if (path_join(abs_dst, sfx, np, sizeof(np)) != 0) continue;
        str_cpy(m.mp_path, np);
    }
    /* M36：跨命名空间传播移动事件（systemd 的 sd-mkdcreds 在私有挂载 ns 里把
     * /dev/shm 上的凭据挂载 MS_MOVE 到 /run/credentials/<unit>，父进程所在的
     * 挂载表靠 /run 这个 shared peer 收到同路径的挂载）。 */
    if (prop_group) {
        uint32_t ng = alloc_peer_group();
        wenkernel_vfs_superblock* mv_child = self.child;
        uint64_t mv_ino = mount_root_ino(self);
        uint32_t mv_type = mount_root_type(self);
        self.prop = WENKERNEL_PROP_SHARED;
        self.peer_group = ng;
        propagate_to_other_tables(abs_dst, prop_group, prop_anchor, mv_child, mv_ino, mv_type, ng,
                                  self.root_path[0] ? self.root_path : "/");
    }
    dcache_clear();
    return 0;
}

/* M30：把 (根挂载 / 某个挂载槽) 的传播属性写成 prop/g。 */
static const char* process_root();

static void apply_prop(bool is_root, int idx, uint32_t prop, uint32_t g) {
    uint32_t keep = (prop == WENKERNEL_PROP_SHARED || prop == WENKERNEL_PROP_SLAVE) ? g : 0;
    if (is_root) {
        cur_table()->root_prop = prop;
        cur_table()->root_group = keep;
    }
    if (idx < 0 || idx >= MAX_MOUNTS) return;
    mounts()[idx].prop = prop;
    mounts()[idx].peer_group = keep;
}

/* M30：MS_SHARED / MS_SLAVE / MS_PRIVATE / MS_UNBINDABLE。
 * path 必须是挂载点本身（"/" 代表根挂载）；recursive 时作用于整棵子树，且
 * 递归 make-shared 让整棵子树进入同一个新 peer 组（Linux 同）。
 * 语义简化见 docs/m10_compat.md：slave 只记录主组号，不真正从主组收事件；
 * unbindable 目前只影响 mountinfo 的 unbindable 标记。 */
int vfs_set_propagation(const char* path, uint32_t prop, bool recursive) {
    if (!path || !root_sb()) return -WENKERNEL_EINVAL;
    if (prop != WENKERNEL_PROP_PRIVATE && prop != WENKERNEL_PROP_SHARED
        && prop != WENKERNEL_PROP_SLAVE && prop != WENKERNEL_PROP_UNBINDABLE) {
        return -WENKERNEL_EINVAL;
    }

    char abs[VFS_PATH_MAX];
    int rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return rc;
    /* M36：mount_nofollow() 把目标写成 /proc/self/fd/<n>（O_PATH fd）。
     * 先按 fd 的 inode 在挂载表里反查挂载点（挂载条目 child/child_root_ino
     * 就是该挂载点的根 inode），再退回 FileObj 记录的打开路径。 */
    const int self_fd = parse_self_fd_path(abs);
    if (self_fd >= 0) {
        FileObj* fo = (FileObj*)fd_get(self_fd);
        if (fo && fo->kind == KIND_FILE) {
            char real[VFS_PATH_MAX];
            bool resolved = false;
            if (fo->inode.sb == root_sb() && fo->inode.ino == root_sb()->root_ino) {
                str_cpy(real, "/");
                resolved = true;
            }
            if (!resolved && resolve_proc_fd_path(abs, real, sizeof(real))) {
                resolved = true;
            }
            if (resolved) {
                rc = vfs_normalize(real, abs, sizeof(abs));
                if (rc != 0) return rc;
            }
        }
    }

    const char* pr = process_root();
    bool is_root = (abs[0] == '/' && abs[1] == '\0') || str_eq(abs, pr);
    int idx = -1;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached || !m.mp_path[0]) continue;
        if (str_eq(m.mp_path, abs)) {
            idx = i;
        }
    }
    if (!is_root) {
        if (idx < 0) {
            int used = 0;
            for (int i = 0; i < MAX_MOUNTS; i++) {
                if (mounts()[i].used && !mounts()[i].detached) used++;
            }
            klog_printf(KLOG_WARN, "vfs", "setprop EINVAL path=%s abs=%s self_fd=%d mounts=%d",
                        path, abs, self_fd, used);
            for (int i = 0; i < MAX_MOUNTS; i++) {
                Mount& m = mounts()[i];
                if (m.used && !m.detached && m.mp_path[0]) {
                    klog_printf(KLOG_WARN, "vfs", "  mount[%d]=%s", i, m.mp_path);
                }
            }
            return -WENKERNEL_EINVAL; /* 不是挂载点，Linux 也是 EINVAL */
        }
    }

    uint32_t g = 0;
    if (prop == WENKERNEL_PROP_SHARED) {
        g = alloc_peer_group();
    } else if (prop == WENKERNEL_PROP_SLAVE) {
        /* 保留「原先属于哪个 shared 组」作为主组号；private 的挂载 make-rslave
         * 在 Linux 是空操作成功，这里同样成功（组号 0）。 */
        if (idx >= 0 && idx < MAX_MOUNTS) {
            g = mounts()[idx].peer_group;
        } else if (is_root) {
            g = cur_table()->root_group;
        }
    }

    apply_prop(is_root, idx, prop, g);
    if (recursive) {
        for (int i = 0; i < MAX_MOUNTS; i++) {
            Mount& m = mounts()[i];
            if (!m.used || m.detached || i == idx) continue;
            if (!m.mp_path[0]) continue;
            if (!is_root && !path_is_under(m.mp_path, abs)) continue;
            /* M36：Linux 的 make-rshared 给每个后代挂载各自的新 peer 组（它们彼此
             * 不是 peer；只有克隆/bind 传播出来的副本才同组）。之前整棵子树共用
             * 根组号，会导致 /run 下的挂载被错误传播到 /dev、/proc 等兄弟挂载。 */
            uint32_t gi = g;
            if (prop == WENKERNEL_PROP_SHARED) {
                gi = alloc_peer_group();
            } else if (prop == WENKERNEL_PROP_SLAVE) {
                gi = (m.prop == WENKERNEL_PROP_SHARED) ? m.peer_group : 0;
            }
            apply_prop(false, i, prop, gi);
        }
    }
    return 0;
}
/* M30：这个挂载点上是否还有打开的 fd（定义在 vfs_mounts_gc 之后，这里前向声明）。 */
static bool mount_has_open_refs(const Mount& m);

/* M30：被延迟卸载（MNT_DETACH）摘下来的条目，等最后一个 fd 关闭后真正回收。
 * 不回收的话那张表会被 detach 条目占满（MAX_MOUNTS 是硬上限）。 */
void vfs_mounts_gc() {
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || !m.detached) continue;
        if (mount_has_open_refs(m)) continue;
        if (m.child && m.child->magic == 0x5745'4e4f'5346'5553ULL) {
            wenkernel_fuse_umount(m.child);
        }
        m.used = false;
        m.detached = false;
        m.child = nullptr;
    }
}

/* M30：这个挂载点上是否还有打开的 fd。整 fs 挂载（挂载点就是 sb 根）保守地按
 * sb 判——sb 还被人用着就不许摘；bind 出来的子目录/文件按打开时记录的路径判
 * 前缀，否则根 tmpfs 上任何一个 fd 都会挡住它上面所有 bind 的卸载。
 * 注意 FileObj.path 是**打开时**的规范化路径，改名/别的命名空间下不跟随，
 * 属已知近似（与 fchdir/dirfd 同一个限制）。 */
static bool mount_has_open_refs(const Mount& m) {
    if (!m.child) return false;
    char mp[FO_PATH_MAX];
    str_cpy(mp, m.mp_path[0] ? m.mp_path : "/");
    const bool whole_sb = (mount_root_ino(m) == m.child->root_ino);
    for (int i = 0; i < MAX_FILEOBJS; i++) {
        FileObj& fo = g_fileobjs[i];
        if (!fo.used || fo.kind != KIND_FILE || fo.inode.sb != m.child) continue;
        if (whole_sb || (fo.path[0] != 0 && path_is_under(fo.path, mp))) return true;
    }
    return false;
}

/* M30：卸载某个挂载槽。lazy=true 是 MNT_DETACH：立即从命名空间摘掉（不再参与
 * 路径解析、不再出现在 mountinfo），但槽位留到引用清零——Linux 同语义。
 * 非 lazy 时「上面还挂着别的挂载」或「还有打开的文件在该 superblock 上」-> EBUSY。 */
static int vfs_umount_slot(int idx, bool lazy) {
    if (idx < 0 || idx >= MAX_MOUNTS) return -WENKERNEL_EINVAL;
    Mount& self = mounts()[idx];
    if (!self.used || self.detached) return -WENKERNEL_EINVAL;
    wenkernel_vfs_superblock* child = self.child;
    char mp[FO_PATH_MAX];
    str_cpy(mp, self.mp_path[0] ? self.mp_path : "/");

    /* 嵌套判定必须按**路径前缀**，不能按 superblock：bind 出来的多个挂载共享
     * 同一个 sb，按 sb 判会让兄弟挂载互相把对方挡成 EBUSY（systemd 与容器都
     * 会在根 fs 上挂一串 bind，这条错判会让 umount 全线失败）。 */
    bool busy = false;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (i == idx || !m.used || m.detached || !m.mp_path[0]) continue;
        if (str_eq(m.mp_path, mp)) {
            /* M36：同路径叠挂——叠在本条目之上的那层是子挂载（算 busy），
             * 本条目下面垫着的层是父挂载（不算 busy）。 */
            if (m.parent_sb == (uint64_t)(uintptr_t)self.child
                && m.parent_ino == mount_root_ino(self)) {
                busy = true;
                break;
            }
            continue;
        }
        if (path_is_under(m.mp_path, mp)) {
            busy = true;
            break;
        }
    }
    if (!busy && mount_has_open_refs(self)) busy = true;
    if (busy && !lazy) return -WENKERNEL_EBUSY;

    if (busy) {
        /* 延迟卸载：标记 detach，路径立刻不可见；挂在它下面的子挂载随父一起
         * 失去意义（父已不在命名空间里），一并 detach。
         * M36：pivot_root(".", ".") 叠在新根上的旧根层例外——前缀下的挂载
         * 是新根的子挂载（如 /run/systemd/incoming），必须保留。 */
        self.detached = true;
        if (!self.pivot_overlay) {
            for (int i = 0; i < MAX_MOUNTS; i++) {
                Mount& m = mounts()[i];
                if (i == idx || !m.used || m.detached || !m.mp_path[0]) continue;
                /* M36：同一路径上叠着的下层挂载是父层而不是子挂载，不能跟着摘掉。 */
                if (str_eq(m.mp_path, mp)) continue;
                if (path_is_under(m.mp_path, mp)) m.detached = true;
            }
        }
        dcache_clear();
        return 0;
    }

    mounts()[idx].used = false;
    mounts()[idx].detached = false;
    mounts()[idx].child = nullptr;
    dcache_clear();
    /* M11.13：FUSE 的超级块与后端状态由 Rust 侧分配（Box::leak），卸载时
     * 必须交回，否则每次重挂载漏一份目录缓存与句柄表。 */
    if (child && child->magic == 0x5745'4e4f'5346'5553ULL) {
        wenkernel_fuse_umount(child);
    }
    return 0;
}

/* M30：把 umount 的 path 映射到挂载槽号，找不到 -1。
 * 先按「挂载点绝对路径」精确匹配：同一份源被 bind 到多个地方时，
 * (child, root_ino) 完全相同，按它认点会摘错槽位（systemd 会把同一个目录
 * bind 到好几处）。精确匹配落空时再退回按 (child, root_ino) 找唯一一条，
 * 兜住 chroot/pivot_root 之后传入 root 相对路径的情况。 */
static int umount_lookup_slot(const char* path) {
    char abs[VFS_PATH_MAX];
    int rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return -1;
    {
        char real[VFS_PATH_MAX];
        if (resolve_proc_fd_path(abs, real, sizeof(real))) str_cpy(abs, real);
    }
    /* M36：同一路径可能叠了多层挂载（mount_setup_early 会在已有 /proc 上再挂
     * 一层 proc 探测，然后 umount2("/proc", MNT_DETACH) 摘顶层）。精确路径命中
     * 多条时必须选**最顶层**——即不是同路径其他条目父挂载的那条；否则会把
     * 底下那条（通常是开机挂的 /proc）摘掉，顶层条目留在表里但父挂载已消失，
     * 路径解析从此落回根文件系统里的空目录。 */
    int exact[MAX_MOUNTS];
    int n_exact = 0;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached || !m.mp_path[0]) continue;
        if (str_eq(m.mp_path, abs)) exact[n_exact++] = i;
    }
    if (n_exact > 0) {
        for (int a = 0; a < n_exact; a++) {
            Mount& ma = mounts()[exact[a]];
            bool shadowed = false;
            for (int b = 0; b < n_exact; b++) {
                if (b == a) continue;
                Mount& mb = mounts()[exact[b]];
                if (mb.parent_sb == (uint64_t)(uintptr_t)ma.child
                    && mb.parent_ino == mount_root_ino(ma)) {
                    shadowed = true;
                    break;
                }
            }
            if (!shadowed) return exact[a];
        }
        return exact[n_exact - 1];
    }

    Inode in;
    rc = vfs_resolve(path, &in);
    if (rc != 0) return -1;
    int idx = -1;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        Mount& m = mounts()[i];
        if (!m.used || m.detached) continue;
        /* M30：bind 之后挂载点已不是 child->root_ino，比的是 child_root_ino 覆盖值。 */
        if (m.child == (wenkernel_vfs_superblock*)(uintptr_t)in.sb && mount_root_ino(m) == in.ino) {
            if (idx >= 0) return -1; /* 源相同且路径对不上：无法判定，按非挂载点处理 */
            idx = i;
        }
    }
    return idx;
}

int vfs_umount(const char* path) {
    if (!path || !root_sb()) return -WENKERNEL_EINVAL;
    int idx = umount_lookup_slot(path);
    if (idx < 0) return -WENKERNEL_EINVAL; /* 根或普通目录，不是挂载点 */
    return vfs_umount_slot(idx, false);
}

/* M30：umount2(MNT_DETACH)。同样只认挂载点；忙时改成延迟卸载而不是 EBUSY。 */
int vfs_umount_lazy(const char* path) {
    if (!path || !root_sb()) return -WENKERNEL_EINVAL;
    int idx = umount_lookup_slot(path);
    if (idx < 0) return -WENKERNEL_EINVAL;
    return vfs_umount_slot(idx, true);
}

/* M28：进程根目录（chroot/pivot_root）。永不返回 nullptr，且是规范绝对路径。 */
static const char* process_root() {
    const char* r = sched::wenkernel_task_root();
    if (!r || r[0] != '/') return "/";
    return r;
}

/* abs 是否在 root 之内（按路径分量边界判断）。root="/" 时恒真。 */
static bool path_under_root(const char* abs, const char* root) {
    if (!abs || !root) return false;
    uint64_t rl = (uint64_t)str_len(root);
    if (rl == 1 && root[0] == '/') return true;
    for (uint64_t i = 0; i < rl; i++) {
        if (abs[i] != root[i]) return false;
    }
    return abs[rl] == '\0' || abs[rl] == '/';
}

/* 路径分量数（"/" 为 0）。 */
static int path_depth(const char* p) {
    int n = 0;
    while (p && *p) {
        while (*p == '/') p++;
        if (!*p) break;
        while (*p && *p != '/') p++;
        n++;
    }
    return n;
}

/* M28：规范化一个已在全局 VFS 命名空间里的绝对路径。root_depth 是进程根
 * 的分量数，".." 弹栈不会低于它，因此路径无法越过 chroot 边界。 */
static int normalize_global(const char* abs, char* out, uint64_t outsz,
                            const char* root) {
    if (!abs || !out || outsz < 2) return -WENKERNEL_EINVAL;

    uint64_t root_depth = 0;
    for (const char* q = root; *q;) {
        while (*q == '/') q++;
        if (!*q) break;
        while (*q && *q != '/') q++;
        root_depth++;
    }

    uint64_t o = 0;
    out[o++] = '/';
    out[o] = 0;
    uint64_t depth = 0;

    const char* p = abs;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char* s = p;
        while (*p && *p != '/') p++;
        uint64_t n = (uint64_t)(p - s);

        if (n == 1 && s[0] == '.') continue;
        if (n == 2 && s[0] == '.' && s[1] == '.') {
            if (depth > root_depth && o > 1) {
                uint64_t k = o - 1;
                while (k > 0 && out[k] != '/') k--;
                o = (k == 0) ? 1 : k;
                out[o] = 0;
                depth--;
            }
            continue;
        }

        uint64_t need = (o > 1 ? 1 : 0) + n;
        if (o + need + 1 > outsz) return -WENKERNEL_ENAMETOOLONG;
        if (o > 1) out[o++] = '/';
        for (uint64_t i = 0; i < n; i++) out[o++] = s[i];
        out[o] = 0;
        depth++;
    }
    return 0;
}

/* M10.3/M28：把路径规范化成绝对路径（折叠 '.'、'..' 与重复 '/'）写进 out。
 * 相对路径先按当前任务 cwd 展开；绝对路径按进程根解释（chroot 语义），
 * 已经在 root 内的路径按原样使用（幂等，内部调用者传全局路径也不会重复加前缀）。
 * 注意这是纯文本处理：路径中间的符号链接按字面保留，因此 chdir 之后
 * getcwd 返回的是「逻辑路径」，与 Linux 的物理路径在 cwd 链上有符号链接时不同
 * （Linux 的 getcwd 会解析掉链接段）。tmpfs 上两者绝大多数情况一致，偏差已记录。
 * 返回 0 或负 errno。 */
static int vfs_normalize(const char* path, char* out, uint64_t outsz) {
    if (!path || !out || outsz < 2) return -WENKERNEL_EINVAL;

    const char* root = process_root();
    char abs[VFS_PATH_MAX];
    if (path[0] == '/') {
        if (path_under_root(path, root)) {
            uint64_t pl = (uint64_t)str_len(path);
            if (pl + 1 > sizeof(abs)) return -WENKERNEL_ENAMETOOLONG;
            mem_cpy(abs, path, pl + 1);
        } else {
            uint64_t rl = (uint64_t)str_len(root);
            uint64_t pl = (uint64_t)str_len(path);
            if (rl + pl + 2 > sizeof(abs)) return -WENKERNEL_ENAMETOOLONG;
            mem_cpy(abs, root, rl);
            mem_cpy(abs + rl, path, pl + 1);
        }
    } else {
        const char* cwd = sched::wenkernel_task_cwd();
        uint64_t cl = (uint64_t)str_len(cwd);
        uint64_t pl = (uint64_t)str_len(path);
        if (cl + pl + 2 > sizeof(abs)) return -WENKERNEL_ENAMETOOLONG;
        mem_cpy(abs, cwd, cl);
        uint64_t at = cl;
        if (cl == 0 || abs[cl - 1] != '/') abs[at++] = '/';
        mem_cpy(abs + at, path, pl + 1);
    }

    return normalize_global(abs, out, outsz, root);
}

/* M10.2：路径解析（含符号链接跟随）。
 * 解析在栈上的 work[] 里就地重写：遇到符号链接就把「链接目标 + 剩余路径」拼回
 * work 头部再继续，所以跟随不递归，栈占用与跟随次数无关（递归 40 层会爆内核栈）。
 * 绝对目标从根重新解析并清空 '..' 栈，相对目标在包含链接的目录里解析。
 * follow_last=false 时末段符号链接不跟随，供 lstat/readlink 使用。 */
int vfs_resolve_ex(const char* path, Inode* out, bool follow_last) {
    if (!root_sb() || !path) return -WENKERNEL_ENOENT;

    /* M28：入口统一按进程根规范化（相对路径按 cwd 展开，绝对路径按 chroot
     * 根解释）。'..' 已在文本层被夹在 root 内，后续祖先栈以 root_depth 为下界。 */
    char work[VFS_PATH_MAX];
    int nrc = vfs_normalize(path, work, sizeof(work));
    if (nrc != 0) return nrc;

    const char* root = process_root();
    int root_depth = path_depth(root);

    Inode cur{ root_sb(), root_sb()->root_ino, WENKERNEL_NODE_DIR };
    Inode stack[MAX_DEPTH];
    int depth = 0;
    int follows = 0;

    const char* p = work;
    if (*p == '/') p++;

    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;

        char name[WENKERNEL_VFS_NAME_MAX];
        int n = 0;
        while (*p && *p != '/') {
            if (n >= WENKERNEL_VFS_NAME_MAX - 1) return -WENKERNEL_ENAMETOOLONG;
            name[n++] = *p++;
        }
        name[n] = 0;

        if (n == 1 && name[0] == '.') continue;
        if (n == 2 && name[0] == '.' && name[1] == '.') {
            /* M28：不能越过进程根。 */
            if (depth > root_depth) cur = stack[--depth];
            continue;
        }

        if (cur.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
        /* M36：路径分量需要目录的搜索（x）权限，与 Linux 逐分量判定一致。 */
        {
            const int pr = vfs_permission(cur, false, false, true);
            if (pr != 0) return pr;
        }

        uint64_t cino = 0;
        uint32_t ctype = WENKERNEL_NODE_NONE;
        if (!dcache_lookup(cur.sb, cur.ino, name, &cino, &ctype)) {
            int rc = cur.sb->ops->lookup(cur.sb, cur.ino, name, &cino, &ctype);
            if (rc != 0) return rc;
            dcache_store(cur.sb, cur.ino, name, cino, ctype);
        }

        /* 剩余部分（跳过尾随 '/'）是否已空：决定这是不是末段。 */
        const char* rest = p;
        while (*rest == '/') rest++;
        bool is_last = (*rest == 0);

        if (ctype == WENKERNEL_NODE_SYMLINK && (follow_last || !is_last)) {
            if (follows >= MAX_SYMLINK_FOLLOWS) return -WENKERNEL_ELOOP;
            follows++;

            char target[VFS_SYMLINK_MAX];
            int64_t tn = cur.sb->ops->read(cur.sb, cino, target, 0, VFS_SYMLINK_MAX - 1);
            if (tn <= 0) return -WENKERNEL_EINVAL;
            target[tn] = 0;

            int tl = str_len(target);
            int rl = str_len(p);

            if (target[0] == '/') {
                /* M28/M36：绝对链接目标按进程根解释：拼成 root + target + rest，
                 * 从文件系统根重新解析；'..' 由 root_depth 夹住。但内核生成的
                 * 符号链接（/proc/<pid>/root、cwd、fd/<n>）返回的是全局路径，
                 * 若 target 已在进程根内则直接使用，避免重复前缀
                 * （如 chroot 后 /proc/1/root -> root + root）。 */
                int rootl = path_under_root(target, root) ? 0 : str_len(root);
                if (rootl + tl + rl + 2 > VFS_PATH_MAX) return -WENKERNEL_ENAMETOOLONG;
                mem_move(work + rootl + tl, p, (uint64_t)rl + 1);
                if (rootl) mem_cpy(work, root, (uint64_t)rootl);
                mem_cpy(work + rootl, target, (uint64_t)tl);
                cur.sb = root_sb();
                cur.ino = root_sb()->root_ino;
                cur.type = WENKERNEL_NODE_DIR;
                depth = 0;
            } else {
                if (tl + rl + 2 > VFS_PATH_MAX) return -WENKERNEL_ENAMETOOLONG;
                /* p 指向 work 内部，两段可能重叠，所以先 mem_move 再 mem_cpy。 */
                mem_move(work + tl, p, (uint64_t)rl + 1);
                mem_cpy(work, target, (uint64_t)tl);
            }
            p = work;
            continue;
        }

        /* Do not silently lose an ancestor: a later '..' must resolve correctly. */
        if (depth >= MAX_DEPTH) return -WENKERNEL_ENAMETOOLONG;
        stack[depth++] = cur;

        Inode nin{ cur.sb, cino, ctype };
        /* M36：叠挂（同一挂载点上再挂一层）。systemd PID1 的 mount_setup_early()
         * 会把 proc 重新挂到 /proc 上探测，之后再 umount2 顶层。解析必须一路
         * 下到最顶层，否则 /proc/cmdline 仍落在旧层，而顶层卸载后旧层已被摘掉，
         * /proc 直接变成根文件系统里的空目录（ENOENT）。 */
        for (int hops = 0; hops <= MAX_MOUNTS; hops++) {
            wenkernel_vfs_superblock* child = nullptr;
            uint64_t child_root = 0;
            uint32_t child_type = WENKERNEL_NODE_DIR;
            if (!find_mount_xt(nin.sb, nin.ino, &child, &child_root, &child_type)) break;
            if (child == nin.sb && child_root == nin.ino) break; /* 防自环叠层 */
            Inode top{ child, child_root, child_type };
            nin = top;
        }
        cur = nin;
    }

    *out = cur;
    return 0;
}

int vfs_resolve(const char* path, Inode* out) {
    return vfs_resolve_ex(path, out, true);
}

/* M10.3：chdir。先规范化（相对路径按旧 cwd 展开），必须解析到已存在的目录
 * 才写入任务 cwd——失败时 cwd 保持原值，与 Linux 一致。 */
int vfs_chdir(const char* path) {
    if (!root_sb() || !path || !path[0]) return -WENKERNEL_ENOENT;

    char abs[VFS_PATH_MAX];
    int rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return rc;

    Inode in;
    rc = vfs_resolve(abs, &in);
    if (rc != 0) return rc;
    if (in.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    if (sched::wenkernel_task_set_cwd(abs) != 0) return -WENKERNEL_ENAMETOOLONG;
    return 0;
}

/* 字符串相等（内核无 libc）。 */
static bool str_equal(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a++ != *b++) return false;
    }
    return *a == *b;
}

/* 路径是否是挂载表里的挂载点（按记录的 mp_path 比较）。 */
static bool mount_path_exists(const char* path) {
    for (int i = 0; i < MAX_MOUNTS; i++) {
        if (mounts()[i].used && !mounts()[i].detached && str_equal(mounts()[i].mp_path, path)) return true;
    }
    return false;
}

/* M28：chroot(2)。把进程根切到 path（必须是已存在目录）。成功后 cwd 若在
 * 新根之外则夹到新根（Linux 允许 cwd 留在外面，但那等于自带逃逸 fd；这里
 * 选择更严格的语义）。 */
int vfs_chroot(const char* path) {
    if (!root_sb() || !path || !path[0]) return -WENKERNEL_ENOENT;

    char abs[VFS_PATH_MAX];
    int rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return rc;

    Inode in;
    rc = vfs_resolve(abs, &in);
    if (rc != 0) return rc;
    if (in.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    if (sched::wenkernel_task_set_root(abs) != 0) return -WENKERNEL_ENAMETOOLONG;

    const char* cwd = sched::wenkernel_task_cwd();
    if (!path_under_root(cwd, abs)) {
        (void)sched::wenkernel_task_set_cwd(abs);
    }
    return 0;
}

/* M28：pivot_root(2)。new_root 必须是挂载点且不是当前根，put_old 必须是
 * new_root 下的目录且本身不是挂载点。旧根以 bind 挂载的形式挂到 put_old，
 * 然后把进程根切到 new_root（挂载表按命名空间共享，与 Linux 一致）。 */
int vfs_pivot_root(const char* new_root, const char* put_old) {
    if (!root_sb() || !new_root || !put_old) return -WENKERNEL_EINVAL;

    char nabs[VFS_PATH_MAX];
    char pabs[VFS_PATH_MAX];
    int rc = vfs_normalize(new_root, nabs, sizeof(nabs));
    if (rc != 0) return rc;
    rc = vfs_normalize(put_old, pabs, sizeof(pabs));
    if (rc != 0) return rc;

    /* M36：systemd 的 mount_switch_root() 使用 pivot_root(".", ".")，
     * 随后 umount2(".", MNT_DETACH) 摘掉盖在上面的旧根，露出新根。
     * 与我们 per-task root 字符串模型结合：把进程根切到 nabs（此后绝对
     * 路径自动带 nabs 前缀），再把旧根叠挂到 nabs 的最顶层，umount 时
     * 摘掉这层即可。 */
    if (str_equal(nabs, pabs)) {
        if (str_equal(nabs, "/")) return -WENKERNEL_EINVAL;
        Inode nin;
        int rc2 = vfs_resolve(nabs, &nin);
        if (rc2 != 0) return rc2;
        if (nin.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
        int top = -1;
        for (int i = 0; i < MAX_MOUNTS; i++) {
            Mount& m = mounts()[i];
            if (m.used && !m.detached && m.mp_path[0] && str_equal(m.mp_path, nabs)) top = i;
        }
        if (top < 0) return -WENKERNEL_EINVAL;
        const char* old_path = process_root();
        Inode old;
        rc = vfs_resolve(old_path, &old);
        if (rc != 0) return rc;
        if (old.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
        int slot = -1;
        for (int i = 0; i < MAX_MOUNTS; i++) {
            if (!mounts()[i].used) { slot = i; break; }
        }
        if (slot < 0) return -WENKERNEL_ENOSPC;
        Mount& nm = mounts()[top];
        wenkernel_vfs_superblock* new_sb = nm.child;
        uint64_t new_root_ino = mount_root_ino(nm);
        Mount& m = mounts()[slot];
        m.used = true;
        m.parent_sb = (uint64_t)(uintptr_t)new_sb;
        m.parent_ino = new_root_ino;
        m.child = old.sb;
        m.child_root_ino = old.ino;
        m.child_root_type = WENKERNEL_NODE_DIR;
        m.prop = WENKERNEL_PROP_PRIVATE;
        m.peer_group = 0;
        m.detached = false;
        m.pivot_overlay = true;
        uint64_t pl = (uint64_t)str_len(nabs);
        if (pl + 1 > sizeof(m.mp_path)) { m.used = false; return -WENKERNEL_ENAMETOOLONG; }
        mem_cpy(m.mp_path, nabs, pl + 1);
        dcache_clear();
        if (sched::wenkernel_task_set_root(nabs) != 0) {
            m.used = false;
            dcache_clear();
            return -WENKERNEL_ENAMETOOLONG;
        }
        return 0;
    }
    if (!path_under_root(pabs, nabs) || str_equal(pabs, nabs)) return -WENKERNEL_EINVAL;

    Inode nin;
    rc = vfs_resolve(nabs, &nin);
    if (rc != 0) return rc;
    if (nin.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    Inode pin;
    rc = vfs_resolve(pabs, &pin);
    if (rc != 0) return rc;
    if (pin.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    if (!mount_path_exists(nabs)) return -WENKERNEL_EINVAL;
    if (mount_path_exists(pabs)) return -WENKERNEL_EINVAL;

    const char* old_path = process_root();
    if (str_equal(nabs, old_path)) return -WENKERNEL_EINVAL;

    Inode old;
    rc = vfs_resolve(old_path, &old);
    if (rc != 0) return rc;
    if (old.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    int slot = -1;
    for (int i = 0; i < MAX_MOUNTS; i++) {
        if (!mounts()[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return -WENKERNEL_ENOSPC;

    Mount& m = mounts()[slot];
    m.used = true;
    m.parent_sb = (uint64_t)(uintptr_t)pin.sb;
    m.parent_ino = pin.ino;
    m.child = old.sb;
    m.child_root_ino = old.ino;
    /* M30：新字段也要初始化——槽位是复用的，留着上一条挂载的传播属性会让
     * mountinfo 打出 shared:N 而实际没有 peer。pivot_root 的 old root 一定是
     * 目录，传播属性按 Linux 置 private。 */
    m.child_root_type = WENKERNEL_NODE_DIR;
    m.prop = WENKERNEL_PROP_PRIVATE;
    m.peer_group = 0;
    m.detached = false;
    m.pivot_overlay = false;
    uint64_t pl = (uint64_t)str_len(pabs);
    if (pl + 1 > sizeof(m.mp_path)) {
        m.used = false;
        return -WENKERNEL_ENAMETOOLONG;
    }
    mem_cpy(m.mp_path, pabs, pl + 1);
    dcache_clear();

    if (sched::wenkernel_task_set_root(nabs) != 0) {
        m.used = false;
        dcache_clear();
        return -WENKERNEL_ENAMETOOLONG;
    }

    const char* cwd = sched::wenkernel_task_cwd();
    if (!path_under_root(cwd, nabs)) {
        (void)sched::wenkernel_task_set_cwd(nabs);
    }
    return 0;
}

/* M10.3：getcwd。按 Linux 语义返回写入长度（含结尾 0）；buf 放不下返回
 * -WENKERNEL_ERANGE，让 libc 有机会换更大的缓冲重试。 */
int64_t vfs_getcwd(char* buf, uint64_t bufsz) {
    if (!buf) return -WENKERNEL_EFAULT;
    if (bufsz == 0) return -WENKERNEL_EINVAL;

    const char* cwd = sched::wenkernel_task_cwd();
    const char* root = process_root();
    /* M28：对外报告相对进程根的路径（chroot 后 "/" 就是新根）。 */
    const char* shown = cwd;
    if (path_under_root(cwd, root)) {
        uint64_t rl = (uint64_t)str_len(root);
        if (rl == 1 && root[0] == '/') {
            shown = cwd;
        } else if (cwd[rl] == '\0') {
            shown = "/";
        } else {
            shown = cwd + rl; /* 以 '/' 开头 */
        }
    }
    uint64_t n = (uint64_t)str_len(shown) + 1;
    if (n > bufsz) return -WENKERNEL_ERANGE;

    mem_cpy(buf, shown, n);
    return (int64_t)n;
}

/* M10.3：fchdir。fd 必须指向目录且打开路径已记录；改用绝对路径写任务 cwd，
 * 失败时 cwd 保持原值。 */
int vfs_fchdir(int fd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo || fo->kind != KIND_FILE || !fo->path[0]) return -WENKERNEL_EBADF;
    if (fo->inode.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    if (sched::wenkernel_task_set_cwd(fo->path) != 0) return -WENKERNEL_ENAMETOOLONG;
    return 0;
}

/* M10.3：*at 系读取 dirfd 的路径（打开时记录的规范绝对路径，含结尾 0）。
 * 成功返回写入长度（含 0）；不是文件对象或无记录路径返回 -WENKERNEL_EBADF。 */
int64_t vfs_fd_path(int fd, char* buf, uint64_t bufsz) {
    if (!buf || bufsz == 0) return -WENKERNEL_EINVAL;
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo || fo->kind != KIND_FILE || !fo->path[0]) return -WENKERNEL_EBADF;
    uint64_t n = (uint64_t)str_len(fo->path) + 1;
    if (n > bufsz) return -WENKERNEL_ENAMETOOLONG;
    mem_cpy(buf, fo->path, n);
    return (int64_t)n;
}

/* M24：fd -> (超级块魔数, inode 号)。syscall 层用它把 /dev/ttyN 的 ioctl
 * 分派到对应 VT；fd 0..2 的 console 占位对象没有 inode，返回 -EBADF。 */
int vfs_fd_inode(int fd, uint64_t* out_magic, uint64_t* out_ino) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo || fo->kind != KIND_FILE || fo->inode.sb == nullptr) return -WENKERNEL_EBADF;
    if (out_magic != nullptr) *out_magic = fo->inode.sb->magic;
    if (out_ino != nullptr) *out_ino = fo->inode.ino;
    return 0;
}

/* ---- M10.7：/proc/self/fd 支持 ---- */

/* 无符号十进制写进 buf（含结尾 0），返回长度（含 0）。 */
static int utoa_dec(uint64_t v, char* buf, uint64_t cap) {
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    } while (v != 0 && n < 24);
    if ((uint64_t)n + 1 > cap) return 0;
    for (int i = 0; i < n; i++) buf[i] = tmp[n - 1 - i];
    buf[n] = 0;
    return n + 1;
}

/* M10.7：fd 的 /proc/self/fd 链接目标。目标形态（对齐 Linux 常用形态）：
 *   普通文件/目录 -> 打开时记录的规范绝对路径（M10.3 的 FileObj.path）；
 *     无记录路径的罕见情况退化为 "file:[<ino>]"。
 *   console       -> "/dev/console"。
 *   pipe          -> "pipe:[<id>]"（id = 管道槽号 + 1）。
 *   socket        -> "socket:[<id>]"（id = 网络层 socket 句柄）。
 * 成功返回写入字节数（含结尾 0）；fd 未打开 -WENKERNEL_EBADF；buf 放不下
 * -WENKERNEL_ENAMETOOLONG。fd 取自当前任务 fd 表，内核上下文（无任务）时为
 * 全局后备表，与 fd_get 一致。 */
int64_t vfs_fd_link_in(void* const* fds, int fd, char* buf, uint64_t bufsz) {
    if (!buf || bufsz == 0) return -WENKERNEL_EINVAL;
    if (!fds || fd < 0 || fd >= FDS_MAX) return -WENKERNEL_EBADF;
    FileObj* fo = (FileObj*)fds[fd];
    if (!fo || !fo->used) return -WENKERNEL_EBADF;

    if (fo->kind == KIND_EVENTFD) {
        const char* name = "anon_inode:[eventfd]";
        const uint64_t n = (uint64_t)str_len(name);
        if (n + 1 > bufsz) return -WENKERNEL_ENAMETOOLONG;
        mem_cpy(buf, name, n + 1);
        return (int64_t)(n + 1);
    }

    char tmp[FO_PATH_MAX + 24];
    uint64_t n = 0;
    /* M22：pty fd 的 /proc/self/fd 目标是设备节点路径。ttyname_r 用它
     * stat 后与 fstat 比对 ino/rdev（上面的 fstat 已合成对应值）。 */
    if (fo->kind == KIND_PTY_MASTER) {
        const char* name = "/dev/ptmx";
        n = (uint64_t)str_len(name);
        if (n + 1 > bufsz) return -WENKERNEL_ENAMETOOLONG;
        mem_cpy(buf, name, n + 1);
        return (int64_t)(n + 1);
    }
    if (fo->kind == KIND_PTY_SLAVE) {
        const char* prefix = "/dev/pts/";
        uint64_t pl = (uint64_t)str_len(prefix);
        if (pl + 12 > bufsz) return -WENKERNEL_ENAMETOOLONG;
        mem_cpy(tmp, prefix, pl);
        const unsigned slot = fo->pty_slot >= 0 ? (unsigned)fo->pty_slot : 0;
        const int m = utoa_dec(slot, tmp + pl, sizeof(tmp) - pl);
        if (m == 0) return -WENKERNEL_ENAMETOOLONG;
        n = pl + (uint64_t)m - 1;
        tmp[n++] = 0;
        if (n > bufsz) return -WENKERNEL_ENAMETOOLONG;
        mem_cpy(buf, tmp, n);
        return (int64_t)n;
    }
    if (fo->kind == KIND_FILE && fo->path[0]) {
        n = (uint64_t)str_len(fo->path);
        mem_cpy(tmp, fo->path, n + 1);
    } else {
        const char* prefix;
        uint64_t id = 0;
        switch (fo->kind) {
        case KIND_CONSOLE:
            prefix = "/dev/console";
            break;
        case KIND_SOCKET:
            prefix = "socket:[";
            id = (uint64_t)fo->socket_id;
            break;
        case KIND_PIPE_READ:
        case KIND_PIPE_WRITE: {
            prefix = "pipe:[";
            for (int i = 0; i < MAX_PIPES; i++) {
                if (fo->pipe == &g_pipes[i]) {
                    id = (uint64_t)(i + 1);
                    break;
                }
            }
            break;
        }
        default:
            prefix = "file:[";
            id = fo->inode.ino;
            break;
        }
        uint64_t pl = (uint64_t)str_len(prefix);
        if (pl + 24 > sizeof(tmp)) return -WENKERNEL_ENAMETOOLONG;
        mem_cpy(tmp, prefix, pl);
        n = pl;
        if (fo->kind == KIND_CONSOLE) {
            tmp[n] = 0;
        } else {
            int m = utoa_dec(id, tmp + n, sizeof(tmp) - n);
            if (m == 0) return -WENKERNEL_ENAMETOOLONG;
            n += (uint64_t)m - 1; /* 不含 utoa 写的结尾 0 */
            tmp[n++] = ']';
            tmp[n] = 0;
        }
    }
    if (n + 1 > bufsz) return -WENKERNEL_ENAMETOOLONG;
    mem_cpy(buf, tmp, n + 1);
    return (int64_t)(n + 1);
}

/* 当前任务 fd 表的版本（/proc/self/fd）。 */
int64_t vfs_fd_link(int fd, char* buf, uint64_t bufsz) {
    return vfs_fd_link_in(current_fds(), fd, buf, bufsz);
}

/* M36：/proc/<pid>/fdinfo/<fd> 文本（systemd 的 pidfd_get_pid() 读
 * /proc/self/fdinfo/<pidfd> 里的 "Pid:\t<n>" 来确认 pidfd 指向的进程；
 * 没有这个文件时 pidref_is_my_child() 把已退出的子进程当“不是我的孩子”，
 * 日志里就是 "Can't determine if process N is our child: Bad file descriptor"）。
 * 输出 pos/flags/mnt_id 三项通用字段；pidfd 额外带 Pid。 */
int sb_mount_id(wenkernel_vfs_superblock* sb);

static int fdinfo_str(char* out, int cap, int pos, const char* s) {
    while (*s && pos < cap) out[pos++] = *s++;
    return pos;
}
static int fdinfo_num(char* out, int cap, int pos, unsigned long long v, unsigned base) {
    char tmp[24];
    int n = 0;
    do {
        const unsigned d = (unsigned)(v % base);
        tmp[n++] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
        v /= base;
    } while (v != 0 && n < (int)sizeof(tmp));
    while (n > 0 && pos < cap) out[pos++] = tmp[--n];
    return pos;
}

int64_t vfs_fdinfo_in(void* const* fds, int fd, char* buf, uint64_t bufsz) {
    if (!buf || bufsz == 0) return -WENKERNEL_EINVAL;
    if (!fds || fd < 0 || fd >= FDS_MAX) return -WENKERNEL_EBADF;
    FileObj* fo = (FileObj*)fds[fd];
    if (!fo || !fo->used) return -WENKERNEL_EBADF;
    char tmp[192];
    const int cap = (int)sizeof(tmp) - 1;
    int p = 0;
    p = fdinfo_str(tmp, cap, p, "pos:\t");
    p = fdinfo_num(tmp, cap, p, (unsigned long long)fo->offset, 10);
    p = fdinfo_str(tmp, cap, p, "\nflags:\t0");
    p = fdinfo_num(tmp, cap, p, (unsigned long long)fo->flags, 8);
    p = fdinfo_str(tmp, cap, p, "\nmnt_id:\t");
    const int mid = (fo->kind == KIND_FILE && fo->inode.sb)
                        ? sb_mount_id(fo->inode.sb) : 0;
    p = fdinfo_num(tmp, cap, p, (unsigned long long)mid, 10);
    p = fdinfo_str(tmp, cap, p, "\n");
    if (fo->kind == KIND_PIDFD && fo->pidfd_pid >= 0) {
        p = fdinfo_str(tmp, cap, p, "Pid:\t");
        p = fdinfo_num(tmp, cap, p, (unsigned long long)fo->pidfd_pid, 10);
        p = fdinfo_str(tmp, cap, p, "\n");
    }
    if ((uint64_t)p + 1 > bufsz) return -WENKERNEL_ENAMETOOLONG;
    mem_cpy(buf, tmp, p);
    buf[p] = 0;
    return (int64_t)p;
}

/* M10.7：按升序枚举当前任务打开的 fd。index 从 0 计，返回第 index 个打开的
 * fd 到 out_fd；越界返回 1（与 readdir 的结束语义一致）；out_fd 为空返回
 * -WENKERNEL_EINVAL。fd 0..2 的 console 占位对象计入（Linux 的 /proc/self/fd
 * 同样列出 0/1/2）。 */
int64_t vfs_fd_nth_in(void* const* fds, uint64_t index, int* out_fd) {
    if (!out_fd) return -WENKERNEL_EINVAL;
    if (!fds) return 1;
    uint64_t seen = 0;
    for (int i = 0; i < FDS_MAX; i++) {
        if (!fds[i]) continue;
        if (seen == index) {
            *out_fd = i;
            return 0;
        }
        seen++;
    }
    return 1;
}

/* 当前任务 fd 表的版本（/proc/self/fd）。 */
int64_t vfs_fd_nth(uint64_t index, int* out_fd) {
    return vfs_fd_nth_in(current_fds(), index, out_fd);
}

int vfs_create(const char* path, uint32_t type) {
    if (!root_sb() || !path) return -WENKERNEL_ENOENT;
    char dir[256];
    const char* base = split_parent(path, dir, sizeof(dir));
    if (!base[0]) return -WENKERNEL_EINVAL;
    Inode din;
    int rc = vfs_resolve(dir, &din);
    if (rc != 0) return rc;
    if (din.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    uint64_t nino = 0;
    /* 创建需要对父目录的 w+x 位；vfs_permission 分别按 Capability、
     * fsuid/fsgid 与 ACL 判定，并叠加 Landlock 的 MAKE_* 面。 */
    {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            const int lrc = ll_guard(pdir, ll_make_bit(type));
            if (lrc != 0) return lrc;
        }
    }
    rc = vfs_permission(din, false, true, true);
    if (rc != 0) return rc;
    rc = din.sb->ops->create(din.sb, din.ino, base, type, &nino);
    /* 创建成功后立即写入 dcache：让 stat/lookup 与 create 对同一目录里同一
     * 名字的判定保持一致（此前只建不缓存，一旦其他路径留下同名旧缓存或
     * 后端与缓存出现分歧，就会出现「stat 报不存在、mkdir 报 EEXIST」的
     * Linux 不会有的矛盾——apk 的 apk_make_dirs 正是被它卡死）。 */
    if (rc == 0) dcache_store(din.sb, din.ino, base, nino, type);
    /* M15：IN_CREATE 投给父目录的 watch（名字就是新条目的末段）。 */
    if (rc == 0) {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            inotify_notify_path(pdir, 0, kInCreate, base, 0);
        }
    }
    /* M13：setgid 目录继承——新建条目继承父目录的组，新建子目录自身带 setgid 位。 */
    if (rc == 0) {
        char child[VFS_PATH_MAX];
        if (vfs_normalize(path, child, sizeof(child)) == 0) {
            apply_dir_inheritance(dir, child, type == WENKERNEL_NODE_DIR, nullptr);
        }
    }
    return rc;
}

/* M10.13：带 mode 的 mkdir（sys_mkdir/mkdirat 用）。与 vfs_mknod 同法：
 * 规范化 → 已存在则 EEXIST → vfs_create 建目录 → setattr 落权限位。
 * mode 传入前应由调用方（Rust 侧）应用 umask。 */
int vfs_mkdir_mode(const char* path, uint32_t mode) {
    if (!root_sb() || !path) return -WENKERNEL_ENOENT;
    char abs[VFS_PATH_MAX];
    int rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return rc;
    Inode in;
    if (vfs_resolve(abs, &in) == 0) return -WENKERNEL_EEXIST;
    rc = vfs_create(abs, WENKERNEL_NODE_DIR);
    if (rc != 0) return rc;
    if (mode & 0xFFFu) {
        rc = vfs_resolve(abs, &in);
        if (rc == 0 && in.sb->ops->setattr) {
            struct wenkernel_vfs_setattr sa = {};
            sa.valid = WENKERNEL_ATTR_MODE;
            sa.mode = mode & 0xFFFu;
            (void)in.sb->ops->setattr(in.sb, in.ino, &sa);
        }
    }
    /* M33：父目录有默认 ACL 时子目录继承它。必须在 mode 落地之后，否则
     * 继承条目的权限会先被临时 mode 截断（文件走 wenkernel_vfs_open）。 */
    {
        char pdir[VFS_PATH_MAX];
        const char* base = split_parent(abs, pdir, sizeof(pdir));
        if (base[0]) acl_inherit_child(pdir, abs, true);
    }
    return 0;
}

/* M10.12：mknod。mode 的类型位决定节点类型（S_IFCHR/S_IFBLK/S_IFREG），
 * 其他类型（FIFO/socket/目录）返 -EINVAL。已存在返 -EEXIST。
 * 成功后经 setattr 落 mode 与 rdev（后端无 setattr 时只建默认权限节点）。 */
int vfs_mknod(const char* path, uint32_t mode, uint64_t rdev) {
    if (!root_sb() || !path) return -WENKERNEL_ENOENT;
    uint32_t typ = mode & 0xF000u;
    uint32_t node_type;
    if (typ == 0x2000u) {          /* S_IFCHR */
        node_type = WENKERNEL_NODE_CHARDEV;
    } else if (typ == 0x6000u) {   /* S_IFBLK */
        node_type = WENKERNEL_NODE_BLOCKDEV;
    } else if (typ == 0x8000u || typ == 0u) { /* S_IFREG / 裸权限位 */
        node_type = WENKERNEL_NODE_FILE;
    } else if (typ == 0x1000u) {   /* S_IFIFO：独立节点类型，fstat 需报 S_ISFIFO */
        node_type = WENKERNEL_NODE_FIFO;
    } else if (typ == 0xC000u) {   /* S_IFSOCK：退化为普通文件 */
        node_type = WENKERNEL_NODE_FILE;
    } else {
        return -WENKERNEL_EINVAL;
    }

    char abs[VFS_PATH_MAX];
    int rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return rc;

    Inode in;
    rc = vfs_resolve(abs, &in);
    if (rc == 0) {
        /* M24：mdev -s 会重放内核已静态提供的节点。devfs 上同类型节点
         * 直接报成功（幂等），否则维持 -EEXIST。 */
        if (in.sb->magic == kDevfsMagic && in.type == node_type) {
            return 0;
        }
        return -WENKERNEL_EEXIST;
    }

    rc = vfs_create(abs, node_type);
    if (rc != 0) return rc;

    /* 把用户给的权限位与设备号落到新节点（tmpfs create 固定 0644）。 */
    if ((mode & 0xFFFu) ||
        (node_type == WENKERNEL_NODE_CHARDEV || node_type == WENKERNEL_NODE_BLOCKDEV || rdev != 0)) {
        rc = vfs_resolve(abs, &in);
        if (rc == 0 && in.sb->ops->setattr) {
            struct wenkernel_vfs_setattr sa = {};
            if (mode & 0xFFFu) {
                sa.valid |= WENKERNEL_ATTR_MODE;
                sa.mode = mode & 0xFFFu;
            }
            if (node_type == WENKERNEL_NODE_CHARDEV || node_type == WENKERNEL_NODE_BLOCKDEV || rdev != 0) {
                sa.valid |= WENKERNEL_ATTR_RDEV;
                sa.rdev = rdev;
            }
            (void)in.sb->ops->setattr(in.sb, in.ino, &sa);
        }
    }
    /* M33：mknod 出来的普通文件/设备节点同样继承父目录的默认 ACL。 */
    {
        char pdir[VFS_PATH_MAX];
        const char* base = split_parent(abs, pdir, sizeof(pdir));
        if (base[0]) acl_inherit_child(pdir, abs, false);
    }
    return 0;
}

/* ---- M10.12：epoll 实例 fd ----
 * epoll 不对应任何 inode：分配一个 KIND_EPOLL 文件对象占住 fd，
 * socket_id 复用作 Rust 侧 EPOLLS 表的槽号。Rust 侧先分槽
 * （wenkernel_syscall_epoll_alloc 返回槽号，-1 = 表满）；fd 分配失败时
 * 经 fileobj_put 走 release 回调清槽。 */
extern "C" long wenkernel_syscall_epoll_alloc(void);

static int vfs_epollfd_create(int* out_fd) {
    long slot = wenkernel_syscall_epoll_alloc();
    if (slot < 0) return -WENKERNEL_EMFILE;
    FileObj* fo = fileobj_alloc(KIND_EPOLL);
    if (!fo) {
        (void)wenkernel_syscall_epoll_release(slot);
        return -WENKERNEL_EMFILE;
    }
    fo->socket_id = (int)slot;
    int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fo->refs = 1;
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    fo->path[0] = 0;
    *out_fd = fd;
    return 0;
}

/* M10.12：查询 fd 的 FileKind（epoll ctl/wait 校验用）。 */
long vfs_fd_kind(long fd) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    return (long)fo->kind;
}

/* M15 第八批：tee(2) 的内核侧实现。fd_in 必须是管道读端、fd_out 必须是
 * 管道写端；**不消费** fd_in 的内容，把最多 len 字节（同时受 fd_in 现有
 * 字节数与 fd_out 剩余空间限制）复制进 fd_out。整段在关中断区内完成，
 * 避免中途被其它任务读走导致两个管道不一致。Linux 的 tee 在读端为空时
 * 直接返回 0（不阻塞），这里保持一致。 */
int64_t vfs_pipe_tee(long in_fd, long out_fd, uint64_t len) {
    FileObj* fi = (FileObj*)fd_get((int)in_fd);
    if (!fi) return -WENKERNEL_EBADF;
    FileObj* fo = (FileObj*)fd_get((int)out_fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fi->kind != KIND_PIPE_READ || fo->kind != KIND_PIPE_WRITE) {
        return -WENKERNEL_EINVAL;
    }
    Pipe* in = fi->pipe;
    Pipe* out = fo->pipe;
    if (!in || !out) return -WENKERNEL_EBADF;
    irq_off();
    uint64_t n = len;
    if (n > (uint64_t)in->count) n = (uint64_t)in->count;
    const uint64_t room = (uint64_t)(PIPE_BUF_SIZE - out->count);
    if (n > room) n = room;
    unsigned src = in->rpos;
    for (uint64_t i = 0; i < n; ++i) {
        out->buf[out->wpos] = in->buf[src];
        src = (src + 1) % PIPE_BUF_SIZE;
        out->wpos = (out->wpos + 1) % PIPE_BUF_SIZE;
    }
    if (n > 0) {
        out->count += (unsigned)n;
        sched::wait_queue_wake_all(&out->read_waiters);
        wenkernel_poll_signal();
    }
    irq_on();
    return (int64_t)n;
}

/* M36：memfd_create 的匿名文件 fd。节点直接建在内核 tmpfs 实例里（只增不
 * 复用 inode 号，数据不落盘），不再走根 ext4 的 mknod+open+unlink：ext2
 * unlink 会立即 release_inode 把 inode 号放回空闲位图，新文件复用同一
 * inode 号后页缓存按 (sb, ino) 索引会串页，systemd-executor 的序列化流
 * 因此出现断行拼接（Bad file descriptor / 错误 handoff fd 的根源）。 */
extern "C" {
void* wenkernel_tmpfs_root_sb(void);
unsigned long long wenkernel_tmpfs_anon_file(void);
}

int vfs_memfd_alloc(int* out_fd) {
    if (out_fd == nullptr) return -WENKERNEL_EINVAL;
    wenkernel_vfs_superblock* sb =
        static_cast<wenkernel_vfs_superblock*>(wenkernel_tmpfs_root_sb());
    const uint64_t ino = wenkernel_tmpfs_anon_file();
    if (sb == nullptr || ino == 0) return -WENKERNEL_EIO;
    FileObj* fo = fileobj_alloc(KIND_FILE);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->inode.sb = sb;
    fo->inode.ino = ino;
    fo->inode.type = WENKERNEL_NODE_FILE;
    fo->offset = 0;
    fo->flags = WENKERNEL_O_RDWR;
    const int rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    *out_fd = rc;
    return 0;
}

int vfs_open(const char* path, uint32_t flags, int* out_fd, bool* created) {
    if (created) *created = false;
    if (!root_sb() || !path) return -WENKERNEL_ENOENT;
    /* O_TMPFILE 需要文件系统提供匿名临时文件（linkat 落名）语义，本 VFS 没有。
     * 必须在这里明确拒绝：否则只剩 O_DIRECTORY 位，openat(dirfd, ".") 会
     * 成功打开目录，调用方以为拿到了匿名文件，write() 才拿到 -EISDIR
     * （apk 下载 APKINDEX 缓存时正是这条路径）。返回 EOPNOTSUPP 后 apk
     * 回退到普通 `<name>.tmp.<pid>` + renameat。 */
    if (flags & WENKERNEL_O_TMPFILE) return -WENKERNEL_EOPNOTSUPP;
    /* M10.3：先规范化为绝对路径再解析。除去掉 '.'/'..' 外，相对路径在此
     * 按 cwd 展开；同样记录进 FileObj.path 供 fchdir/dirfd 使用。 */
    char abs[VFS_PATH_MAX];
    int rc = vfs_normalize(path, abs, sizeof(abs));
    if (rc != 0) return rc;
    if (str_len(abs) >= FO_PATH_MAX) return -WENKERNEL_ENAMETOOLONG;

    /* M12.1：/proc/<pid>/ns/<kind> 是魔链。正常符号链接解析会把目标
     * "uts:[id]" 当路径解析而失败；setns 需要拿到带命名空间身份的文件
     * 描述，因此这里在解析前拦截，直接生成 KIND_NSFS。 */
    {
        unsigned long long nsid = 0;
        const int nk = wenkernel_ns_lookup_link(abs, &nsid);
        if (nk >= 0) {
            FileObj* nfo = fileobj_alloc(KIND_NSFS);
            if (!nfo) return -WENKERNEL_EMFILE;
            nfo->ns_kind = nk;
            nfo->ns_id = nsid;
            nfo->flags = flags;
            const int nfd = fd_alloc(current_fds(), nfo);
            if (nfd < 0) {
                fileobj_put(nfo);
                return -WENKERNEL_EMFILE;
            }
            str_cpy(nfo->path, abs);
            *out_fd = nfd;
            return 0;
        }
    }

    Inode in;
    const bool follow_last = (flags & WENKERNEL_O_NOFOLLOW) == 0;
    rc = vfs_resolve_ex(abs, &in, follow_last);
    if (rc != 0) {
        if (!(flags & WENKERNEL_O_CREAT)) return rc;
        rc = vfs_create(abs, WENKERNEL_NODE_FILE);
        if (rc != 0) return rc;
        if (created) *created = true;
        rc = vfs_resolve(abs, &in);
        if (rc != 0) return rc;
    } else {
        /* O_CREAT|O_EXCL：目标已存在（含符号链接本身）必须 EEXIST，
         * 不能退化成“打开已有文件”。 */
        if ((flags & WENKERNEL_O_CREAT) && (flags & WENKERNEL_O_EXCL)) {
            return -WENKERNEL_EEXIST;
        }
    }
    /* O_NOFOLLOW 且末段确实是符号链接：Linux 返回 ELOOP。例外是 O_PATH：
     * O_PATH|O_NOFOLLOW 打开链接本身（不跟随），systemd 的 chaseat 回退解析
     * 正是用 openat(..., O_PATH|O_NOFOLLOW) + readlinkat(fd, "") 逐段展开
     * /etc/os-release 这类符号链接；这里若仍报 ELOOP，os-release 就变成
     * "Too many levels of symbolic links"。 */
    const bool o_path = (flags & WENKERNEL_O_PATH) != 0;
    if ((flags & WENKERNEL_O_NOFOLLOW) && in.type == WENKERNEL_NODE_SYMLINK && !o_path) {
        return -WENKERNEL_ELOOP;
    }
    /* M28：AF_UNIX 路径名节点（/dev/log）不可 open；Linux 返回 ENXIO。
     * 否则会拿到一个 KIND_FILE，读永远是 EOF，systemd-journald 会把它当
     * 日志设备而不是 socket。 */
    if (in.type == WENKERNEL_NODE_SOCKET) return -WENKERNEL_ENXIO;
    /* M10.12：mknod 建的设备节点（tmpfs 里的占位）本身不可读写；open 时
     * 若名字在 /dev/ 下且 devfs 有同名节点，则重定向到 devfs 的真设备。
     * devfs 侧失败（无此设备）时保留原节点，继续走普通文件路径。 */
    if ((in.type == WENKERNEL_NODE_CHARDEV || in.type == WENKERNEL_NODE_BLOCKDEV)
        && in.sb->ops->setattr != nullptr /* tmpfs 才有 setattr */) {
        const char* p = abs;
        if (p[0] == '/' && p[1] == 'd' && p[2] == 'e' && p[3] == 'v' && p[4] == '/') {
            char devpath[VFS_PATH_MAX];
            str_cpy(devpath, "/dev/");
            str_cpy(devpath + 5, p + 5);
            Inode dev_in;
            if (vfs_resolve(devpath, &dev_in) == 0
                && (dev_in.type == WENKERNEL_NODE_CHARDEV || dev_in.type == WENKERNEL_NODE_BLOCKDEV)
                && dev_in.sb != in.sb) {
                in = dev_in;
            }
        }
    }
    /* M10.21：按 access 模式查目标 r/w 位（O_RDONLY=0→r、O_WRONLY=1→w、
     * O_RDWR=2→r|w）。M13：判定已改用 capabilities + fsuid/fsgid。
     * M36：O_PATH 只取句柄，Linux 不检查文件本身的读写权限（符号链接本身
     * 也没有可写位），跳过权限/截断逻辑。 */
    if (!o_path) {
        const uint32_t acc = flags & 3u;
        const int prc = vfs_permission(in, acc != 1u, acc != 0u, false);
        if (prc != 0) return prc;
        /* M13：Landlock 强制（打开/读写面）。目录读走 READ_DIR 位。 */
        uint32_t lacc = 0;
        if (acc != 1u) {
            lacc |= (in.type == WENKERNEL_NODE_DIR) ? security::LL_FS_READ_DIR
                                                : security::LL_FS_READ_FILE;
        }
        if (acc != 0u) lacc |= security::LL_FS_WRITE_FILE;
        const int lrc = ll_guard(abs, lacc);
        if (lrc != 0) return lrc;
    }
    if ((flags & WENKERNEL_O_DIRECTORY) && in.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    /* M10.4：O_TRUNC 只对普通文件生效（目录/符号链接目标以外的类型忽略）。
     * 后端没有 setattr（procfs/devfs 只读）时静默跳过：那里的文件本来也不可写。
     * M10.21：与 Linux 一致，只有 access 模式含写（O_WRONLY/O_RDWR）才截断
     * ——O_RDONLY|O_TRUNC 不截断。
     * 注意截断发生在 fd 分配之前，失败也不该留下半个打开状态。 */
    if ((flags & WENKERNEL_O_TRUNC) && (flags & 3u) != 0u
        && in.type == WENKERNEL_NODE_FILE && in.sb->ops->setattr) {
        struct wenkernel_vfs_setattr tr = {};
        tr.valid = WENKERNEL_ATTR_SIZE;
        tr.size = 0;
        /* 截断失败必须传回调用方：只读挂载/后端拒绝时若仍返回成功，
         * 应用会以为文件已清空，随后读到旧内容。 */
        const int trc = in.sb->ops->setattr(in.sb, in.ino, &tr);
        if (trc != 0) return trc;
        /* M16.1：O_TRUNC 也要裁缓存，否则下一次读会把旧内容读回来。 */
        if (wenkernel::pcache::attached(in.sb)) wenkernel::pcache::truncate(in.sb, in.ino, 0);
    }

    FileObj* fo = fileobj_alloc(KIND_FILE);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->inode = in;
    fo->offset = 0;
    fo->flags = flags;
    /* M11.8：evdev 节点的读/轮询要按打开文件描述分派（每描述一条独立事件
     * 队列，EVIOCGRAB 只让抓取者收到事件），所以在 open 时就把设备槽记进
     * FileObj 并在客户端表占位；客户端表满则打开失败（-ENOSPC）。 */
    if (in.sb->magic == kDevfsMagic) {
        /* M24：打开 /dev/tty1../dev/tty6 就把该 VT 绑成本任务的默认控制台。
         * 必须在这里做（而不是 Rust 的 sys_openat 之后按 fd 反查）：
         *   1. open 的 inode 就在手上，不需要 fd → magic → ino 三段反查；
         *   2. 反查链任何一环失败都是**静默**的——getty 照样拿到 fd、照样
         *      打印 issue，但 console_ctx 仍停在继承来的 &g_vt[0]，六个 getty
         *      于是共享同一份行规程，表现就是六份 banner 叠在 tty1 上、按一次
         *      回车换一个 tty 的提示符。
         * 只绑具体 VT（0..5）：/dev/console、/dev/tty 是"跟随"节点
         * （VT_ACTIVE / VT_CURRENT），绑定它们等于把任务钉在当前显示的 VT
         * 上，tty2 上的 login 只要打开一次 /dev/console 就会被拽回 tty1。 */
        const int vt = wenkernel_devfs_vt_index(in.ino);
        if (vt >= 0 && vt < 6) {
            wenkernel_vt_bind(static_cast<unsigned>(vt));
        }
        const int ev = wenkernel_devfs_evdev_index(in.ino);
        if (ev >= 0) {
            const int arc = wenkernel_evdev_client_attach(ev, fileobj_token_of(fo));
            if (arc != 0) {
                fileobj_put(fo);
                return arc;
            }
            fo->evdev = ev;
        }
        /* M11.2 续：/dev/dri/card0 的 vblank 事件队列挂在打开文件描述上
         * （Linux drm_file 语义），open 时占位，关闭时经 fileobj_put 回收。 */
        if (wenkernel_devfs_drm_card(in.ino) == 1) {
            const uint64_t tok = fileobj_token_of(fo);
            const int arc = wenkernel_drm_client_attach(tok);
            if (arc != 0) {
                fileobj_put(fo);
                return arc;
            }
            fo->drm = 1;
            fo->drm_seq = wenkernel_drm_client_seq(tok); /* 身份戳，见 FileObj::drm_seq */
        }
        /* M11.9：/dev/uinput 每描述一份实例（表 8 项，满则 open -ENOSPC）。 */
        if (wenkernel_devfs_uinput(in.ino) == 1) {
            const int urc = wenkernel_uinput_open(fileobj_token_of(fo));
            if (urc != 0) {
                fileobj_put(fo);
                return urc;
            }
            fo->uinput = 1;
        }
        /* M11.13：/dev/fuse 每描述一条连接（表 4 项，满则 open -ENOSPC）。 */
        if (wenkernel_devfs_fuse(in.ino) == 1) {
            const int frc = wenkernel_fuse_dev_open(fileobj_token_of(fo));
            if (frc != 0) {
                fileobj_put(fo);
                return frc;
            }
            fo->fuse = 1;
        }
    }
    int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    fo->path[0] = 0;
    str_cpy(fo->path, abs);
    *out_fd = fd;
    /* M15：IN_OPEN 在 fd 真正建立后投递（Open 不区分读写，但 Linux 的
     * IN_OPEN 事件确实只在成功打开后出现；新建文件的 IN_CREATE 已由
     * vfs_create 投过）。 */
    if (in.type != WENKERNEL_NODE_DIR) {
        inotify_notify_path(abs, kInOpen, 0, nullptr, 0);
        fanotify_notify_ino(in.ino, kFanOpen, abs);
    } else {
        inotify_notify_path(abs, kInOpen | kInIsDir, 0, nullptr, 0);
        fanotify_notify_ino(in.ino, kFanOpen | kFanOndir, abs);
    }
    return 0;
}

/* M15：timerfd/signalfd 的内部辅助。定义在文件后段（与 vfs_eventfd 相邻），
 * 但 vfs_read/vfs_poll 在前，故在同作用域先声明（放进匿名命名空间会与
 * 后段定义形成两个不同实体，造成重载歧义）。 */
void timerfd_advance(FileObj* fo);
uint64_t signalfd_readable_locked(FileObj* fo);
void fill_signalfd_siginfo(unsigned char* out, int sig, uint32_t code,
                           uint32_t pid, uint32_t uid);

/* M32：O_DIRECT 的对齐校验。Linux 要求偏移/长度/用户缓冲区都按逻辑块大小
 * 对齐，否则 -EINVAL；本内核的块设备一律 512B 扇区，故取 512。 */
static int vfs_direct_align(uint64_t off, const void* buf, uint64_t len) {
    /* O_DIRECT 绕过页缓存，后端（ext2 等）会直接按 off+len 计算块号；
     * 必须先挡住 2^44 以上的偏移与加法溢出，否则文件尺寸/块索引会回绕。 */
    constexpr uint64_t kMaxDirectOffset = 1ULL << 44;
    if (off > kMaxDirectOffset || len > kMaxDirectOffset - off) {
        return -WENKERNEL_EFBIG;
    }
    if ((off & 511ULL) != 0ULL || (len & 511ULL) != 0ULL) return -WENKERNEL_EINVAL;
    if ((reinterpret_cast<unsigned long long>(buf) & 511ULL) != 0ULL) {
        return -WENKERNEL_EINVAL;
    }
    return 0;
}

/* M32：进入直通路径前把该 inode 的页缓存清空。本内核的页缓存是写回缓存：
 * 不先刷脏页再失效，直读会命中过期页、直写会让缓存留下旧副本（下次普通
 * read 读到的是直写前的内容）。 */
static void vfs_direct_drop_cache(Inode& in) {
    if (!in.sb || !wenkernel::pcache::attached(in.sb)) return;
    (void)wenkernel::pcache::flush_inode(in.sb, in.ino);
    (void)wenkernel::pcache::invalidate_inode(in.sb, in.ino);
}

/* 阻塞 IO 入口：先取一个强引用，保证整个调用期间 FileObj 不会被并发的
 * close 回收复用。否则线程 A 阻塞在 read(pipe) 时线程 B close 掉同一个
 * fd，A 醒来后读到的 fo->flags/pipe 可能是别人的打开描述（UAF 的温和形态）。 */
static int64_t vfs_read_fo(FileObj* fo, void* buf, uint64_t len);

int64_t vfs_read(int fd, void* buf, uint64_t len) {
    FileObj* fo = fileobj_ref(fd);
    if (!fo) return -WENKERNEL_EBADF;
    const int64_t rc = vfs_read_fo(fo, buf, len);
    fileobj_put(fo);
    return rc;
}

static int64_t vfs_read_fo(FileObj* fo, void* buf, uint64_t len) {
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind == KIND_CONSOLE) return wenkernel_tty_read(buf, len);
    /* M22：pty 两侧的读。master 读 slave 的输出环，slave 读行规程提交的
     * 行；阻塞/非阻塞语义由 C++ pty 层按 O_NONBLOCK 处理。 */
    if (fo->kind == KIND_PTY_MASTER) {
        const int nb = (fo->flags & WENKERNEL_O_NONBLOCK) != 0;
        return wenkernel_pty_master_read(fo->pty_slot, buf, len, nb);
    }
    if (fo->kind == KIND_PTY_SLAVE) {
        const int nb = (fo->flags & WENKERNEL_O_NONBLOCK) != 0;
        return wenkernel_pty_slave_read(fo->pty_slot, buf, len, nb);
    }
    if (fo->kind == KIND_EVENTFD) {
        if (len < 8) return -WENKERNEL_EINVAL;
        if (!buf) return -WENKERNEL_EFAULT;
        for (;;) {
            uint64_t value;
            irq_off();
            if (fo->event_count > 0) {
                value = fo->event_semaphore ? 1 : fo->event_count;
                fo->event_count -= value;
                sched::wait_queue_wake_all(&fo->event_write_waiters);
                wenkernel_poll_signal();
                irq_on();
                mem_cpy(buf, &value, sizeof(value));
                return 8;
            }
            if (fo->flags & WENKERNEL_O_NONBLOCK) {
                irq_on();
                return -WENKERNEL_EAGAIN;
            }
            sched::Task* waiter = sched::current();
            if (waiter && sched::signal_deliverable(waiter)) {
                irq_on();
                return -WENKERNEL_EINTR;
            }
            if (waiter) waiter->sig_woken = false;
            if (!sched::wait_queue_sleep_locked(&fo->event_read_waiters)) {
                irq_on();
                return -WENKERNEL_EINTR;
            }
            if (waiter && waiter->sig_woken) {
                waiter->sig_woken = false;
                irq_on();
                return -WENKERNEL_EINTR;
            }
        }
    }
    if (fo->kind == KIND_TIMERFD) {
        if (len < 8) return -WENKERNEL_EINVAL;
        if (!buf) return -WENKERNEL_EFAULT;
        for (;;) {
            irq_off();
            timerfd_advance(fo);
            if (fo->timer_expirations > 0) {
                const uint64_t value = fo->timer_expirations;
                fo->timer_expirations = 0;
                irq_on();
                mem_cpy(buf, &value, sizeof(value));
                return 8;
            }
            const bool armed = fo->timer_armed;
            irq_on();
            /* 未武装时 Linux 的 read 永久阻塞。本内核没有「到点唤醒」的
             * 定时器回调（等待队列只由事件源显式唤醒），因此阻塞读退化为
             * 「让出-重查」，与 nanosleep 的睡眠模型一致。 */
            (void)armed;
            if (fo->flags & WENKERNEL_O_NONBLOCK) return -WENKERNEL_EAGAIN;
            sched::Task* waiter = sched::current();
            if (waiter && sched::signal_deliverable(waiter)) {
                return -WENKERNEL_EINTR;
            }
            sched::sched_yield();
        }
    }
    if (fo->kind == KIND_SIGNALFD) {
        if (len < 128) return -WENKERNEL_EINVAL;
        if (!buf) return -WENKERNEL_EFAULT;
        for (;;) {
            sched::Task* t = sched::current();
            if (!t) return -WENKERNEL_EINVAL;
            irq_off();
            const uint64_t set = signalfd_readable_locked(fo);
            if (set != 0) {
                int sig = 1;
                while (sig < 64 && (set & (1ULL << (sig - 1))) == 0) sig++;
                t->sig_pending &= ~(1ULL << (sig - 1));
                const uint32_t code = t->sig_info_code[sig - 1];
                const uint32_t from = t->sig_info_pid[sig - 1];
                const uint32_t from_uid = t->sig_info_uid[sig - 1];
                irq_on();
                fill_signalfd_siginfo(static_cast<unsigned char*>(buf), sig,
                                      code, from, from_uid);
                return 128;
            }
            irq_on();
            if (fo->flags & WENKERNEL_O_NONBLOCK) return -WENKERNEL_EAGAIN;
            /* 命中关注集的信号都被阻塞，因此这里只会被「其它」可递送信号
             * 打断；关注集内的信号靠让出-重查取走。 */
            if (sched::signal_deliverable(t)) return -WENKERNEL_EINTR;
            sched::sched_yield();
        }
    }
    if (fo->kind == KIND_PIPE_WRITE) return -WENKERNEL_EBADF;
    /* M18：userfaultfd 读一条 32 字节 uffd_msg（阻塞/非阻塞由下层的
     * 等待队列完成，语义同 eventfd/timerfd）。 */
    if (fo->kind == KIND_USERFAULTFD) {
        if (!buf) return -WENKERNEL_EFAULT;
        return wenkernel::mm::userfaultfd_read(
            fo->uffd_slot, buf, len, (fo->flags & WENKERNEL_O_NONBLOCK) != 0);
    }
    /* M15 第四批：pidfd 不支持 read（Linux 同样返 -EINVAL），只能 poll/等。 */
    if (fo->kind == KIND_PIDFD) return -WENKERNEL_EINVAL;
    /* M15：inotify 读到一条 inotify_event（16 字节头 + 对齐后的事件名）。
     * 与 timerfd/signalfd 同一睡眠模型：检查 → 让出重查 → 可递送信号 -EINTR。 */
    if (fo->kind == KIND_INOTIFY) {
        if (!buf) return -WENKERNEL_EFAULT;
        if (len < static_cast<uint64_t>(kInotifyEventHeader)) return -WENKERNEL_EINVAL;
        for (;;) {
            const int64_t rc = inotify_inst_read(fo->inotify_slot, buf, len);
            if (rc != -WENKERNEL_EAGAIN) return rc;
            if (fo->flags & WENKERNEL_O_NONBLOCK) return -WENKERNEL_EAGAIN;
            sched::Task* waiter = sched::current();
            if (waiter && sched::signal_deliverable(waiter)) {
                return -WENKERNEL_EINTR;
            }
            sched::sched_yield();
        }
    }
    /* M15 第十四批：fs_context 与分离挂载句柄都是控制面对象，没有数据面。 */
    if (fo->kind == KIND_FSCONTEXT || fo->kind == KIND_MOUNTFD ||
        fo->kind == KIND_IOURING) {
        return -WENKERNEL_EINVAL;
    }
    /* M15 第十二批：fanotify 读一条 24 字节事件元数据；fd 由 read 时按路径
     * 重新打开对象得到（见 kernel/fs/fanotify.cpp）。 */
    if (fo->kind == KIND_FANOTIFY) {
        if (!buf) return -WENKERNEL_EFAULT;
        if (len < static_cast<uint64_t>(kFanMetadataLen)) return -WENKERNEL_EINVAL;
        for (;;) {
            const int64_t rc = fanotify_inst_read(fo->fanotify_slot, buf, len);
            if (rc != -WENKERNEL_EAGAIN) return rc;
            if (fo->flags & WENKERNEL_O_NONBLOCK) return -WENKERNEL_EAGAIN;
            sched::Task* waiter = sched::current();
            if (waiter && sched::signal_deliverable(waiter)) {
                return -WENKERNEL_EINTR;
            }
            sched::sched_yield();
        }
    }
    if (fo->kind == KIND_SOCKET) {
        unsigned out_len = 0;
        const unsigned cap =
            len > 0xFFFFFFFFu ? 0xFFFFFFFFu : static_cast<unsigned>(len);
        const int rc = wenkernel::net::socket_recv(
            fo->socket_id, buf, cap, &out_len,
            (fo->flags & WENKERNEL_O_NONBLOCK)
                ? 0
                : wenkernel::net::kSocketTimeoutPolls);
        return rc < 0 ? rc : static_cast<int64_t>(out_len);
    }

    if (fo->kind == KIND_PIPE_READ) {
        Pipe* p = fo->pipe;
        if (!p) return -WENKERNEL_EBADF;
        /* POSIX: a zero-length read must not wait for pipe data or EOF. */
        if (len == 0) return 0;
        unsigned char* dst = (unsigned char*)buf;
        uint64_t got = 0;
        for (;;) {
            irq_off();
            if (p->count > 0) {
                while (got < len && p->count > 0) {
                    dst[got++] = p->buf[p->rpos];
                    p->rpos = (p->rpos + 1) % PIPE_BUF_SIZE;
                    p->count--;
                }
                sched::wait_queue_wake_one(&p->write_waiters);
                wenkernel_poll_signal();
                irq_on();
                return (int64_t)got;
            }
            if (p->writers == 0) { /* 写端全关：EOF（可能 0） */
                irq_on();
                return (int64_t)got;
            }
            if ((fo->flags & WENKERNEL_O_NONBLOCK) && got == 0) {
                irq_on();
                return -WENKERNEL_EAGAIN;
            }
            /* 可递送信号必须打断阻塞读；检查与入队都在关中断区内。 */
            sched::Task* waiter = sched::current();
            if (waiter && sched::signal_deliverable(waiter)) {
                irq_on();
                return -WENKERNEL_EINTR;
            }
            if (waiter) waiter->sig_woken = false;
            if (!sched::wait_queue_sleep_locked(&p->read_waiters)) {
                /* This is an internal blocking-context failure, not bad user input. */
                irq_on();
                return got > 0 ? (int64_t)got : -WENKERNEL_EINTR;
            }
            /* signal_send() 会设置 sig_woken 并唤醒 Blocked 任务。 */
            if (waiter && waiter->sig_woken) {
                waiter->sig_woken = false;
                irq_on();
                return -WENKERNEL_EINTR;
            }
        }
    }

    if (fo->evdev >= 0) {
        /* M11.8：evdev 事件从调用方自己的队列取（无事件 -EAGAIN）。 */
        return wenkernel_evdev_client_read(fo->evdev, fileobj_token_of(fo), buf,
                                       static_cast<unsigned>(len),
                                       (fo->flags & WENKERNEL_O_NONBLOCK) != 0);
    }
    if (fo->drm == 1) {
        /* M11.2 续：vblank / flip-complete 事件（每个打开文件描述一条队列）。
         * 队列空且非阻塞返回 -EAGAIN，阻塞时由 DRM 层短暂等待。
         * 序号对不上 = 这条描述已关闭且槽位被复用：不能再读别人的队列。 */
        if (wenkernel_drm_client_seq(fileobj_token_of(fo)) != fo->drm_seq) {
            return -9; /* EBADF */
        }
        return wenkernel_drm_event_read(fileobj_token_of(fo), buf,
                                    len > 0xFFFFFFFFu ? 0xFFFFFFFFu
                                                      : static_cast<unsigned>(len),
                                    (fo->flags & WENKERNEL_O_NONBLOCK) != 0);
    }
    if (fo->uinput == 1) {
        /* M11.9：uinput 的读是驱动回灌（EV_LED/EV_REP），非阻塞语义由
         * 调用方 poll 决定；空队列 -EAGAIN。 */
        return wenkernel_uinput_read(fileobj_token_of(fo), buf,
                                 len > 0xFFFFFFFFu ? 0xFFFFFFFFu
                                                   : static_cast<unsigned>(len));
    }
    if (fo->fuse == 1) {
        return wenkernel_fuse_dev_read(fileobj_token_of(fo), buf, len,
                                   (fo->flags & WENKERNEL_O_NONBLOCK) != 0);
    }
    /* M12.1：nsfs 魔链 fd 只有身份（kind/id），没有数据面；读写按 Linux
     * 语义返 -EINVAL，而不是落到空 inode 上返 -EBADF。 */
    if (fo->kind == KIND_NSFS) return -WENKERNEL_EINVAL;
    Inode& in = fo->inode;
    if (!in.sb) return -WENKERNEL_EBADF;
    /* M32：O_DIRECT —— 只有普通文件有块设备数据面，其它类型忽略该标志
     *（Linux 对 tmpfs/procfs 同样是「接受但无效果」）。len==0 时不校验对齐，
     * 与 Linux 的零长度读写直接返回 0 一致。 */
    const bool direct = (fo->flags & WENKERNEL_O_DIRECT) != 0 &&
                        in.type == WENKERNEL_NODE_FILE && len != 0;
    int64_t n;
    if (direct) {
        const int arc = vfs_direct_align(fo->offset, buf, len);
        if (arc != 0) return arc;
        vfs_direct_drop_cache(in);
        n = in.sb->ops->read(in.sb, in.ino, buf, fo->offset, len);
    } else {
        n = wenkernel::pcache::attached(in.sb)
                ? wenkernel::pcache::read(in.sb, in.ino, buf, fo->offset, len)
                : in.sb->ops->read(in.sb, in.ino, buf, fo->offset, len);
    }
    if (n > 0) fo->offset += (uint64_t)n;
    /* M15 第十二批：FAN_ACCESS 只在文件数据面投递（目录读走 getdents）。 */
    if (n > 0 && fo->kind == KIND_FILE && fo->path[0] == '/') {
        fanotify_notify_ino(in.ino, kFanAccess, fo->path);
    }
    return n;
}

static int64_t vfs_write_fo(FileObj* fo, const void* buf, uint64_t len);

int64_t vfs_write(int fd, const void* buf, uint64_t len) {
    FileObj* fo = fileobj_ref(fd);
    if (!fo) return -WENKERNEL_EBADF;
    const int64_t rc = vfs_write_fo(fo, buf, len);
    fileobj_put(fo);
    return rc;
}

static int64_t vfs_write_fo(FileObj* fo, const void* buf, uint64_t len) {
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind == KIND_CONSOLE) {
        return wenkernel_tty_write(buf, len);
    }
    /* M22：pty 两侧的写。master 写进 slave 行规程（等同键盘），slave 写
     * 经 OPOST 后进 master 读取队列。 */
    if (fo->kind == KIND_PTY_MASTER) {
        const int nb = (fo->flags & WENKERNEL_O_NONBLOCK) != 0;
        return wenkernel_pty_master_write(fo->pty_slot, buf, len, nb);
    }
    if (fo->kind == KIND_PTY_SLAVE) {
        const int nb = (fo->flags & WENKERNEL_O_NONBLOCK) != 0;
        return wenkernel_pty_slave_write(fo->pty_slot, buf, len, nb);
    }
    if (fo->kind == KIND_EVENTFD) {
        if (len < 8) return -WENKERNEL_EINVAL;
        if (!buf) return -WENKERNEL_EFAULT;
        uint64_t add;
        mem_cpy(&add, buf, sizeof(add));
        /* Linux 语义：写入 0xffffffffffffffff 为非法值。 */
        if (add == ~0ULL) return -WENKERNEL_EINVAL;
        for (;;) {
            irq_off();
            /* 计数器上限为 UINT64_MAX-1，避免与 0 的“可读”判断冲突。 */
            if (fo->event_count <= (~0ULL - 1ULL) - add) {
                fo->event_count += add;
                sched::wait_queue_wake_all(&fo->event_read_waiters);
                wenkernel_poll_signal();
                irq_on();
                return 8;
            }
            if (fo->flags & WENKERNEL_O_NONBLOCK) {
                irq_on();
                return -WENKERNEL_EAGAIN;
            }
            sched::Task* waiter = sched::current();
            if (waiter && sched::signal_deliverable(waiter)) {
                irq_on();
                return -WENKERNEL_EINTR;
            }
            if (waiter) waiter->sig_woken = false;
            if (!sched::wait_queue_sleep_locked(&fo->event_write_waiters)) {
                irq_on();
                return -WENKERNEL_EINTR;
            }
            if (waiter && waiter->sig_woken) {
                waiter->sig_woken = false;
                irq_on();
                return -WENKERNEL_EINTR;
            }
        }
    }
    if (fo->kind == KIND_TIMERFD || fo->kind == KIND_SIGNALFD ||
        fo->kind == KIND_INOTIFY || fo->kind == KIND_PIDFD ||
        fo->kind == KIND_FANOTIFY || fo->kind == KIND_FSCONTEXT ||
        fo->kind == KIND_MOUNTFD || fo->kind == KIND_IOURING ||
        fo->kind == KIND_USERFAULTFD) {
        /* 事件源与 mount API 控制面对象：Linux 对 write 返回 EINVAL。 */
        return -WENKERNEL_EINVAL;
    }
    if (fo->kind == KIND_PIPE_READ) return -WENKERNEL_EBADF;
    if (fo->uinput == 1) {
        /* M11.9：写 24B input_event 流即向创建的虚拟设备注入事件。 */
        return wenkernel_uinput_write(fileobj_token_of(fo), buf,
                                  len > 0xFFFFFFFFu ? 0xFFFFFFFFu
                                                    : static_cast<unsigned>(len));
    }
    if (fo->kind == KIND_SOCKET) {
        const unsigned cap =
            len > 0xFFFFFFFFu ? 0xFFFFFFFFu : static_cast<unsigned>(len);
        return wenkernel::net::socket_send(
            fo->socket_id, buf, cap,
            (fo->flags & WENKERNEL_O_NONBLOCK)
                ? 0
                : wenkernel::net::kSocketTimeoutPolls);
    }

    if (fo->kind == KIND_PIPE_WRITE) {
        Pipe* p = fo->pipe;
        if (!p) return -WENKERNEL_EBADF;
        /* A zero-length write must not block just because the pipe is full. */
        if (len == 0) return 0;
        const unsigned char* src = (const unsigned char*)buf;
        uint64_t put = 0;
        for (;;) {
            irq_off();
            if (p->readers == 0) { /* 读端全关：EPIPE */
                irq_on();
                return put > 0 ? (int64_t)put : -WENKERNEL_EPIPE;
            }
            if (p->count < PIPE_BUF_SIZE) {
                while (put < len && p->count < PIPE_BUF_SIZE) {
                    p->buf[p->wpos] = src[put++];
                    p->wpos = (p->wpos + 1) % PIPE_BUF_SIZE;
                    p->count++;
                }
                sched::wait_queue_wake_one(&p->read_waiters);
                wenkernel_poll_signal();
                irq_on();
                return (int64_t)put;
            }
            if ((fo->flags & WENKERNEL_O_NONBLOCK) && put == 0) {
                irq_on();
                return -WENKERNEL_EAGAIN;
            }
            /* 可递送信号必须打断阻塞写；检查与入队都在关中断区内。 */
            sched::Task* waiter = sched::current();
            if (waiter && sched::signal_deliverable(waiter)) {
                irq_on();
                return -WENKERNEL_EINTR;
            }
            if (waiter) waiter->sig_woken = false;
            if (!sched::wait_queue_sleep_locked(&p->write_waiters)) {
                /* This is an internal blocking-context failure, not bad user input. */
                irq_on();
                return put > 0 ? (int64_t)put : -WENKERNEL_EINTR;
            }
            /* signal_send() 会设置 sig_woken 并唤醒 Blocked 任务。 */
            if (waiter && waiter->sig_woken) {
                waiter->sig_woken = false;
                irq_on();
                return -WENKERNEL_EINTR;
            }
        }
    }

    if (fo->fuse == 1) {
        return wenkernel_fuse_dev_write(fileobj_token_of(fo), buf, len);
    }
    if (fo->kind == KIND_NSFS) return -WENKERNEL_EINVAL; /* M12.1：见 vfs_read */
    Inode& in = fo->inode;
    if (!in.sb) return -WENKERNEL_EBADF;
    if (in.type == WENKERNEL_NODE_DIR) return -WENKERNEL_EISDIR;
    /* M16.1：memfd 密封——F_SEAL_WRITE 之后任何非零写都 -EPERM。 */
    if (len > 0 && (fo->seals & (SEAL_WRITE | SEAL_FUTURE_WRITE)) != 0) {
        return -WENKERNEL_EPERM;
    }
    uint64_t off = (fo->flags & WENKERNEL_O_APPEND) ? (uint64_t)-1 : fo->offset;
    int64_t n = 0;
    /* M32：O_DIRECT —— 见 vfs_read；追加写要先解析出真实偏移才能校验对齐。 */
    const bool direct = (fo->flags & WENKERNEL_O_DIRECT) != 0 &&
                        in.type == WENKERNEL_NODE_FILE && len != 0;
    if (direct) {
        if (off == (uint64_t)-1) {
            if (in.sb->ops->getattr != nullptr) {
                struct wenkernel_vfs_attr at;
                off = (in.sb->ops->getattr(in.sb, in.ino, &at) == 0) ? at.size : fo->offset;
            } else {
                off = fo->offset;
            }
        }
        const int arc = vfs_direct_align(off, buf, len);
        if (arc != 0) return arc;
        vfs_direct_drop_cache(in);
        n = in.sb->ops->write(in.sb, in.ino, buf, off, len);
    } else if (wenkernel::pcache::attached(in.sb)) {
        /* M16.1：APPEND 的 (u64)-1 是给后端看的标记，页缓存按页号索引，
         * 必须先把真实偏移解析出来（否则会按天文数字下标分配缓存页）。 */
        if (off == (uint64_t)-1 && in.sb->ops->getattr != nullptr) {
            struct wenkernel_vfs_attr at;
            off = (in.sb->ops->getattr(in.sb, in.ino, &at) == 0) ? at.size : fo->offset;
        }
        n = wenkernel::pcache::write(in.sb, in.ino, buf, off, len);
    } else {
        n = in.sb->ops->write(in.sb, in.ino, buf, off, len);
    }
    if (n > 0) {
        /* off 是本次实际写入的起始偏移（O_APPEND 时已解析为文件尾），
         * 因此统一用它推进游标。旧实现无条件 fo->offset += n，追加写后
         * lseek(SEEK_CUR)/ftell 会返回错误位置。 */
        fo->offset = off + static_cast<uint64_t>(n);
    }
    /* M15：IN_MODIFY 用绝对路径投递；页缓存与直写两条路都算修改。 */
    if (n > 0 && fo->path[0] == '/') {
        inotify_notify_path(fo->path, kInModify, 0, nullptr, 0);
        fanotify_notify_ino(in.ino, kFanModify, fo->path);
    }
    return n;
}

int vfs_close(int fd) {
    if (fd < 0 || fd >= FDS_MAX) return -WENKERNEL_EBADF;
    FileObj* fo = nullptr;
    {
        /* 摘槽与取引用必须在同一临界区：否则并发的两个 close 可能都看到
         * 非空槽位，把同一个描述释放两次（dup 出来的两个 fd 指向同一对象）。 */
        const unsigned long long flags = fd_lock_acquire();
        void** fds = current_fds();
        fo = (FileObj*)fds[fd];
        if (fo != nullptr) {
            fds[fd] = nullptr;
        }
        cloexec_set(current_cloexec(), fd, false);
        fd_lock_release(flags);
    }
    if (!fo) return -WENKERNEL_EBADF;
    /* M21：POSIX/Linux 语义——关闭任一 fd 即释放本线程组在该文件上的全部
     * 传统记录锁（dup 出来的其余 fd 拦不住）。flock 与 OFD 锁属于打开文件
     * 描述，要等最后一个引用消失才释放，见 fileobj_put 里的钩子。 */
    if (fo->kind == KIND_FILE && fo->inode.sb != nullptr) {
        filelock_posix_close(fo->inode.sb, fo->inode.ino, filelock_current_tgid());
    }
    fileobj_put(fo);
    wenkernel::wrc::account::fd_released();
    return 0;
}

int64_t vfs_lseek(int fd, int64_t off, int whence) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_FILE) return -WENKERNEL_ESPIPE;
    Inode& in = fo->inode;
    int64_t base = 0;
    if (whence == 0) {
        base = 0;
    } else if (whence == 1) {
        base = (int64_t)fo->offset;
    } else if (whence == 2) {
        wenkernel_vfs_attr a;
        if (in.sb->ops->getattr(in.sb, in.ino, &a) != 0) return -WENKERNEL_EINVAL;
        base = (int64_t)a.size;
    } else {
        return -WENKERNEL_EINVAL;
    }
    int64_t no = base + off;
    if (no < 0) return -WENKERNEL_EINVAL;
    fo->offset = (uint64_t)no;
    return no;
}

/* getdents64 游标（readdir 位置）读写；游标就是 fd 的 file.offset。 */
extern "C" unsigned long long wenkernel_vfs_file_getoff(long fd) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    return (fo && fo->kind == KIND_FILE) ? fo->offset : 0ULL;
}

/* M11.8：打开文件描述 token（evdev 抓取与 uinput 设备身份用）。非普通文件对象
 * 的 fd（pipe/socket/epoll/console）与无效 fd 一律返回 0。 */
extern "C" unsigned long long wenkernel_vfs_file_token(long fd) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (fo == nullptr || fo->kind != KIND_FILE) return 0ULL;
    return fileobj_token_of(fo);
}

/* M11.13：mount(2) 用——fd 必须是已打开的 /dev/fuse，否则返回 0。 */
extern "C" unsigned long long wenkernel_vfs_fuse_token(long fd) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (fo == nullptr || fo->kind != KIND_FILE || fo->fuse != 1) return 0ULL;
    return fileobj_token_of(fo);
}

/* M11.2 续：该 fd 是否是 DRM card0 描述，是则回它 open 时记下的客户端序号
 * （供 sys_ioctl 的 'd' 族把身份传给 drm.cpp；非 DRM fd / 无效 fd 回 0）。
 * 注意 token 的世代号防 ABA，但 DRM 客户端槽是按 token 复用的，所以还要
 * drm_seq 复验；这里返回 0 表示调用方无从校验，drm.cpp 对 seq==0 放宽。 */
extern "C" unsigned long long wenkernel_vfs_drm_fd_seq(long fd) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (fo == nullptr || fo->drm != 1) return 0ULL;
    return fo->drm_seq;
}

/* token 是否仍指向同一个存活的打开文件描述（世代号校验防 ABA）。 */
extern "C" int wenkernel_vfs_file_token_alive(unsigned long long token) {
    if (token == 0ULL) return 0;
    const unsigned long long slot = token & 0xFFFFFFFFULL;
    if (slot >= static_cast<unsigned long long>(MAX_FILEOBJS)) return 0;
    FileObj* fo = &g_fileobjs[slot];
    if (!fo->used || fo->gen == 0u) return 0;
    return fileobj_token_of(fo) == token ? 1 : 0;
}

extern "C" void wenkernel_vfs_file_setoff(long fd, unsigned long long off) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (fo && fo->kind == KIND_FILE) fo->offset = off;
}

int vfs_fstat(int fd, wenkernel_vfs_attr* out) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo || !out) return -WENKERNEL_EBADF;
    if (fo->kind == KIND_FILE) {
        Inode& in = fo->inode;
        if (!in.sb) return -WENKERNEL_EBADF;
        return in.sb->ops->getattr(in.sb, in.ino, out);
    }
    /* M10.4：合成属性前整体清零——Attr 已扩到 96 字节，调用方传的可能是栈上
     * 未初始化缓冲，漏填的 uid/gid/时间戳会变成随机值。 */
    *out = wenkernel_vfs_attr{};
    if (fo->kind == KIND_SOCKET) {
        out->ino = static_cast<uint64_t>(fo->socket_id);
        out->type = WENKERNEL_NODE_SOCKET;
        out->mode = 0666;
        out->size = 0;
        out->nlink = 1;
        return 0;
    }
    /* console / pipe：合成字符设备属性（供 isatty 等判断）。
     * console 的 ino/rdev 必须与 devfs 的 /dev/console 节点一致
     * （devfs 设备 ino = 表下标+2，console 下标 3 -> ino 5；rdev (5<<8)|1）：
     * musl ttyname_r 拿 readlink("/proc/self/fd/N") 的结果 stat 后与 fstat(fd)
     * 比对 st_ino/st_dev，不一致会 ENODEV -> busybox login 记 UNKNOWN，
     * root 登录走 securetty 校验时被拒。pipe 无路径对应，保持 ino=0。 */
    if (fo->kind == KIND_CONSOLE) {
        out->ino = 5;
        out->rdev = (5ULL << 8) | 1;
    } else if (fo->kind == KIND_PTY_SLAVE) {
        /* M22：pty slave 的 ino/rdev 必须与 devfs 的 /dev/pts/N 一致
         * （ino = 0x520+N，rdev = (136<<8)|N）。ttyname_r 会对
         * readlink("/proc/self/fd/N") 得到的路径 stat 后与 fstat 比对，
         * 不一致就返回 ENODEV，导致 shell/tmux 拿不到终端名。 */
        const unsigned slot = fo->pty_slot >= 0 ? (unsigned)fo->pty_slot : 0;
        out->ino = 0x520ULL + slot;
        out->rdev = (136ULL << 8) | (slot & 0xFF);
    } else if (fo->kind == KIND_PTY_MASTER) {
        /* master 对应 /dev/ptmx（ino 0x306，rdev (5<<8)|2）。 */
        out->ino = 0x306;
        out->rdev = (5ULL << 8) | 2;
    } else {
        out->ino = 0;
    }
    out->type = WENKERNEL_NODE_CHARDEV;
    out->mode = 0666;
    out->size = 0;
    out->nlink = 1;
    return 0;
}

int vfs_socket_alloc(int socket_id) {
    FileObj* fo = fileobj_alloc(KIND_SOCKET);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->socket_id = socket_id;
    fo->flags = WENKERNEL_O_RDWR;
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    return fd;
}

int vfs_socket_id(int fd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_SOCKET) return -WENKERNEL_ENOTSOCK;
    return fo->socket_id;
}

/* M36：epoll fd 的槽号（KIND_EPOLL 的 socket_id 字段复用存 Rust 侧 EPOLLS
 * 槽号，见 vfs_epollfd_create）。不能借用 vfs_socket_id：它对非 KIND_SOCKET
 * 返回 -ENOTSOCK，epoll_slot_of 因此 -EINVAL（systemd sd_event_add_io 的
 * epoll_ctl(233) 失败 → `Failed to allocate manager object: Invalid argument`）。 */
int vfs_epoll_slot(int fd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_EPOLL) return -WENKERNEL_EINVAL;
    return fo->socket_id;
}

/* M28：SCM_RIGHTS 的 fd 传递。ref 增加文件对象引用并返回不透明句柄；
 * install 在当前任务 fd 表里取一个槽（失败时消耗引用）；unref 释放引用。 */
extern "C" void* wenkernel_vfs_fileobj_ref(long fd) {
    if (fd < 0 || fd >= FDS_MAX) return nullptr;
    FileObj* fo = (FileObj*)current_fds()[fd];
    if (!fo || !fo->used) return nullptr;
    fo->refs++;
    return fo;
}

extern "C" long wenkernel_vfs_fileobj_install(void* handle) {
    FileObj* fo = (FileObj*)handle;
    if (!fo || !fo->used) return -WENKERNEL_EBADF;
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    return fd;
}

extern "C" void wenkernel_vfs_fileobj_unref(void* handle) {
    FileObj* fo = (FileObj*)handle;
    if (fo) fileobj_put(fo);
}

int vfs_eventfd(unsigned initval, int flags, int* out_fd) {
    if (!out_fd) return -WENKERNEL_EINVAL;
    if ((flags & ~(WENKERNEL_EFD_SEMAPHORE | WENKERNEL_EFD_NONBLOCK |
                   WENKERNEL_EFD_CLOEXEC)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    FileObj* fo = fileobj_alloc(KIND_EVENTFD);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->event_count = initval;
    fo->event_semaphore = (flags & WENKERNEL_EFD_SEMAPHORE) != 0;
    fo->flags = WENKERNEL_O_RDWR |
                ((flags & WENKERNEL_EFD_NONBLOCK) ? WENKERNEL_O_NONBLOCK : 0);
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    *out_fd = fd;
    return 0;
}

/* ---- M22：pty 主/从设备 fd ----------------------------------------- */

int vfs_pty_alloc(int pty_slot, bool is_master, uint32_t flags, int* out_fd) {
    if (out_fd == nullptr || pty_slot < 0) return -WENKERNEL_EINVAL;
    FileObj* fo = fileobj_alloc(is_master ? KIND_PTY_MASTER : KIND_PTY_SLAVE);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->pty_slot = pty_slot;
    fo->flags = flags;
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    *out_fd = fd;
    return 0;
}

int vfs_fd_pty(int fd, int* out_slot, int* out_is_master) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_PTY_MASTER && fo->kind != KIND_PTY_SLAVE) {
        return -WENKERNEL_ENOTTY;
    }
    if (out_slot) *out_slot = fo->pty_slot;
    if (out_is_master) *out_is_master = (fo->kind == KIND_PTY_MASTER) ? 1 : 0;
    return 0;
}

/* ---- M18：userfaultfd(2) -------------------------------------------- */

int vfs_userfaultfd(int flags, int* out_fd) {
    if (!out_fd) return -WENKERNEL_EINVAL;
    /* 只接受 O_CLOEXEC / O_NONBLOCK（Linux 其余位一律 EINVAL）。 */
    if ((flags & ~(WENKERNEL_EFD_CLOEXEC | WENKERNEL_O_NONBLOCK)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    FileObj* fo = fileobj_alloc(KIND_USERFAULTFD);
    if (!fo) return -WENKERNEL_EMFILE;
    const int slot = wenkernel::mm::userfaultfd_ctx_alloc();
    if (slot < 0) {
        fileobj_put(fo);
        return -WENKERNEL_ENOMEM;
    }
    fo->uffd_slot = slot;
    fo->flags = WENKERNEL_O_RDWR |
                ((flags & WENKERNEL_O_NONBLOCK) ? WENKERNEL_O_NONBLOCK : 0);
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        /* fileobj_put 会走 KIND_USERFAULTFD 分支回收 ctx，无需手动释放。 */
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    *out_fd = fd;
    return 0;
}

/* UFFDIO_* 的统一入口：fd 必须是 userfaultfd（否则 -ENOTTY，与 Linux
 * 对「不是 uffd fd」的 ioctl 语义一致）。 */
int64_t vfs_uffd_ioctl(int fd, uint32_t req, uint64_t arg) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_USERFAULTFD) return -WENKERNEL_ENOTTY;
    return wenkernel::mm::userfaultfd_ioctl(fo->uffd_slot, req, arg);
}

/* ---- M15：timerfd(2) / signalfd(2) ---------------------------------- */

constexpr uint64_t NS_PER_SEC = 1000000000ULL;
/* 到期次数饱和值：Linux 的计数器是 u64，这里留出足够大的余量并避免
 * 「同区间多次到期」的乘法回绕。 */
constexpr uint64_t TIMERFD_MAX_EXPIRATIONS = 0xFFFFFFFFULL;

/* 单调时钟（纳秒）。频率为 0（定时器未初始化）时返回 0：调用方据此得到
 * 「永不到期」，而不是除零。 */
uint64_t monotonic_ns() {
    const uint64_t freq = wenkernel_timer_frequency();
    if (freq == 0) return 0;
    return (wenkernel_uptime_ticks() * NS_PER_SEC) / freq;
}

/* 按 timerfd 记下的时钟类型给出当前时刻（纳秒）。CLOCK_REALTIME 用
 * RTC 启动纪元 + uptime；纪元不可用时退化成 uptime（偏差见
 * docs/m10_compat.md：无 RTC 时 realtime 定时器与单调定时器等价）。 */
uint64_t timerfd_now_ns(int clock_kind) {
    const uint64_t up = monotonic_ns();
    if (clock_kind == 0) {
        const long long epoch = wenkernel_rtc_boot_epoch();
        if (epoch > 0) return static_cast<uint64_t>(epoch) * NS_PER_SEC + up;
    }
    return up;
}

/* 把「已过去的到期次数」累加进 timer_expirations。调用方须持 irq_off。 */
void timerfd_advance(FileObj* fo) {
    if (!fo->timer_armed) return;
    const uint64_t now = timerfd_now_ns(fo->timer_clock);
    if (now < fo->timer_next_ns) return;
    if (fo->timer_interval_ns == 0) {
        if (fo->timer_expirations < TIMERFD_MAX_EXPIRATIONS) {
            fo->timer_expirations++;
        }
        fo->timer_armed = false;
        return;
    }
    /* 同一区间内的多次到期合并成 n 次，下一次到期仍落在原网格上。 */
    uint64_t n = 1 + (now - fo->timer_next_ns) / fo->timer_interval_ns;
    const uint64_t room = TIMERFD_MAX_EXPIRATIONS - fo->timer_expirations;
    if (n > room) n = room;
    if (n == 0) {
        fo->timer_armed = false;
        return;
    }
    fo->timer_expirations += n;
    if (n > (~0ULL) / fo->timer_interval_ns) {
        /* 乘爆：把下一次到期直接推到当前时刻，避免回绕成过去时刻。 */
        fo->timer_next_ns = now;
    } else {
        fo->timer_next_ns += n * fo->timer_interval_ns;
    }
}

int vfs_timerfd_create(int clockid, int flags, int* out_fd) {
    if (!out_fd) return -WENKERNEL_EINVAL;
    int clock_kind;
    switch (clockid) {
        case 0: case 5:          /* CLOCK_REALTIME / REALTIME_COARSE */
            clock_kind = 0;
            break;
        case 1: case 6: case 7:  /* CLOCK_MONOTONIC / MONOTONIC_COARSE / BOOTTIME */
            clock_kind = 1;
            break;
        default:
            /* 进程/线程 CPU 时钟没有独立计时源，明确拒绝而不是假装支持。 */
            return -WENKERNEL_EINVAL;
    }
    if ((flags & ~(WENKERNEL_TFD_NONBLOCK | WENKERNEL_TFD_CLOEXEC)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    FileObj* fo = fileobj_alloc(KIND_TIMERFD);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->timer_clock = clock_kind;
    fo->timer_armed = false;
    fo->flags = WENKERNEL_O_RDWR |
                ((flags & WENKERNEL_TFD_NONBLOCK) ? WENKERNEL_O_NONBLOCK : 0);
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    *out_fd = fd;
    return 0;
}

int vfs_timerfd_settime(int fd, int flags, uint64_t value_ns,
                        uint64_t interval_ns, uint64_t* out_value_ns,
                        uint64_t* out_interval_ns) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_TIMERFD) return -WENKERNEL_EINVAL;
    /* TFD_TIMER_CANCEL_ON_SET 需要 CLOCK_REALTIME 变更通知源（我们只有
     * 启动时一次的 RTC 读数）。systemd 的 time_change_fd() 在 manager_new
     * 里无条件用 `TFD_TIMER_ABSTIME|TFD_TIMER_CANCEL_ON_SET` 武装 timerfd，
     * 拒绝会让 systemd 直接启动失败；本内核没有运行期改钟入口，取消语义
     * 永不触发，接受并忽略即可（仅 CLOCK_REALTIME 且必须配 ABSTIME，与
     * Linux 的校验一致）。 */
    if ((flags & WENKERNEL_TFD_TIMER_CANCEL_ON_SET) != 0) {
        if ((flags & WENKERNEL_TFD_TIMER_ABSTIME) == 0) return -WENKERNEL_EINVAL;
        if (fo->timer_clock != 0) return -WENKERNEL_EINVAL;
    }
    if ((flags & ~(WENKERNEL_TFD_TIMER_ABSTIME | WENKERNEL_TFD_TIMER_CANCEL_ON_SET)) != 0)
        return -WENKERNEL_EINVAL;

    const bool was_enabled = irq_enabled();
    irq_off();
    timerfd_advance(fo);
    if (out_value_ns) {
        const uint64_t now = timerfd_now_ns(fo->timer_clock);
        *out_value_ns = (fo->timer_armed && fo->timer_next_ns > now)
                            ? (fo->timer_next_ns - now) : 0;
    }
    if (out_interval_ns) *out_interval_ns = fo->timer_interval_ns;

    /* Linux：settime 重置到期计数（未读的旧到期被丢弃）。 */
    fo->timer_expirations = 0;
    fo->timer_interval_ns = interval_ns;
    if (value_ns == 0) {
        /* it_value = 0 解除武装，间隔保留（允许只改间隔）。 */
        fo->timer_armed = false;
        fo->timer_next_ns = 0;
    } else {
        const uint64_t now = timerfd_now_ns(fo->timer_clock);
        if ((flags & WENKERNEL_TFD_TIMER_ABSTIME) != 0) {
            fo->timer_next_ns = value_ns;
        } else if (now + value_ns < now) {
            fo->timer_next_ns = ~0ULL; /* 溢出：等价于「很久以后」 */
        } else {
            fo->timer_next_ns = now + value_ns;
        }
        fo->timer_armed = true;
    }
    sched::wait_queue_wake_all(&fo->event_read_waiters);
    wenkernel_poll_signal();
    if (was_enabled) irq_on();
    return 0;
}

int vfs_timerfd_gettime(int fd, uint64_t* value_ns, uint64_t* interval_ns) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_TIMERFD) return -WENKERNEL_EINVAL;
    const bool was_enabled = irq_enabled();
    irq_off();
    timerfd_advance(fo);
    const uint64_t now = timerfd_now_ns(fo->timer_clock);
    if (value_ns) {
        *value_ns = (fo->timer_armed && fo->timer_next_ns > now)
                        ? (fo->timer_next_ns - now) : 0;
    }
    if (interval_ns) *interval_ns = fo->timer_interval_ns;
    if (was_enabled) irq_on();
    return 0;
}

int vfs_signalfd_create(uint64_t mask, int flags, int* out_fd) {
    if (!out_fd) return -WENKERNEL_EINVAL;
    if ((flags & ~(WENKERNEL_SFD_NONBLOCK | WENKERNEL_SFD_CLOEXEC)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    FileObj* fo = fileobj_alloc(KIND_SIGNALFD);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->sigfd_mask = mask;
    fo->flags = WENKERNEL_O_RDWR |
                ((flags & WENKERNEL_SFD_NONBLOCK) ? WENKERNEL_O_NONBLOCK : 0);
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    *out_fd = fd;
    return 0;
}

int vfs_signalfd_set_mask(int fd, uint64_t mask) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_SIGNALFD) return -WENKERNEL_EINVAL;
    const bool was_enabled = irq_enabled();
    irq_off();
    fo->sigfd_mask = mask;
    sched::wait_queue_wake_all(&fo->event_read_waiters);
    wenkernel_poll_signal();
    if (was_enabled) irq_on();
    return 0;
}

/* 可读集合：只含被阻塞的信号（Linux 语义——未阻塞的信号正常递送，
 * 不会从 signalfd 取走）。调用方持 irq_off。 */
uint64_t signalfd_readable_locked(FileObj* fo) {
    sched::Task* t = sched::current();
    if (!t) return 0;
    return t->sig_pending & fo->sigfd_mask & t->sig_blocked;
}

/* ---- M15：inotify(2) 的 fd 面（实例与 watch 由 inotify.cpp 维护） ---- */

int vfs_inotify_create(int flags, int* out_fd) {
    if (out_fd == nullptr) return -WENKERNEL_EINVAL;
    /* flags 只认 IN_NONBLOCK/IN_CLOEXEC；其余位与 eventfd 同样直接拒绝。 */
    if ((flags & ~(WENKERNEL_IN_NONBLOCK | WENKERNEL_IN_CLOEXEC)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    FileObj* fo = fileobj_alloc(KIND_INOTIFY);
    if (!fo) return -WENKERNEL_EMFILE;
    int slot = -1;
    int rc = inotify_inst_create(flags, &slot);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    fo->inotify_slot = slot;
    fo->flags = flags;
    int fd = -1;
    rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    fd = rc;
    *out_fd = fd;
    return 0;
}

int vfs_inotify_add_watch(int fd, const char* path, uint32_t mask, int* out_wd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_INOTIFY) return -WENKERNEL_EINVAL;
    if (path == nullptr) return -WENKERNEL_EFAULT;
    char abs[256];
    int rc = wenkernel_vfs_normalize(path, abs, sizeof(abs));
    if (rc < 0) return rc;
    return inotify_inst_add_watch(fo->inotify_slot, abs, mask, out_wd);
}

int vfs_inotify_rm_watch(int fd, int wd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_INOTIFY) return -WENKERNEL_EINVAL;
    return inotify_inst_rm_watch(fo->inotify_slot, wd);
}

/* ---- M15 第十三批：name_to_handle_at(303)/open_by_handle_at(304) ----
 * file handle 是本内核自定义的 16 字节不透明串：magic(4) + 挂载表序号(4) +
 * inode 号(8)，全小端；序号 0xFFFFFFFF 表示根超级块。它不是 Linux 那种可跨
 * 重启、可跨机器传递的稳定 handle，只在同一份挂载表内自洽（文档记偏差）。
 * mount_id 也用挂载表序号。 */

constexpr uint32_t kHandleMagic = 0x484E4557u; /* 小端 'W','E','N','H' */
constexpr int kHandleBytes = 16;
constexpr int kHandleType = 1;
constexpr uint32_t kHandleRootIndex = 0xFFFFFFFFu;

void put_handle_bytes(unsigned char* out, uint32_t index, uint64_t ino) {
    /* 布局必须是 magic(4) + 序号(4) + ino(8)（见上面的注释与 kHandleBytes=16）：
     * 解码侧 vfs_open_by_handle_at 第一件事就校验 get_handle_u32(handle) ==
     * kHandleMagic，随后在 handle+4 / handle+8 取序号与 ino。早期实现只写了
     * 12 字节（序号 + ino），生成出来的 handle 一律被 open_by_handle_at 以
     * -EINVAL 拒掉，name_to_handle_at 因此在语义上毫无用处。 */
    for (int i = 0; i < 4; i++) {
        out[i] = (unsigned char)((kHandleMagic >> (8 * i)) & 0xFFu);
    }
    for (int i = 0; i < 4; i++) {
        out[4 + i] = (unsigned char)((index >> (8 * i)) & 0xFFu);
    }
    for (int i = 0; i < 8; i++) {
        out[8 + i] = (unsigned char)((ino >> (8 * i)) & 0xFFu);
    }
}

uint32_t get_handle_u32(const unsigned char* p) {
    uint32_t v = 0;
    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

uint64_t get_handle_u64(const unsigned char* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* M36：挂载 ID（statx 的 STATX_MNT_ID 与 name_to_handle_at 的 mount_id 共用）。
 * 根超级块固定 1，挂载表槽位 i 用 i+2，恒为正数——systemd 的
 * fds_are_same_mount() 断言 mntid >= 0；旧实现把根句柄哨兵序号
 * 0xFFFFFFFF 当 mount_id 回填，截断成 int 后是 -1，直接触发断言 abort。 */
int sb_mount_id(wenkernel_vfs_superblock* sb) {
    if (sb == nullptr || sb == root_sb()) return 1;
    Mount* m = mounts();
    for (int i = 0; i < MAX_MOUNTS; i++) {
        if (m[i].used && !m[i].detached && m[i].child == sb) return i + 2;
    }
    return 1;
}

/* M36：按路径查挂载 ID。叠挂/绑定挂载必须在挂载表里有各自的身份，
 * 否则 systemd 的 fds_are_same_mount()/cgroup ID 会把不同挂载混为一谈。 */
static int mount_id_for_abs(const char* abs) {
    if (!abs || !abs[0] || str_eq(abs, "/")) return 1;
    const int idx = enclosing_mount_idx(abs);
    return idx >= 0 ? idx + 2 : 1;
}

/* 把路径（含 /proc/self/fd/N 形式）规范化成挂载表用的绝对值。 */
static int mount_abs_of_path(const char* path, char* out, uint64_t cap) {
    if (!path || !out) return -WENKERNEL_EINVAL;
    int rc = vfs_normalize(path, out, cap);
    if (rc != 0) return rc;
    const int self_fd = parse_self_fd_path(out);
    if (self_fd >= 0) {
        char real[VFS_PATH_MAX];
        if (resolve_proc_fd_path(out, real, sizeof(real))) {
            rc = vfs_normalize(real, out, cap);
            if (rc != 0) return rc;
        }
    }
    return 0;
}

int vfs_name_to_handle_at(const char* path, unsigned char* out,
                          int* handle_bytes, int* mount_id) {
    if (path == nullptr || out == nullptr || handle_bytes == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (!security::current_has_cap(security::CAP_DAC_READ_SEARCH)) {
        return -WENKERNEL_EPERM;
    }
    /* A handle has no path for Landlock's path-based policy to evaluate. */
    if (security::landlock_current_restricted()) {
        return -WENKERNEL_EACCES;
    }
    Inode in{};
    int rc = vfs_resolve(path, &in);
    if (rc < 0) return rc;
    uint32_t index = kHandleRootIndex;
    if (in.sb != root_sb()) {
        index = kHandleRootIndex;
        bool found = false;
        Mount* m = mounts();
        for (int i = 0; i < MAX_MOUNTS; i++) {
            if (m[i].used && m[i].child == in.sb) {
                index = (uint32_t)i;
                found = true;
                break;
            }
        }
        if (!found) {
            /* 匿名超级块（未挂到名字空间的设备）没有可表达的身份。 */
            return -WENKERNEL_EOPNOTSUPP;
        }
    }
    /* systemd 的 cgroup ID 取法：name_to_handle_at(fd, "", &h, &mount_id,
     * AT_EMPTY_PATH) 且 handle_bytes=0，把 EOVERFLOW 当成功并直接用
     * mount_id（与 inode 拼成 cgroup ID）。因此 mount_id 必须在缓冲不足
     * 返回 EOVERFLOW 之前就回填——旧实现只在成功路径写，systemd 拿到
     * 未初始化的 0 就报 "Failed to get cgroup ID ... Value too large"。 */
    if (mount_id != nullptr) {
        char abs[VFS_PATH_MAX];
        if (mount_abs_of_path(path, abs, sizeof(abs)) == 0)
            *mount_id = mount_id_for_abs(abs);
        else
            *mount_id = sb_mount_id(in.sb);
    }
    /* M36：cgroup2 的 kernfs 句柄是 8 字节 cgroup ID。systemd 的
     * cg_path_get_cgroupid 以 handle_bytes=8 调用并直接把 f_handle 当 u64 读；
     * 统一按 16 字节自定义句柄回 EOVERFLOW 会让 systemd 每个单元都报
     * "Failed to get cgroup ID ... Value too large"。 */
    if (in.sb != nullptr && in.sb->magic == 0x63677270ULL) {
        if (*handle_bytes < 8) {
            *handle_bytes = 8;
            return -WENKERNEL_EOVERFLOW;
        }
        for (int k = 0; k < 8; k++) {
            out[k] = static_cast<unsigned char>(in.ino >> (8 * k));
        }
        *handle_bytes = 8;
        return 0;
    }
    /* 缓冲不足时 Linux 返回 EOVERFLOW 并回填所需字节数。 */
    if (*handle_bytes < kHandleBytes) {
        *handle_bytes = kHandleBytes;
        return -WENKERNEL_EOVERFLOW;
    }
    put_handle_bytes(out, index, in.ino);
    *handle_bytes = kHandleBytes;
    return 0;
}

int vfs_open_by_handle_at(const unsigned char* handle, int handle_len,
                          int flags, int* out_fd) {
    if (out_fd == nullptr || handle == nullptr || handle_len < kHandleBytes) {
        return -WENKERNEL_EINVAL;
    }
    if (get_handle_u32(handle) != kHandleMagic) {
        return -WENKERNEL_EINVAL;
    }
    /* Linux 对 open_by_handle_at 与 name_to_handle_at 都要求 CAP_DAC_READ_SEARCH；
     * 只做前者不做后者会让「无权限的进程只要拿到句柄字节就能绕过权限」变成可能。 */
    if (!security::current_has_cap(security::CAP_DAC_READ_SEARCH)) {
        return -WENKERNEL_EPERM;
    }
    /* open_by_handle_at 不支持创建/截断类语义（Linux 同样拒绝）。 */
    if ((flags & (WENKERNEL_O_CREAT | WENKERNEL_O_TRUNC | WENKERNEL_O_TMPFILE)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    const uint32_t index = get_handle_u32(handle + 4);
    const uint64_t ino = get_handle_u64(handle + 8);
    wenkernel_vfs_superblock* sb = nullptr;
    if (index == kHandleRootIndex) {
        sb = root_sb();
    } else if (index < (uint32_t)MAX_MOUNTS && mounts()[index].used) {
        sb = mounts()[index].child;
    }
    if (sb == nullptr || sb->ops == nullptr || sb->ops->getattr == nullptr) {
        return -WENKERNEL_ENOENT;
    }
    struct wenkernel_vfs_attr at;
    int rc = sb->ops->getattr(sb, ino, &at);
    if (rc < 0) return -WENKERNEL_ENOENT;
    Inode in{};
    in.sb = sb;
    in.ino = ino;
    in.type = at.type;
    if ((flags & WENKERNEL_O_PATH) == 0) {
        const uint32_t acc = flags & 3u;
        rc = vfs_permission(in, acc != 1u, acc != 0u, false);
        if (rc != 0) return rc;
    }
    FileObj* fo = fileobj_alloc(KIND_FILE);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->inode.sb = sb;
    fo->inode.ino = ino;
    fo->inode.type = at.type;
    fo->offset = 0;
    fo->flags = flags;
    rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    *out_fd = rc;
    return 0;
}

/* M15 第十三批自测：对 / 取句柄再按句柄打开，读回句柄字节确认幂等。 */
#if WENKERNEL_SELFTEST
bool vfs_handle_selftest() {
    unsigned char h[16];
    int cap = (int)sizeof(h);
    int mount_id = -1;
    int step = 1;
    bool ok = false;
    int fd = -1;
    /* 每步编号 + 失败日志：name_to_handle_at 要 CAP_DAC_READ_SEARCH，
     * 启动上下文能力不对时整段只会静默返 FAIL。 */
    do {
        const int rc = vfs_name_to_handle_at("/", h, &cap, &mount_id);
        if (rc != 0) {
            KERR("handle", "selftest: name_to_handle_at -> %d", rc);
            break;
        }
        step = 2;
        if (cap != (int)sizeof(h)) break;
        /* 头 4 字节必须是 magic，否则句柄格式没写对。 */
        step = 3;
        if (get_handle_u32(h) != kHandleMagic) break;
        step = 4;
        const int orc = vfs_open_by_handle_at(h, (int)sizeof(h), WENKERNEL_O_RDONLY, &fd);
        if (orc != 0) {
            KERR("handle", "selftest: open_by_handle_at -> %d", orc);
            break;
        }
        if (fd < 0) break;
        /* 同一个 inode 走两条路必须一致：句柄里的 ino 与 stat("/") 的 ino 相同。 */
        step = 5;
        struct wenkernel_vfs_attr at;
        const bool stat_ok = (wenkernel_vfs_stat("/", &at) == 0);
        const uint64_t hino = get_handle_u64(h + 8);
        if (!stat_ok) break;
        step = 6;
        if (hino != at.ino) break;
        /* 缓冲不足必须回填所需字节数并返 EOVERFLOW。 */
        step = 7;
        int small = 4;
        unsigned char tiny[16];
        if (vfs_name_to_handle_at("/", tiny, &small, &mount_id) != -WENKERNEL_EOVERFLOW) break;
        step = 8;
        if (small != (int)sizeof(h)) break;
        ok = true;
    } while (false);
    if (fd >= 0) {
        vfs_close(fd);
    }
    if (!ok) {
        KERR("handle", "selftest failed at step %d (cap=%d)", step, cap);
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

/* ---- M15 第十四批：新 mount API 的 fd 面 ----
 * fs_context 与分离挂载句柄都以 fd 形式暴露给用户态；状态本身在
 * kernel/fs/fscontext.cpp，这里只做 fd ↔ 槽号的转接与生命周期。
 * 超级块由 Rust 侧按 fstype 造好再传进来（procfs/sysfs/cgroup/ext2/fat 的
 * sb 工厂都在 Rust），C++ 不复制那套逻辑。 */

int vfs_fsopen(const char* fstype, uint32_t flags, int* out_fd) {
    if (fstype == nullptr || out_fd == nullptr) return -WENKERNEL_EINVAL;
    FileObj* fo = fileobj_alloc(KIND_FSCONTEXT);
    if (!fo) return -WENKERNEL_EMFILE;
    int slot = -1;
    int rc = fsctx_create(fstype, flags, &slot);
    if (rc < 0) {
        klog_printf(KLOG_WARN, "vfs", "fsopen failed type=%s rc=%d", fstype, rc);
        fileobj_put(fo);
        return rc;
    }
    fo->fsctx_slot = slot;
    fo->flags = 0;
    rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    *out_fd = rc;
    return 0;
}

int vfs_fsconfig(int fd, int cmd, const char* key, const char* value) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_FSCONTEXT) return -WENKERNEL_EINVAL;
    const int rc = fsctx_set(fo->fsctx_slot, cmd, key, value);
    if (rc < 0) {
        klog_printf(KLOG_WARN, "vfs", "fsconfig failed fd=%d cmd=%d rc=%d kind=%d slot=%d",
                    fd, cmd, rc, (int)fo->kind, fo->fsctx_slot);
    }
    return rc;
}

/* what：0=type、1=source、2=opts、3=已 CMD_CREATE。 */
int vfs_fsctx_get(int fd, int what, char* out, int cap) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) {
        klog_printf(KLOG_WARN, "vfs", "fsctx_get EBADF fd=%d what=%d", fd, what);
        return -WENKERNEL_EBADF;
    }
    if (fo->kind != KIND_FSCONTEXT) {
        klog_printf(KLOG_WARN, "vfs", "fsctx_get EINVAL fd=%d what=%d kind=%d",
                    fd, what, (int)fo->kind);
        return -WENKERNEL_EINVAL;
    }
    switch (what) {
        case 0: return fsctx_type(fo->fsctx_slot, out, cap);
        case 1: return fsctx_source(fo->fsctx_slot, out, cap);
        case 2: return fsctx_opts(fo->fsctx_slot, out, cap);
        case 3: return fsctx_created(fo->fsctx_slot) ? 1 : 0;
        default: return -WENKERNEL_EINVAL;
    }
}

/* fsmount：sb 由调用方（Rust）造好；这里校验上下文已 CMD_CREATE 并建句柄 fd。 */
int vfs_fsmount(int ctx_fd, void* sb, uint32_t attr_set, int* out_fd) {
    if (sb == nullptr || out_fd == nullptr) return -WENKERNEL_EINVAL;
    FileObj* ctx = (FileObj*)fd_get(ctx_fd);
    if (!ctx) {
        klog_printf(KLOG_WARN, "vfs", "fsmount EBADF ctx_fd=%d", ctx_fd);
        return -WENKERNEL_EBADF;
    }
    if (ctx->kind != KIND_FSCONTEXT) {
        klog_printf(KLOG_WARN, "vfs", "fsmount EINVAL ctx_fd=%d kind=%d", ctx_fd, (int)ctx->kind);
        return -WENKERNEL_EINVAL;
    }
    /* Linux 要求先 FSCONFIG_CMD_CREATE 才能 fsmount。 */
    if (!fsctx_created(ctx->fsctx_slot)) {
        klog_printf(KLOG_WARN, "vfs", "fsmount EINVAL not-created ctx_fd=%d slot=%d",
                    ctx_fd, ctx->fsctx_slot);
        return -WENKERNEL_EINVAL;
    }
    FileObj* fo = fileobj_alloc(KIND_MOUNTFD);
    if (!fo) return -WENKERNEL_EMFILE;
    int slot = -1;
    int rc = mountfd_alloc(static_cast<wenkernel_vfs_superblock*>(sb), attr_set, &slot);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    fo->mountfd_slot = slot;
    fo->flags = 0;
    rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    *out_fd = rc;
    return 0;
}

int vfs_move_mount(int mfd, const char* target) {
    FileObj* fo = (FileObj*)fd_get(mfd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_MOUNTFD) return -WENKERNEL_EINVAL;
    return mountfd_attach(fo->mountfd_slot, target);
}

int vfs_open_tree_fd(const char* path, int clone, int* out_fd) {
    if (path == nullptr || out_fd == nullptr) return -WENKERNEL_EINVAL;
    FileObj* fo = fileobj_alloc(KIND_MOUNTFD);
    if (!fo) return -WENKERNEL_EMFILE;
    int slot = -1;
    int rc = mountfd_probe(path, clone, &slot);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    fo->mountfd_slot = slot;
    fo->flags = 0;
    rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    *out_fd = rc;
    return 0;
}

/* mount_setattr：本内核没有 per-mount 的 MOUNT_ATTR_* 属性表，attr_set/attr_clr
 * 仍然只受理全零（真 no-op）；M30 起 propagation 字段真落地——把挂载点改成
 * shared/slave/private/unbindable，走的是与 mount(2) 同一条 vfs_set_propagation，
 * AT_RECURSIVE 时递归改整棵子树（systemd 给容器设 MS_SLAVE 走的就是这一条）。 */
int vfs_mount_setattr(int mfd, uint32_t attr_set, uint32_t attr_clr,
                      uint32_t propagation, bool recursive) {
    FileObj* fo = (FileObj*)fd_get(mfd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_MOUNTFD) return -WENKERNEL_EINVAL;
    if (attr_set != 0 || attr_clr != 0) {
        return -WENKERNEL_EOPNOTSUPP;
    }
    if (propagation == 0) return 0;
    uint32_t prop = 0;
    switch (propagation) {
    case 0x100000u: prop = WENKERNEL_PROP_SHARED; break;     /* MS_SHARED */
    case 0x080000u: prop = WENKERNEL_PROP_SLAVE; break;      /* MS_SLAVE */
    case 0x040000u: prop = WENKERNEL_PROP_PRIVATE; break;    /* MS_PRIVATE */
    case 0x020000u: prop = WENKERNEL_PROP_UNBINDABLE; break; /* MS_UNBINDABLE */
    default: return -WENKERNEL_EINVAL;
    }
    char mpath[kMntPathMax];
    int rc = mountfd_path(fo->mountfd_slot, mpath, (int)sizeof(mpath));
    if (rc < 0) return rc;
    if (mpath[0] != '/') return -WENKERNEL_EINVAL; /* 还没挂上去，没有可改的挂载点 */
    return vfs_set_propagation(mpath, prop, recursive);
}

/* ---- M15 第十二批：fanotify(2) 的 fd 面（实例与标记由 fanotify.cpp 维护）。
 * fanotify 的 init flags 与 VFS 的 open flags 同号位但含义不同：FAN_NONBLOCK
 * 是 0x2，VFS 的 O_NONBLOCK 是 0x800，所以这里换算一次，让 vfs_read/poll
 * 的非阻塞判断与其它事件 fd 共用同一套逻辑。 */

/* ---- M15 batch 15: io_uring(2) fd face (ring state in iouring.cpp).
 * There is no async execution context in this kernel: enter runs the SQEs
 * synchronously in the calling syscall context and posts CQEs, so the
 * observable semantics are "submit is complete". ---- */

int vfs_iouring_create(unsigned entries, unsigned char* params, int* out_fd) {
    if (params == nullptr || out_fd == nullptr) return -WENKERNEL_EINVAL;
    FileObj* fo = fileobj_alloc(KIND_IOURING);
    if (!fo) return -WENKERNEL_EMFILE;
    int slot = -1;
    int rc = iouring_create(entries, params, &slot);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    fo->iouring_slot = slot;
    rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    *out_fd = rc;
    return 0;
}

int vfs_iouring_enter(long fd, unsigned to_submit, unsigned min_complete,
                      unsigned flags) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_IOURING) return -WENKERNEL_EINVAL;
    return iouring_enter(fo->iouring_slot, to_submit, min_complete, flags);
}

int vfs_iouring_register(long fd, unsigned opcode, const void* arg, unsigned nr) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_IOURING) return -WENKERNEL_EINVAL;
    return iouring_register(fo->iouring_slot, opcode, arg, nr);
}

int vfs_iouring_mmap_resolve(long fd, uint64_t offset, uint64_t size,
                             uint64_t* out_pages,
                             unsigned long long max_pages) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    /* Not a ring fd: this is an ordinary file mapping, fall through. */
    if (fo->kind != KIND_IOURING) return 0;
    const int rc = iouring_mmap_resolve(fo->iouring_slot, offset, size,
                                        out_pages, max_pages);
    if (rc == 1) iouring_mark_mapped(fo->iouring_slot, 1);
    return rc;
}

int vfs_fanotify_create(int flags, int event_f_flags, int* out_fd) {
    if (out_fd == nullptr) return -WENKERNEL_EINVAL;
    FileObj* fo = fileobj_alloc(KIND_FANOTIFY);
    if (!fo) return -WENKERNEL_EMFILE;
    int slot = -1;
    int rc = fanotify_inst_create(static_cast<uint32_t>(flags), event_f_flags,
                                  &slot);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    fo->fanotify_slot = slot;
    fo->flags = (flags & kFanNonblock) ? WENKERNEL_O_NONBLOCK : 0;
    rc = fd_alloc(current_fds(), fo);
    if (rc < 0) {
        fileobj_put(fo);
        return rc;
    }
    *out_fd = rc;
    return 0;
}

int vfs_fanotify_mark(int fd, uint32_t flags, uint64_t mask, const char* path,
                      int* out_wd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_FANOTIFY) return -WENKERNEL_EINVAL;
    if (path == nullptr) return -WENKERNEL_EFAULT;
    char abs[256];
    int rc = wenkernel_vfs_normalize(path, abs, sizeof(abs));
    if (rc < 0) return rc;
    return fanotify_inst_mark(fo->fanotify_slot, flags, mask, abs, out_wd);
}

/* ---- M15 第六批：POSIX 消息队列（mq_open 族 240-245）----
 * 队列本身由 kernel/ipc/mqueue.cpp 记账，这里只做 fd 包装：一个 KIND_MQUEUE
 * 的 FileObj 持有一个队列槽号，close 时把引用计数还回去（最后一个引用且已
 * mq_unlink 的队列在那里被真正释放）。 */

int vfs_mqueue_open(const char* name, long long oflag, const void* attr,
                    long long attr_len, int* out_fd) {
    if (out_fd == nullptr) return -WENKERNEL_EINVAL;
    int slot = -1;
    const int rc = ipc::mqueue_open(name, oflag, attr, attr_len, &slot);
    if (rc < 0) return rc;
    FileObj* fo = fileobj_alloc(KIND_MQUEUE);
    if (!fo) {
        ipc::mqueue_close(slot);
        return -WENKERNEL_EMFILE;
    }
    fo->mq_slot = slot;
    fo->flags = (int)(oflag & (WENKERNEL_IN_NONBLOCK | WENKERNEL_IN_CLOEXEC));
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    *out_fd = fd;
    return 0;
}

long long vfs_mqueue_send(long fd, const void* data, unsigned long long len,
                          unsigned long long prio) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_MQUEUE) return -WENKERNEL_EINVAL;
    return ipc::mqueue_send(fo->mq_slot, data, len, prio);
}

long long vfs_mqueue_receive(long fd, void* out, unsigned long long cap,
                             unsigned long long* out_len,
                             unsigned long long* out_prio) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_MQUEUE) return -WENKERNEL_EINVAL;
    return ipc::mqueue_receive(fo->mq_slot, out, cap, out_len, out_prio);
}

int vfs_mqueue_getattr(long fd, void* out, long long out_len) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_MQUEUE) return -WENKERNEL_EINVAL;
    return ipc::mqueue_getattr(fo->mq_slot, out, out_len);
}

int vfs_mqueue_setattr(long fd, const void* attr, long long attr_len) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_MQUEUE) return -WENKERNEL_EINVAL;
    return ipc::mqueue_setattr(fo->mq_slot, attr, attr_len);
}

int vfs_mqueue_notify(long fd, long long notify, long long signo) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_MQUEUE) return -WENKERNEL_EINVAL;
    return ipc::mqueue_notify(fo->mq_slot, notify, signo);
}

/* ---- M15 第四批：pidfd(2) ----
 * pidfd 本身不持有目标任务的引用（内核没有 task 引用计数），只记全局 pid；
 * 因此它只提供三件事：等目标退出（poll 报 POLLIN）、转发信号、取目标 fd。 */

int vfs_pidfd_open(long pid, int flags, int* out_fd) {
    if (out_fd == nullptr) return -WENKERNEL_EINVAL;
    if (pid <= 0) return -WENKERNEL_EINVAL;
    /* flags 只认 PIDFD_NONBLOCK；其它位按 Linux 返 -EINVAL。 */
    if ((flags & ~WENKERNEL_PIDFD_NONBLOCK) != 0) return -WENKERNEL_EINVAL;
    if (sched::task_find_pid((uint64_t)pid) == nullptr) return -WENKERNEL_ESRCH;
    FileObj* fo = fileobj_alloc(KIND_PIDFD);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->pidfd_pid = pid;
    fo->flags = flags;
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    *out_fd = fd;
    return 0;
}

long vfs_pidfd_pid(long fd, long* out_pid) {
    FileObj* fo = (FileObj*)fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_PIDFD) return -WENKERNEL_EINVAL;
    if (out_pid == nullptr) return -WENKERNEL_EINVAL;
    *out_pid = fo->pidfd_pid;
    return 0;
}

/* pidfd_getfd：把目标进程 target_fd 指向的描述复制进当前进程（Linux 语义是
 * 一次 ptrace 级别的访问，这里按 CAP_SYS_PTRACE 简化校验）。 */
long vfs_pidfd_getfd(long pidfd, long target_fd) {
    FileObj* pfo = (FileObj*)fd_get((int)pidfd);
    if (!pfo) return -WENKERNEL_EBADF;
    if (pfo->kind != KIND_PIDFD) return -WENKERNEL_EINVAL;
    if (target_fd < 0 || target_fd >= FDS_MAX) return -WENKERNEL_EBADF;
    if (!wenkernel::security::current_has_cap(wenkernel::security::CAP_SYS_PTRACE)) {
        return -WENKERNEL_EPERM;
    }
    sched::Task* t = sched::task_find_pid((uint64_t)pfo->pidfd_pid);
    if (!t || t->fdtab == nullptr) return -WENKERNEL_ESRCH;
    FileObj* fo = (FileObj*)t->fdtab->fds[target_fd];
    if (!fo) return -WENKERNEL_EBADF;
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) return -WENKERNEL_EMFILE;
    fo->refs++;
    wenkernel::wrc::account::fd_allocated();
    return (long)fd;
}

/* 128 字节 signalfd_siginfo（uapi/linux/signalfd.h）：
 * signo@0 errno@4 code@8 pid@12 uid@16 fd@20 tid@24 band@28 overrun@32
 * trapno@36 status@40 int@44 ptr@48 utime@56 stime@64 addr@72 addr_lsb@80
 * pad2@82 syscall@84 call_addr@88 arch@96，其余补零。
 * 记录 si_code/si_pid/si_uid，其余字段留 0（偏差见 m10_compat）。 */
void fill_signalfd_siginfo(unsigned char* out, int sig, uint32_t code,
                           uint32_t pid, uint32_t uid) {
    for (int i = 0; i < 128; i++) out[i] = 0;
    const uint32_t signo = static_cast<uint32_t>(sig);
    const uint32_t zero = 0;
    mem_cpy(out + 0, &signo, 4);
    mem_cpy(out + 4, &zero, 4);
    mem_cpy(out + 8, &code, 4);
    mem_cpy(out + 12, &pid, 4);
    mem_cpy(out + 16, &uid, 4);
}

int vfs_getfl(int fd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    return (int)fo->flags;
}
int vfs_setfl(int fd, uint32_t flags) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    fo->flags = (fo->flags & WENKERNEL_O_ACCMODE) |
                (flags & ~static_cast<uint32_t>(WENKERNEL_O_ACCMODE));
    return 0;
}

/* Linux poll 位（子集）：POLLIN=1, POLLOUT=4, POLLERR=8, POLLHUP=0x10。 */
constexpr unsigned POLLIN  = 0x01;
constexpr unsigned POLLOUT = 0x04;
constexpr unsigned POLLERR = 0x08;
constexpr unsigned POLLHUP = 0x10;

/* 就绪查询：socket 由网络层负责（返回 -WENKERNEL_ENOTSOCK），其余对象在此判断。
 * 普通文件总是可读可写；控制台走行规程 ready 环；管道按缓冲/对端引用计数。 */
int vfs_poll(int fd, uint32_t events) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind == KIND_SOCKET) return -WENKERNEL_ENOTSOCK;
    /* 嵌套 epoll 的就绪状态由 Rust 侧按内层事件（含 EPOLLET 边沿）递归判定，
     * 不能落入普通文件「恒可读可写」的默认分支。 */
    if (fo->kind == KIND_EPOLL) return 0;
    if (fo->kind == KIND_CONSOLE) {
        return (int)wenkernel_tty_poll_events((unsigned long)events);
    }
    /* M22：pty 两侧的 poll。C++ 层按「有无数据 / 对端是否关闭」报
     * POLLIN/POLLOUT/POLLHUP，这里只做事件位裁剪。 */
    if (fo->kind == KIND_PTY_MASTER || fo->kind == KIND_PTY_SLAVE) {
        const long r = (fo->kind == KIND_PTY_MASTER)
                           ? wenkernel_pty_master_poll(fo->pty_slot, (unsigned long)events)
                           : wenkernel_pty_slave_poll(fo->pty_slot, (unsigned long)events);
        if (r < 0) return (int)r;
        return (int)((unsigned long)r & (events | POLLERR | POLLHUP));
    }
    if (fo->kind == KIND_EVENTFD) {
        unsigned revents = 0;
        irq_off();
        if (fo->event_count > 0) revents |= POLLIN;
        if (fo->event_count < ~0ULL - 1ULL) revents |= POLLOUT;
        irq_on();
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }

    if (fo->kind == KIND_TIMERFD) {
        unsigned revents = 0;
        irq_off();
        timerfd_advance(fo);
        if (fo->timer_expirations > 0) revents |= POLLIN;
        irq_on();
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }
    /* M15：inotify 恒可读（队列空时 read 会阻塞或返 -EAGAIN），与 Linux 一致。 */
    if (fo->kind == KIND_INOTIFY) {
        unsigned revents = 0;
        if (inotify_inst_readable(fo->inotify_slot)) revents |= POLLIN;
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }
    /* M15 第十二批：fanotify 有事件（或溢出）时才可读。 */
    if (fo->kind == KIND_FANOTIFY) {
        unsigned revents = 0;
        if (fanotify_inst_readable(fo->fanotify_slot)) revents |= POLLIN;
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }
    /* M15 第四批：pidfd 在目标退出（Dead）后即可读；task_find_pid 已跳过
     * Dead 任务，无需等父进程 wait 回收。 */
    if (fo->kind == KIND_PIDFD) {
        unsigned revents = 0;
        if (sched::task_find_pid((uint64_t)fo->pidfd_pid) == nullptr) {
            revents |= POLLIN;
        }
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }
    /* M15 batch 15: io_uring is readable while unconsumed CQEs remain. */
    if (fo->kind == KIND_IOURING) {
        unsigned revents = 0;
        if (iouring_readable(fo->iouring_slot)) revents |= POLLIN;
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }
    if (fo->kind == KIND_SIGNALFD) {
        unsigned revents = 0;
        irq_off();
        if (signalfd_readable_locked(fo) != 0) revents |= POLLIN;
        irq_on();
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }
    /* M18：消息环非空即可读。 */
    if (fo->kind == KIND_USERFAULTFD) {
        unsigned revents = 0;
        if (wenkernel::mm::userfaultfd_readable(fo->uffd_slot)) revents |= POLLIN;
        revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
        return (int)revents;
    }

    /* M11.7：devfs 后端（evdev 等）自行判定就绪；普通 devfs 字符设备
     * 仍由 devfs 的 op 返可读可写。 */
    if (fo->kind == KIND_FILE && fo->inode.sb != nullptr &&
        fo->inode.sb->magic == kDevfsMagic) {
        /* M11.8：evdev 就绪与否取决于调用方自己的队列——被别的描述 grab 时
         * 本客户端永远不就绪，不能再看设备级队列长度。 */
        if (fo->evdev >= 0) {
            return (int)wenkernel_evdev_client_poll(fo->evdev, fileobj_token_of(fo),
                                               (unsigned long)events);
        }
        /* M11.2 续：DRM card0 只报事件可读（无写语义）。序号不符 = 槽位
         * 已换主人，报 POLLERR 而不是去轮询别人的队列。 */
        if (fo->drm == 1) {
            if (wenkernel_drm_client_seq(fileobj_token_of(fo)) != fo->drm_seq) {
                return POLLERR;
            }
            return (int)wenkernel_drm_event_poll(fileobj_token_of(fo),
                                            (unsigned long)events);
        }
        /* M11.9：uinput 可写恒真，可读看驱动回灌队列。 */
        if (fo->uinput == 1) {
            return (int)wenkernel_uinput_poll(fileobj_token_of(fo),
                                          (unsigned long)events);
        }
        if (fo->fuse == 1) {
            return (int)wenkernel_fuse_dev_poll(fileobj_token_of(fo),
                                            (unsigned long)events);
        }
        return (int)wenkernel_devfs_poll(fo->inode.ino, (unsigned long)events);
    }

    unsigned revents = 0;
    if (fo->kind == KIND_PIPE_READ || fo->kind == KIND_PIPE_WRITE) {
        Pipe* p = fo->pipe;
        if (!p) return -WENKERNEL_EBADF;
        irq_off();
        if (fo->kind == KIND_PIPE_READ) {
            if (p->count > 0 || p->writers == 0) revents |= POLLIN;
            if (p->writers == 0 && p->count == 0) revents |= POLLHUP;
        } else {
            if (p->readers == 0) revents |= POLLERR;
            else if (p->count < (unsigned)PIPE_BUF_SIZE) revents |= POLLOUT;
        }
        irq_on();
    } else {
        revents = events & (POLLIN | POLLOUT);
    }
    revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
    return (int)revents;
}

/* ---- M11.2 续：dma-buf fd（PRIME 导出面）---- */

/* 为一个 DRM GEM 句柄分配 dma-buf fd。dfd 是发起 PRIME 导出的那个 DRM fd，
 * 必须是当前进程里活着的 fd（Linux 的 -EBADF 语义），否则别的进程借一个
 * 伪造 fd 号调 PRIME_HANDLE_TO_FD 就能把 fd 塞进无关进程的表里。
 * fd 表满返回 -WENKERNEL_EMFILE，句柄非法由调用方（drivers/drm）先行校验。 */
extern "C" int wenkernel_vfs_alloc_dmabuf_fd(int dfd, int handle) {
    if (handle <= 0) return -WENKERNEL_EINVAL;
    /* dfd 只用来校验调用方确实持有那个 fd（非 fd → -EBADF）；新 fd 装进
     * current_fds()，它与 dfd 的表是同一张。 */
    if (!fd_get(dfd)) return -WENKERNEL_EBADF;
    FileObj* fo = fileobj_alloc(KIND_DMABUF);
    if (!fo) return -WENKERNEL_EMFILE;
    fo->dmabuf = handle;
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    return fd;
}

/* dma-buf fd → GEM 句柄（-WENKERNEL_EBADF 表示不是 dma-buf fd）。mmap(fd) 与
 * PRIME_FD_TO_HANDLE 都走这里，避免在 DRM 层复制 fd 表。 */
extern "C" int wenkernel_vfs_dmabuf_handle(int fd) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo || fo->kind != KIND_DMABUF || fo->dmabuf < 0) return -WENKERNEL_EBADF;
    return fo->dmabuf;
}

int vfs_stat(const char* path, wenkernel_vfs_attr* out) {
    Inode in;
    int rc = vfs_resolve(path, &in);
    if (rc != 0) return rc;
    return in.sb->ops->getattr(in.sb, in.ino, out);
}

/* lstat 语义：中间段照旧跟随，末段是符号链接时报告链接自身。 */
int vfs_lstat(const char* path, wenkernel_vfs_attr* out) {
    Inode in;
    int rc = vfs_resolve_ex(path, &in, false);
    if (rc != 0) return rc;
    return in.sb->ops->getattr(in.sb, in.ino, out);
}

/* M36：statfs(2) 的 f_type 必须来自真实挂载的超级块。systemd 用
 * statfs("/sys/fs/cgroup").f_type == CGROUP2_SUPER_MAGIC 判断统一层级，
 * 用 PROC/SYSFS/TMPFS magic 判断 API 文件系统是否已经挂好；此前 Rust 侧
 * 恒填 TMPFS_MAGIC，systemd 会把 cgroup2 当成 tmpfs、把 /proc 当成临时
 * 文件系统，进而重复挂载/拒绝启动。 */
int vfs_fs_magic(const char* path, uint64_t* out) {
    if (!out) return -WENKERNEL_EINVAL;
    Inode in;
    const int rc = vfs_resolve(path, &in);
    if (rc != 0) return rc;
    *out = in.sb->magic;
    return 0;
}

int vfs_fd_fs_magic(int fd, uint64_t* out) {
    if (!out) return -WENKERNEL_EINVAL;
    FileObj* fo = static_cast<FileObj*>(fd_get(fd));
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_FILE || !fo->inode.sb) {
        /* pipe/socket/console/eventfd 没有独立超级块；Linux 报 pipefs/sockfs
         * 等专用 magic，这里统一按 tmpfs 报，保持 fstatfs 成功语义。 */
        *out = 0x0102'1994ULL;
        return 0;
    }
    *out = fo->inode.sb->magic;
    return 0;
}

/* M36：statx(STATX_MNT_ID) 用的挂载 ID 查询（与 name_to_handle_at 同源）。 */
int vfs_mnt_id_path(const char* path, uint64_t* out) {
    if (!out) return -WENKERNEL_EINVAL;
    Inode in;
    const int rc = vfs_resolve(path, &in);
    if (rc != 0) return rc;
    char abs[VFS_PATH_MAX];
    if (mount_abs_of_path(path, abs, sizeof(abs)) == 0)
        *out = (uint64_t)mount_id_for_abs(abs);
    else
        *out = (uint64_t)sb_mount_id(in.sb);
    return 0;
}

int vfs_mnt_id_fd(int fd, uint64_t* out) {
    if (!out) return -WENKERNEL_EINVAL;
    FileObj* fo = static_cast<FileObj*>(fd_get(fd));
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind == KIND_FILE && fo->path[0]) {
        char abs[VFS_PATH_MAX];
        if (mount_abs_of_path(fo->path, abs, sizeof(abs)) == 0) {
            *out = (uint64_t)mount_id_for_abs(abs);
            return 0;
        }
    }
    *out = (uint64_t)sb_mount_id(fo->kind == KIND_FILE ? fo->inode.sb : nullptr);
    return 0;
}

/* 读出符号链接目标；不是符号链接返回 -WENKERNEL_EINVAL。
 * 按 Linux 语义不写结尾 0，buf 满时截断（调用方自己保证 bufsz 语义）。 */
long vfs_readlink(const char* path, char* buf, unsigned long bufsz) {
    if (!buf) return -WENKERNEL_EFAULT;
    if (bufsz == 0) return 0;
    Inode in;
    int rc = vfs_resolve_ex(path, &in, false);
    if (rc != 0) return (long)rc;
    if (in.type != WENKERNEL_NODE_SYMLINK) return -WENKERNEL_EINVAL;
    return (long)in.sb->ops->read(in.sb, in.ino, buf, 0, bufsz);
}

/* 创建符号链接。target 原样存储，不解析、不校验存在性，允许悬空。 */
int vfs_symlink(const char* target, const char* linkpath) {
    if (!root_sb() || !target || !linkpath) return -WENKERNEL_EINVAL;
    char dir[256];
    const char* base = split_parent(linkpath, dir, sizeof(dir));
    if (!base[0]) return -WENKERNEL_EINVAL;
    uint64_t tl = (uint64_t)str_len(target);
    if (tl == 0) return -WENKERNEL_EINVAL;
    if (tl >= VFS_SYMLINK_MAX) return -WENKERNEL_ENAMETOOLONG;
    Inode din;
    int rc = vfs_resolve(dir, &din);
    if (rc != 0) return rc;
    if (din.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    uint64_t nino = 0;
    /* M10.21：建符号链接同样查父目录 w+x。M13：加 Landlock 的 MAKE_SYM。 */
    {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            const int lrc = ll_guard(pdir, security::LL_FS_MAKE_SYM);
            if (lrc != 0) return lrc;
        }
    }
    rc = vfs_permission(din, false, true, true);
    if (rc != 0) return rc;
    rc = din.sb->ops->create(din.sb, din.ino, base, WENKERNEL_NODE_SYMLINK, &nino);
    if (rc != 0) return rc;
    /* 后端的 create 只建空节点，目标还要单独写进 data。 */
    int64_t w = din.sb->ops->write(din.sb, nino, target, 0, tl);
    if (w != (int64_t)tl) return -WENKERNEL_EIO;
    return 0;
}

/* M10.2：删除目录项。类型/挂载点校验在 VFS 层统一做，后端只负责摘链。
 * 成功后清空 dentry 缓存：dcache 是开放寻址 + 线性探测，摘掉链中间的槽会
 * 断开后续键的探测链，而 unlink 不是热路径，全清最简单也最安全。
 * 已打开的 fd 不受影响——tmpfs 采用惰性删除，节点数据保留到最后一个引用消失，
 * 这也是 POSIX 的 unlink-while-open 语义。 */
int vfs_unlink(const char* path) {
    if (!root_sb() || !path) return -WENKERNEL_ENOENT;
    char dir[256];
    const char* base = split_parent(path, dir, sizeof(dir));
    if (!base[0]) return -WENKERNEL_EINVAL;

    Inode din;
    int rc = vfs_resolve(dir, &din);
    if (rc != 0) return rc;
    if (din.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    /* M10.21：删除目录项查父目录 w+x。M13：加 Landlock 的 REMOVE_FILE。 */
    {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            const int lrc = ll_guard(pdir, security::LL_FS_REMOVE_FILE);
            if (lrc != 0) return lrc;
        }
    }
    rc = vfs_permission(din, false, true, true);
    if (rc != 0) return rc;

    /* 直接问后端而不是走 dcache：删除必须基于当前真实状态。 */
    uint64_t cino = 0;
    uint32_t ctype = WENKERNEL_NODE_NONE;
    rc = din.sb->ops->lookup(din.sb, din.ino, base, &cino, &ctype);
    if (rc != 0) return rc;
    if (ctype == WENKERNEL_NODE_DIR) return -WENKERNEL_EISDIR;

    /* M13：sticky 位约束（/tmp 语义）。 */
    {
        struct wenkernel_vfs_attr victim = {};
        bool have = false;
        if (din.sb->ops->getattr && din.sb->ops->getattr(din.sb, cino, &victim) == 0) {
            have = true;
        }
        const int src = sticky_check(din, victim, have);
        if (src != 0) return src;
    }

    wenkernel_vfs_superblock* mounted = nullptr;
    if (find_mount(din.sb, cino, &mounted)) return -WENKERNEL_EBUSY;
    if (!din.sb->ops->unlink) return -WENKERNEL_ENOSYS;

    rc = din.sb->ops->unlink(din.sb, din.ino, base);
    if (rc == 0) {
        /* 后端已把 inode 挂为孤儿；没有打开引用就立即回收（保持普通删除
         * 的即时释放语义），有引用则等最后一次 fileobj_put。 */
        if (!inode_still_open(din.sb, cino)) {
            (void)wenkernel_ext2_reclaim_orphan(din.sb, cino);
        }
        dcache_clear();
    }
    /* M15：删除成功后投 IN_DELETE_SELF（被删 inode）与父目录 IN_DELETE。 */
    if (rc == 0) {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            inotify_notify_ino(din.sb, cino, kInDeleteSelf, nullptr, 0);
            inotify_notify_path(pdir, 0, kInDelete, base, 0);
        }
    }
    return rc;
}

/* rmdir：只删空目录。非目录返回 -WENKERNEL_ENOTDIR（含符号链接），非空返回
 * -WENKERNEL_ENOTEMPTY，挂载点返回 -WENKERNEL_EBUSY。根目录由 split_parent 得到空
 * base，已在上面被 -WENKERNEL_EINVAL 挡掉。 */
int vfs_rmdir(const char* path) {
    if (!root_sb() || !path) return -WENKERNEL_ENOENT;
    char dir[256];
    const char* base = split_parent(path, dir, sizeof(dir));
    if (!base[0]) return -WENKERNEL_EINVAL;

    Inode din;
    int rc = vfs_resolve(dir, &din);
    if (rc != 0) return rc;
    if (din.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    /* M10.21：删目录同样查父目录 w+x。M13：加 Landlock 的 REMOVE_DIR。 */
    {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            const int lrc = ll_guard(pdir, security::LL_FS_REMOVE_DIR);
            if (lrc != 0) return lrc;
        }
    }
    rc = vfs_permission(din, false, true, true);
    if (rc != 0) return rc;

    uint64_t cino = 0;
    uint32_t ctype = WENKERNEL_NODE_NONE;
    rc = din.sb->ops->lookup(din.sb, din.ino, base, &cino, &ctype);
    if (rc != 0) return rc;
    if (ctype != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    /* M13：sticky 位约束也管 rmdir（/tmp 下不能删别人的目录）。 */
    {
        struct wenkernel_vfs_attr victim = {};
        bool have = false;
        if (din.sb->ops->getattr && din.sb->ops->getattr(din.sb, cino, &victim) == 0) {
            have = true;
        }
        const int src = sticky_check(din, victim, have);
        if (src != 0) return src;
    }

    wenkernel_vfs_superblock* mounted = nullptr;
    if (find_mount(din.sb, cino, &mounted)) return -WENKERNEL_EBUSY;

    /* 非空判定：index 0 就读不到条目即为空（后端约定用非 0 表示列举结束）。 */
    char nm[WENKERNEL_VFS_NAME_MAX];
    uint64_t nino = 0;
    uint32_t ntype = 0;
    if (din.sb->ops->readdir(din.sb, cino, 0, nm, &nino, &ntype) == 0) {
        return -WENKERNEL_ENOTEMPTY;
    }
    if (!din.sb->ops->unlink) return -WENKERNEL_ENOSYS;

    rc = din.sb->ops->unlink(din.sb, din.ino, base);
    if (rc == 0) {
        if (!inode_still_open(din.sb, cino)) {
            (void)wenkernel_ext2_reclaim_orphan(din.sb, cino);
        }
        dcache_clear();
    }
    /* M15：rmdir 成功同样投 IN_DELETE_SELF 与父目录 IN_DELETE。 */
    if (rc == 0) {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            inotify_notify_ino(din.sb, cino, kInDeleteSelf | kInIsDir, nullptr, 0);
            inotify_notify_path(pdir, 0, kInDelete, base, 0);
        }
    }
    return rc;
}

/* M10.3：rename/renameat/renameat2 的公共实现。
 *
 * 校验顺序按 Linux：先解析两个父目录，跨超级块直接 -WENKERNEL_EXDEV；源不存在
 * -WENKERNEL_ENOENT；目标是目录而源不是 -WENKERNEL_EISDIR，反之 -WENKERNEL_ENOTDIR；
 * 目标目录非空 -WENKERNEL_ENOTEMPTY；源或目标是挂载点 -WENKERNEL_EBUSY；
 * RENAME_NOREPLACE 且目标已存在 -WENKERNEL_EEXIST。名字替换本身交给后端的
 * rename 回调，在同一把锁下完成，VFS 只做策略校验。
 *
 * 「不能把目录移进自己的子树」只做了直接自环检查（新父目录就是被移动的那个
 * 目录）；完整后代判定需要父链，VFS 目前没有，属已知限制。 */
int vfs_rename(const char* oldpath, const char* newpath, uint32_t flags) {
    if (!root_sb() || !oldpath || !newpath) return -WENKERNEL_EINVAL;
    char odir[256];
    char ndir[256];
    const char* obase = split_parent(oldpath, odir, sizeof(odir));
    const char* nbase = split_parent(newpath, ndir, sizeof(ndir));
    if (!obase[0] || !nbase[0]) return -WENKERNEL_EINVAL;

    Inode od;
    int rc = vfs_resolve(odir, &od);
    if (rc != 0) return rc;
    if (od.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    Inode nd;
    rc = vfs_resolve(ndir, &nd);
    if (rc != 0) return rc;
    if (nd.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    /* 两个路径可能各自带 cwd 前缀，但必须落在同一个超级块里。 */
    if (od.sb != nd.sb) return -WENKERNEL_EXDEV;

    /* M10.21：改名要对源/目标两个父目录各查 w+x（同目录时同一检查过两次，无碍）。
     * M13：加 Landlock 的 REFER（跨目录改名同时要源目录的 REMOVE 与目标目录的
     * MAKE，这里按 Linux 简化成 REFER 一位）。 */
    {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(odir, pdir, sizeof(pdir)) == 0) {
            const int lrc = ll_guard(pdir, security::LL_FS_REFER);
            if (lrc != 0) return lrc;
        }
        if (vfs_normalize(ndir, pdir, sizeof(pdir)) == 0) {
            const int lrc = ll_guard(pdir, security::LL_FS_REFER);
            if (lrc != 0) return lrc;
        }
    }
    rc = vfs_permission(od, false, true, true);
    if (rc != 0) return rc;
    rc = vfs_permission(nd, false, true, true);
    if (rc != 0) return rc;

    /* 源必须存在；与 unlink/rmdir 一样直接问后端，绕开 dcache。 */
    uint64_t oino = 0;
    uint32_t otype = WENKERNEL_NODE_NONE;
    rc = od.sb->ops->lookup(od.sb, od.ino, obase, &oino, &otype);
    if (rc != 0) return rc;

    wenkernel_vfs_superblock* mounted = nullptr;
    if (find_mount(od.sb, oino, &mounted)) return -WENKERNEL_EBUSY;
    if (otype == WENKERNEL_NODE_DIR && nd.ino == oino) return -WENKERNEL_EINVAL;

    /* 目标可能不存在；存在时按 Linux 语义校验类型组合与非空目录。 */
    uint64_t nino = 0;
    uint32_t ntype = WENKERNEL_NODE_NONE;
    bool target_existed = false;
    rc = nd.sb->ops->lookup(nd.sb, nd.ino, nbase, &nino, &ntype);
    if (rc == 0) {
        target_existed = true;
        if (flags & WENKERNEL_RENAME_NOREPLACE) return -WENKERNEL_EEXIST;
        if (find_mount(nd.sb, nino, &mounted)) return -WENKERNEL_EBUSY;
        if (otype == WENKERNEL_NODE_DIR && ntype != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
        if (otype != WENKERNEL_NODE_DIR && ntype == WENKERNEL_NODE_DIR) return -WENKERNEL_EISDIR;
        if (ntype == WENKERNEL_NODE_DIR) {
            char nm[WENKERNEL_VFS_NAME_MAX];
            uint64_t eino = 0;
            uint32_t etype = 0;
            if (nd.sb->ops->readdir(nd.sb, nino, 0, nm, &eino, &etype) == 0) {
                return -WENKERNEL_ENOTEMPTY;
            }
        }
    } else if (rc != -WENKERNEL_ENOENT) {
        return rc;
    }

    if (!od.sb->ops->rename) return -WENKERNEL_ENOSYS;
    rc = od.sb->ops->rename(od.sb, od.ino, obase, nd.ino, nbase, flags);
    if (rc == 0) {
        /* 覆盖目标时后端按 unlink 语义把它挂为孤儿；无打开引用则立即回收。 */
        if (target_existed && !inode_still_open(nd.sb, nino)) {
            (void)wenkernel_ext2_reclaim_orphan(nd.sb, nino);
        }
        dcache_clear();
    }
    /* M15：改名事件用同一个 cookie 关联 MOVED_FROM/MOVED_TO；被移动的目录/
     * 文件自身另投 IN_MOVE_SELF（Linux 在旧名与新名两条路径上都会投）。 */
    if (rc == 0) {
        char op[VFS_PATH_MAX];
        char np[VFS_PATH_MAX];
        if (vfs_normalize(odir, op, sizeof(op)) == 0 &&
            vfs_normalize(ndir, np, sizeof(np)) == 0) {
            const uint32_t cookie = inotify_cookie_next();
            inotify_notify_path(op, 0, kInMovedFrom, obase, cookie);
            inotify_notify_path(np, 0, kInMovedTo, nbase, cookie);
            inotify_notify_ino(od.sb, oino,
                               kInMoveSelf |
                                   (otype == WENKERNEL_NODE_DIR ? kInIsDir : 0),
                               nullptr, cookie);
        }
    }
    return rc;
}

/* M10.3：硬链接。oldpath（可按 follow_last 决定末段符号链接是否跟随）解析到
 * 已存在的节点；目录出于安全（含 ".." 环）拒绝 hardlink，这是 Linux 的惯例
 * （目录 nlink 仅计 "."/".."）。目标必须是同一 sb；跨文件系统是 -WENKERNEL_EXDEV。
 * 同名冲突由后端报 -WENKERNEL_EEXIST。成功后清 dcache（目标目录的解析结果失效）。 */
int vfs_link_ex(const char* oldpath, const char* newpath, bool follow_last) {
    if (!root_sb() || !oldpath || !newpath) return -WENKERNEL_EINVAL;
    Inode src;
    int rc = vfs_resolve_ex(oldpath, &src, follow_last);
    if (rc != 0) return rc;
    if (src.type == WENKERNEL_NODE_DIR) return -WENKERNEL_EPERM;

    char dir[256];
    const char* base = split_parent(newpath, dir, sizeof(dir));
    if (!base[0]) return -WENKERNEL_EINVAL;
    Inode din;
    rc = vfs_resolve(dir, &din);
    if (rc != 0) return rc;
    if (din.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    if (din.sb != src.sb) return -WENKERNEL_EXDEV;
    /* M10.21：建硬链接查目标父目录 w+x。M13：加 Landlock 的 REFER 位。 */
    {
        char pdir[VFS_PATH_MAX];
        if (vfs_normalize(dir, pdir, sizeof(pdir)) == 0) {
            const int lrc = ll_guard(pdir, security::LL_FS_REFER);
            if (lrc != 0) return lrc;
        }
    }
    rc = vfs_permission(din, false, true, true);
    if (rc != 0) return rc;
    if (!din.sb->ops->link) return -WENKERNEL_ENOSYS;

    rc = din.sb->ops->link(din.sb, din.ino, base, src.ino);
    if (rc == 0) dcache_clear();
    return rc;
}

int vfs_link(const char* oldpath, const char* newpath) {
    return vfs_link_ex(oldpath, newpath, true);
}

/* M10.4：属性修改（chmod/chown/truncate/utimens 的公共底座）。
 *
 * dcache 只缓存「路径 -> (sb, ino, type)」，mode/size/时间戳每次都向后端取，
 * 所以 setattr 之后不需要清缓存。
 *
 * 目录带 SIZE 位：路径版按 Linux truncate(2) 返 -WENKERNEL_EISDIR，fd 版按
 * ftruncate(2) 返 -WENKERNEL_EINVAL。 */
/* M13：setattr 的属主校验与位清理（chmod/chown/truncate/utimens 的强制点）。
 * - MODE：属主或 CAP_FOWNER；
 * - UID：必需 CAP_CHOWN；
 * - GID：需 CAP_CHOWN，或调用者是属主且新组等于当前 fsgid（组的近似）；
 * - SIZE：需对目标有 w 权限（truncate 语义）；
 * - ATIME/MTIME：属主或 CAP_FOWNER，否则需 w 权限。
 * 另按 Linux 语义：无 CAP_FSETID 时静默剥掉请求里的 setuid/setgid 位，
 * 改属主时无条件剥掉（chown 清 setuid/setgid）。
 * 返回 0 或负 errno；可能就地改写 req。 */
int setattr_guard(const Inode& in, struct wenkernel_vfs_setattr* req) {
    struct wenkernel_vfs_attr a = {};
    if (!in.sb || !in.sb->ops || !in.sb->ops->getattr) return 0;
    if (in.sb->ops->getattr(in.sb, in.ino, &a) != 0) return 0;
    const unsigned fsuid = security::current_fsuid();
    const bool owner = (a.uid == fsuid);
    const bool fowner = security::current_has_cap(security::CAP_FOWNER);
    const bool fsetid = security::current_has_cap(security::CAP_FSETID);
    if ((req->valid & WENKERNEL_ATTR_MODE) && !owner && !fowner) return -WENKERNEL_EPERM;
    if ((req->valid & WENKERNEL_ATTR_UID) && !security::current_has_cap(security::CAP_CHOWN)) {
        return -WENKERNEL_EPERM;
    }
    if (req->valid & WENKERNEL_ATTR_GID) {
        if (!security::current_has_cap(security::CAP_CHOWN)) {
            if (!owner) return -WENKERNEL_EPERM;
            if (req->gid != security::current_fsgid()) return -WENKERNEL_EPERM;
        }
    }
    if (req->valid & WENKERNEL_ATTR_SIZE) {
        const int prc = vfs_permission(in, false, true, false);
        if (prc != 0) return prc;
    }
    if ((req->valid & (WENKERNEL_ATTR_ATIME | WENKERNEL_ATTR_MTIME)) && !owner && !fowner) {
        const int prc = vfs_permission(in, false, true, false);
        if (prc != 0) return prc;
    }
    if ((req->valid & WENKERNEL_ATTR_MODE) && !fsetid) {
        req->mode &= ~(04000u | 02000u);
    }
    if ((req->valid & (WENKERNEL_ATTR_UID | WENKERNEL_ATTR_GID)) && !fsetid) {
        req->valid |= WENKERNEL_ATTR_MODE;
        req->mode = a.mode & ~(04000u | 02000u);
    }
    return 0;
}

int vfs_setattr(const char* path, const struct wenkernel_vfs_setattr* req, bool follow_last) {
    if (!root_sb() || !path || !req) return -WENKERNEL_EINVAL;
    Inode in;
    int rc = vfs_resolve_ex(path, &in, follow_last);
    if (rc != 0) return rc;
    if ((req->valid & WENKERNEL_ATTR_SIZE) && in.type == WENKERNEL_NODE_DIR) return -WENKERNEL_EISDIR;
    if (!in.sb->ops->setattr) return -WENKERNEL_EROFS;
    struct wenkernel_vfs_setattr eff = *req;
    rc = setattr_guard(in, &eff);
    if (rc != 0) return rc;
    rc = in.sb->ops->setattr(in.sb, in.ino, &eff);
    /* M33：chmod 之后必须把 ACL 的 USER_OBJ/MASK(or GROUP_OBJ)/OTHER 同步成新
     * mode；命名条目的权限位不动，实际生效范围由新 MASK 决定（Linux 同）。 */
    if (rc == 0 && (eff.valid & WENKERNEL_ATTR_MODE)) acl_chmod_sync(in, eff.mode);
    /* M16.1：截断/延展后同步缓存视图，否则缓存里残留的整页会把文件又写回旧长度
     * （ext2 的 set_size 只增长，尾部零扩展由这里保证）。 */
    if (rc == 0 && (eff.valid & WENKERNEL_ATTR_SIZE) && wenkernel::pcache::attached(in.sb)) {
        wenkernel::pcache::truncate(in.sb, in.ino, eff.size);
    }
    /* M15：属性变更（截断/chmod/chown/utimes）投 IN_ATTRIB。 */
    if (rc == 0) {
        inotify_notify_ino(in.sb, in.ino, kInAttrib, nullptr, 0);
    }
    return rc;
}

int vfs_fsetattr(int fd, const struct wenkernel_vfs_setattr* req) {
    if (!req) return -WENKERNEL_EINVAL;
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    const bool want_size = (req->valid & WENKERNEL_ATTR_SIZE) != 0;
    /* 控制台/管道/socket 没有可改的 inode 属性：改 mode/owner 无副作用地成功
     * （Linux 对 socket、fifo 的 fchmod 也返回 0），截断则非法。 */
    if (fo->kind != KIND_FILE) return want_size ? -WENKERNEL_EINVAL : 0;
    Inode& in = fo->inode;
    if (!in.sb) return -WENKERNEL_EBADF;
    if (want_size && in.type == WENKERNEL_NODE_DIR) return -WENKERNEL_EINVAL;
    if (!in.sb->ops->setattr) return -WENKERNEL_EROFS;
    if (want_size && fo->seals != 0) {
        /* M16.1：密封后的尺寸约束（缩小/增长分别由 F_SEAL_SHRINK/GROW 拦）。 */
        struct wenkernel_vfs_attr cur;
        if (in.sb->ops->getattr(in.sb, in.ino, &cur) == 0) {
            if (req->size < cur.size && (fo->seals & SEAL_SHRINK) != 0) return -WENKERNEL_EPERM;
            if (req->size > cur.size && (fo->seals & SEAL_GROW) != 0) return -WENKERNEL_EPERM;
        }
    }
    struct wenkernel_vfs_setattr eff = *req;
    const int grc = setattr_guard(in, &eff);
    if (grc != 0) return grc;
    const int rc = in.sb->ops->setattr(in.sb, in.ino, &eff);
    if (rc == 0 && (eff.valid & WENKERNEL_ATTR_MODE)) acl_chmod_sync(in, eff.mode);
    /* M16.1：ftruncate 同样要裁缓存视图。 */
    if (rc == 0 && want_size && wenkernel::pcache::attached(in.sb)) {
        wenkernel::pcache::truncate(in.sb, in.ino, eff.size);
    }
    return rc;
}

/* ---- M13：扩展属性（xattr）----
 * 路径版按 follow_last 解析；fd 版只认普通文件对象。后端未实现该回调时
 * 统一 -WENKERNEL_EOPNOTSUPP（devfs/procfs/sysfs 是这个答案）。
 * 读写属性都要求对目标有相应权限位：读要 r，写要 w。
 * M32：ext2/ext4 已真支持（in-inode 读 + 外部 EA 块读写），命名空间规则
 * 见下方 xattr_ns_guard/xattr_ns_visible。
 * security.capability 另有门禁：file capabilities 的写入需要 CAP_SETFCAP，
 * 且内容必须通过 parse_file_caps 的严格校验（防止写入无法解释的 vfs caps）。 */

bool xattr_name_eq(const char* a, const char* b) {
    while (*a && *b) {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

int xattr_inode_of_path(const char* path, bool follow_last, Inode* out) {
    if (!root_sb() || !path || !path[0]) return -WENKERNEL_ENOENT;
    return vfs_resolve_ex(path, out, follow_last);
}

int xattr_inode_of_fd(int fd, Inode** out) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_FILE || !fo->inode.sb) return -WENKERNEL_EBADF;
    *out = &fo->inode;
    return 0;
}

/* M32：xattr 命名空间门禁（Linux `xattr_permission()` 的子集）。
 *
 * 背景：ext2 现在真的把属性写到盘上了，命名空间规则必须在这一层守住——
 * 否则普通进程能给别人的文件留下 `trusted.*`（Linux 里该命名空间只对
 * CAP_SYS_ADMIN 可见/可写）。
 *  - `trusted.*`：读/写/删都要 CAP_SYS_ADMIN；
 *  - `security.*`（`security.capability` 除外，它由 file_caps_guard 管）：
 *    写入要 CAP_SYS_ADMIN。
 * 读方向「不可见」按不存在处理（-ENODATA），不返回 -EPERM：后者会泄漏
 * 「这个属性确实存在」这一位信息（与 Linux 同款取舍）。 */
static bool xattr_has_prefix(const char* s, const char* p) {
    while (*p) {
        if (*s++ != *p++) return false;
    }
    return true;
}

static bool xattr_ns_visible(const char* name) {
    if (xattr_has_prefix(name, "trusted.")) {
        return security::current_has_cap(security::CAP_SYS_ADMIN);
    }
    return true;
}

/* 写/删方向的门禁：无权操作的名字返回 -EPERM。 */
int xattr_ns_guard(const char* name) {
    if (xattr_has_prefix(name, "trusted.")) {
        return security::current_has_cap(security::CAP_SYS_ADMIN) ? 0 : -WENKERNEL_EPERM;
    }
    if (xattr_has_prefix(name, "security.") && !xattr_name_eq(name, "security.capability")) {
        return security::current_has_cap(security::CAP_SYS_ADMIN) ? 0 : -WENKERNEL_EPERM;
    }
    return 0;
}

/* 就地过滤 listxattr 的结果（"name\0" 串接），去掉调用方看不见的命名空间；
 * 返回过滤后的字节数。 */
static int64_t xattr_filter_list(char* out, int64_t n) {
    if (!out || n <= 0) return n;
    int64_t rd = 0;
    int64_t wr = 0;
    while (rd < n) {
        int64_t len = 0;
        while (rd + len < n && out[rd + len] != 0) len++;
        if (rd + len >= n) break; /* 末尾无 NUL 的残片不输出 */
        if (xattr_ns_visible(out + rd)) {
            for (int64_t k = 0; k <= len; k++) out[wr + k] = out[rd + k];
            wr += len + 1;
        }
        rd += len + 1;
    }
    return wr;
}

/* listxattr 统一入口：size 探测（out==NULL/size==0）也必须过滤 trusted.* 等
 * 不可见命名空间，因此先用栈缓冲取回真实名字串再过滤；只有后端报出的上界
 * 超过 4 KiB（极端属性集）时才退回上界，避免在内核栈上开大缓冲。 */
static int64_t xattr_list_filtered(wenkernel_vfs_superblock* sb, uint64_t ino,
                                   char* out, uint64_t size) {
    if (!sb || !sb->ops || !sb->ops->listxattr) return -WENKERNEL_EOPNOTSUPP;
    if (out && size > 0) {
        /* 先取原始名单再过滤，避免“隐藏属性占满原始缓冲”导致探测值
         * 过滤后变小、第二次调用却因原始长度>size 永远 -ERANGE。 */
        int64_t upper = sb->ops->listxattr(sb, ino, nullptr, 0);
        if (upper > 0 && upper <= 4096) {
            char tmp[4096];
            int64_t n = sb->ops->listxattr(sb, ino, tmp, (uint64_t)upper);
            if (n < 0) return n;
            if (n > upper) n = upper;
            const int64_t flen = xattr_filter_list(tmp, n);
            if ((uint64_t)flen > size) return flen; /* 缓冲不足：-ERANGE */
            for (int64_t k = 0; k < flen; k++) out[k] = tmp[k];
            return flen;
        }
        int64_t n = sb->ops->listxattr(sb, ino, out, size);
        if (n < 0) return n;
        if ((uint64_t)n > size) return n; /* 缓冲不足：让调用方看到 -ERANGE */
        return xattr_filter_list(out, n);
    }
    int64_t upper = sb->ops->listxattr(sb, ino, nullptr, 0);
    if (upper <= 0) return upper;
    if (upper <= 4096) {
        char tmp[4096];
        int64_t n = sb->ops->listxattr(sb, ino, tmp, (uint64_t)upper);
        if (n < 0) return n;
        if (n > upper) n = upper;
        return xattr_filter_list(tmp, n);
    }
    return upper;
}

int64_t vfs_getxattr(const char* path, const char* name, void* value, uint64_t size,
                     bool follow_last) {
    if (!name || !name[0]) return -WENKERNEL_EINVAL;
    if (!xattr_ns_visible(name)) return -WENKERNEL_ENODATA;
    Inode in;
    int rc = xattr_inode_of_path(path, follow_last, &in);
    if (rc != 0) return rc;
    if (!in.sb->ops->getxattr) return -WENKERNEL_EOPNOTSUPP;
    /* M33：ACL 读取不做 DAC 判定（Linux 的 vfs_get_acl 同样只看 LSM），
     * 否则被 ACL 挡住的进程连自己的非属主 ACL 都读不出来。 */
    if (!acl_is_name(name, nullptr)) {
        rc = vfs_permission(in, true, false, false);
        if (rc != 0) return rc;
    }
    return in.sb->ops->getxattr(in.sb, in.ino, name, value, size);
}

int64_t vfs_fgetxattr(int fd, const char* name, void* value, uint64_t size) {
    if (!name || !name[0]) return -WENKERNEL_EINVAL;
    if (!xattr_ns_visible(name)) return -WENKERNEL_ENODATA;
    Inode* in = nullptr;
    int rc = xattr_inode_of_fd(fd, &in);
    if (rc != 0) return rc;
    if (!in->sb->ops->getxattr) return -WENKERNEL_EOPNOTSUPP;
    if (!acl_is_name(name, nullptr)) {
        rc = vfs_permission(*in, true, false, false);
        if (rc != 0) return rc;
    }
    return in->sb->ops->getxattr(in->sb, in->ino, name, value, size);
}

/* security.capability 的写入校验（内容格式 + 能力门禁）。返回 0 或负 errno。 */
int file_caps_guard(const char* name, const void* value, uint64_t size) {
    if (!xattr_name_eq(name, "security.capability")) return 0;
    if (!security::current_has_cap(security::CAP_SETFCAP)) return -WENKERNEL_EPERM;
    if (size == 0) return 0; /* 空值等价于删除（Linux 同语义） */
    if (size > 64) return -WENKERNEL_EINVAL;
    security::FileCaps fc;
    if (!security::parse_file_caps(value, size, &fc)) return -WENKERNEL_EINVAL;
    return 0;
}

int vfs_setxattr(const char* path, const char* name, const void* value, uint64_t size,
                 uint32_t flags, bool follow_last) {
    if (!name || !name[0]) return -WENKERNEL_EINVAL;
    if (flags & ~(uint32_t)(WENKERNEL_XATTR_CREATE | WENKERNEL_XATTR_REPLACE)) return -WENKERNEL_EINVAL;
    Inode in;
    int rc = xattr_inode_of_path(path, follow_last, &in);
    if (rc != 0) return rc;
    if (!in.sb->ops->setxattr) return -WENKERNEL_EOPNOTSUPP;
    rc = xattr_ns_guard(name);
    if (rc != 0) return rc;
    /* M33：ACL 的写权限由属主/CAP_FOWNER 判定（acl_handle_setxattr），不再走
     * DAC 写位——否则把自己写不进去的 ACL 设下去后就再也改不回来。 */
    if (!acl_is_name(name, nullptr)) {
        rc = vfs_permission(in, false, true, false);
        if (rc != 0) return rc;
    }
    rc = file_caps_guard(name, value, size);
    if (rc != 0) return rc;
    /* M33：ACL 属性由 posix_acl 模块完整处理（内容校验、与 mode 等价时退化、
     * 写成功后同步 mode；越权 -EPERM）。命中时不再下发到后端。 */
    {
        int acl_rc = 0;
        if (acl_handle_setxattr(in, name, value, size, &acl_rc)) return acl_rc;
    }
    return in.sb->ops->setxattr(in.sb, in.ino, name, value, size, flags);
}

int vfs_fsetxattr(int fd, const char* name, const void* value, uint64_t size, uint32_t flags) {
    if (!name || !name[0]) return -WENKERNEL_EINVAL;
    if (flags & ~(uint32_t)(WENKERNEL_XATTR_CREATE | WENKERNEL_XATTR_REPLACE)) return -WENKERNEL_EINVAL;
    Inode* in = nullptr;
    int rc = xattr_inode_of_fd(fd, &in);
    if (rc != 0) return rc;
    if (!in->sb->ops->setxattr) return -WENKERNEL_EOPNOTSUPP;
    rc = xattr_ns_guard(name);
    if (rc != 0) return rc;
    if (!acl_is_name(name, nullptr)) {
        rc = vfs_permission(*in, false, true, false);
        if (rc != 0) return rc;
    }
    rc = file_caps_guard(name, value, size);
    if (rc != 0) return rc;
    {
        int acl_rc = 0;
        if (acl_handle_setxattr(*in, name, value, size, &acl_rc)) return acl_rc;
    }
    return in->sb->ops->setxattr(in->sb, in->ino, name, value, size, flags);
}

int64_t vfs_listxattr(const char* path, char* out, uint64_t size, bool follow_last) {
    Inode in;
    int rc = xattr_inode_of_path(path, follow_last, &in);
    if (rc != 0) return rc;
    return xattr_list_filtered(in.sb, in.ino, out, size);
}

int64_t vfs_flistxattr(int fd, char* out, uint64_t size) {
    Inode* in = nullptr;
    int rc = xattr_inode_of_fd(fd, &in);
    if (rc != 0) return rc;
    return xattr_list_filtered(in->sb, in->ino, out, size);
}

int vfs_removexattr(const char* path, const char* name, bool follow_last) {
    if (!name || !name[0]) return -WENKERNEL_EINVAL;
    Inode in;
    int rc = xattr_inode_of_path(path, follow_last, &in);
    if (rc != 0) return rc;
    if (!in.sb->ops->removexattr) return -WENKERNEL_EOPNOTSUPP;
    rc = xattr_ns_guard(name);
    if (rc != 0) return rc;
    if (!acl_is_name(name, nullptr)) {
        rc = vfs_permission(in, false, true, false);
        if (rc != 0) return rc;
    }
    if (xattr_name_eq(name, "security.capability")
        && !security::current_has_cap(security::CAP_SETFCAP)) {
        return -WENKERNEL_EPERM;
    }
    /* M33：ACL 的删除整段交给 posix_acl（属主门禁、非目录默认 ACL 空操作、
     * 属性不存在也返回成功——Linux 同）。 */
    if (acl_is_name(name, nullptr)) return acl_removexattr(in, name);
    return in.sb->ops->removexattr(in.sb, in.ino, name);
}

int vfs_fremovexattr(int fd, const char* name) {
    if (!name || !name[0]) return -WENKERNEL_EINVAL;
    Inode* in = nullptr;
    int rc = xattr_inode_of_fd(fd, &in);
    if (rc != 0) return rc;
    if (!in->sb->ops->removexattr) return -WENKERNEL_EOPNOTSUPP;
    rc = xattr_ns_guard(name);
    if (rc != 0) return rc;
    if (!acl_is_name(name, nullptr)) {
        rc = vfs_permission(*in, false, true, false);
        if (rc != 0) return rc;
    }
    if (xattr_name_eq(name, "security.capability")
        && !security::current_has_cap(security::CAP_SETFCAP)) {
        return -WENKERNEL_EPERM;
    }
    if (acl_is_name(name, nullptr)) return acl_removexattr(*in, name);
    return in->sb->ops->removexattr(in->sb, in->ino, name);
}

int64_t vfs_readdir(const char* path, uint64_t index, char* name_out,
                    uint64_t* out_ino, uint32_t* out_type) {
    Inode in;
    int rc = vfs_resolve(path, &in);
    if (rc != 0) return rc;
    if (in.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;
    int r = in.sb->ops->readdir(in.sb, in.ino, index, name_out, out_ino, out_type);
    return r;
}

int64_t vfs_getdents_fd(int fd, uint64_t index, char* name_out,
                        uint64_t* out_ino, uint32_t* out_type) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (fo->kind != KIND_FILE) return -WENKERNEL_ENOTDIR;
    Inode& in = fo->inode;
    if (in.type != WENKERNEL_NODE_DIR) return -WENKERNEL_ENOTDIR;

    /* 合成 "." 与 ".."，其后为真实目录项。 */
    if (index == 0) {
        name_out[0] = '.';
        name_out[1] = 0;
        if (out_ino) *out_ino = in.ino;
        if (out_type) *out_type = WENKERNEL_NODE_DIR;
        return 0;
    }
    if (index == 1) {
        name_out[0] = '.';
        name_out[1] = '.';
        name_out[2] = 0;
        if (out_ino) *out_ino = 0;
        if (out_type) *out_type = WENKERNEL_NODE_DIR;
        return 0;
    }

    uint64_t rino = 0;
    uint32_t rtype = 0;
    int r = in.sb->ops->readdir(in.sb, in.ino, index - 2, name_out, &rino, &rtype);
    if (r != 0) return r;
    if (out_ino) *out_ino = rino;
    if (out_type) *out_type = rtype;
    return 0;
}

static bool text_has(const char* hay, long n, const char* needle) {
    const long nl = (long)str_len(needle);
    if (nl <= 0) return true;
    for (long i = 0; i + nl <= n; i++) {
        long k = 0;
        while (k < nl && hay[i + k] == needle[k]) k++;
        if (k == nl) return true;
    }
    return false;
}

bool vfs_selftest() {
    /* M10.21：定义在本函数之后，这里前向声明复用。 */
    int vfs_access_path(const char* path, int mode);
    const char* content = "Hello WenKernel VFS!\n";
    const uint64_t clen = 17;

    if (vfs_create("/hello", WENKERNEL_NODE_FILE) != 0) return false;

    int fd = -1;
    if (vfs_open("/hello", WENKERNEL_O_RDWR, &fd) != 0) return false;
    if (vfs_write(fd, content, clen) != (int64_t)clen) return false;
    if (vfs_lseek(fd, 0, 0) != 0) return false;

    char buf[64];
    int64_t n = vfs_read(fd, buf, sizeof(buf));
    if (n != (int64_t)clen) return false;
    if (!mem_eq(buf, content, clen)) return false;

    wenkernel_vfs_attr a;
    if (vfs_fstat(fd, &a) != 0) return false;
    if (a.size != clen) return false;

    vfs_close(fd);

    int count = 0;
    for (uint64_t idx = 0;; idx++) {
        char nm[WENKERNEL_VFS_NAME_MAX];
        uint64_t ino = 0;
        uint32_t ty = 0;
        int64_t r = vfs_readdir("/", idx, nm, &ino, &ty);
        if (r != 0) break;
        count++;
    }
    if (count < 1) return false;

    /* M10.4：O_TRUNC 与 setattr（截断 / chmod / chown / utimens）。
     * 末尾把长度还原成 clen，下面既有的 pa.size 断言才继续有效。 */
    if (vfs_open("/hello", WENKERNEL_O_RDWR | WENKERNEL_O_TRUNC, &fd) != 0) return false;
    if (vfs_fstat(fd, &a) != 0 || a.size != 0) {
        vfs_close(fd);
        return false;
    }
    if (vfs_write(fd, content, clen) != (int64_t)clen) {
        vfs_close(fd);
        return false;
    }
    /* ftruncate 语义：经 fd 下发 SIZE 位。 */
    struct wenkernel_vfs_setattr tr = {};
    tr.valid = WENKERNEL_ATTR_SIZE;
    tr.size = 4;
    if (vfs_fsetattr(fd, &tr) != 0) {
        vfs_close(fd);
        return false;
    }
    vfs_close(fd);
    if (vfs_stat("/hello", &a) != 0 || a.size != 4) return false;

    struct wenkernel_vfs_setattr req = {};
    req.valid = WENKERNEL_ATTR_MODE | WENKERNEL_ATTR_UID | WENKERNEL_ATTR_GID |
                WENKERNEL_ATTR_ATIME | WENKERNEL_ATTR_MTIME;
    req.mode = 0600;
    req.uid = 1000;
    req.gid = 100;
    req.atime_sec = 12345;
    req.mtime_sec = 67890;
    if (vfs_setattr("/hello", &req, true) != 0) return false;
    if (vfs_stat("/hello", &a) != 0) return false;
    if (a.mode != 0600 || a.uid != 1000 || a.gid != 100) return false;
    if (a.mtime_sec != 67890 || a.atime_sec != 12345) return false;
    /* 目录截断必须被拒（Linux: EISDIR）。 */
    req.valid = WENKERNEL_ATTR_SIZE;
    req.size = 0;
    if (vfs_setattr("/", &req, true) != -WENKERNEL_EISDIR) return false;
    /* 还原长度，保持后续断言与既有语义。 */
    req.size = clen;
    if (vfs_setattr("/hello", &req, true) != 0) return false;

    /* 再校验 stat(path)；此时 "/hello" 已在缓存中，应直接命中。 */
    unsigned long long hits_before = dcache_hit_count();
    wenkernel_vfs_attr pa;
    if (vfs_stat("/hello", &pa) != 0) return false;
    if (dcache_hit_count() != hits_before + 1) return false;
    if (pa.size != clen) return false;

    /* M10.21：mode 权限强制。/hello 此刻 uid=1000 gid=100 mode=0600。
     * 先降权到 1000:100（真实/有效同值），验证 owner 段与目录位；
     * 内核上下文无当前任务时 set_ids 不生效，降权失败则跳过（自测
     * 在无任务环境跑时 euid 恒 0 = root 放行，等价 SKIP）。 */
    {
        sched::wenkernel_task_set_ids(1000, 100, 1000, 1000);
        const bool nonroot = sched::wenkernel_task_get_euid() == 1000u;
        if (nonroot) {
            /* owner 段 0600：r+w 放行。 */
            int pfd = -1;
            if (vfs_open("/hello", WENKERNEL_O_RDWR, &pfd) != 0) goto perm_fail;
            vfs_close(pfd);
            /* chmod 0444：owner 段只剩 r，写打开必须 -EACCES。 */
            struct wenkernel_vfs_setattr pm = {};
            pm.valid = WENKERNEL_ATTR_MODE;
            pm.mode = 0444;
            if (vfs_setattr("/hello", &pm, true) != 0) goto perm_fail;
            if (vfs_open("/hello", WENKERNEL_O_WRONLY, &pfd) != -WENKERNEL_EACCES) {
                if (pfd >= 0) vfs_close(pfd);
                goto perm_fail;
            }
            if (vfs_open("/hello", WENKERNEL_O_RDONLY, &pfd) != 0) goto perm_fail;
            vfs_close(pfd);
            /* access(2) 语义：R_OK 放行、W_OK 拒绝。 */
            if (vfs_access_path("/hello", 4) != 0) goto perm_fail;
            if (vfs_access_path("/hello", 2) != -WENKERNEL_EACCES) goto perm_fail;
            /* 0555 目录（root:root，非 root 走 other 段 005）：
             * 创建需要对父目录的 w+x，必须 -EACCES。 */
            if (vfs_mkdir_mode("/perm-dir", 0555) != 0) goto perm_fail;
            if (vfs_open("/perm-dir/x", WENKERNEL_O_CREAT | WENKERNEL_O_WRONLY, &pfd)
                    != -WENKERNEL_EACCES) {
                if (pfd >= 0) vfs_close(pfd);
                goto perm_fail;
            }
            if (vfs_rmdir("/perm-dir") != 0) goto perm_fail;
            /* 恢复 mode 供 root 复验。 */
            pm.mode = 0600;
            if (vfs_setattr("/hello", &pm, true) != 0) goto perm_fail;
        }
        /* 恢复 root：CAP_DAC_OVERRIDE 越过 r/w，0444 文件可写（Linux 同款）。 */
        sched::wenkernel_task_set_ids(0, 0, 0, 0);
        if (sched::wenkernel_task_get_euid() == 0u) {
            struct wenkernel_vfs_setattr rm = {};
            rm.valid = WENKERNEL_ATTR_MODE;
            rm.mode = 0444;
            if (vfs_setattr("/hello", &rm, true) != 0) return false;
            int rfd = -1;
            if (vfs_open("/hello", WENKERNEL_O_WRONLY, &rfd) != 0) return false;
            vfs_close(rfd);
            rm.mode = 0600;
            if (vfs_setattr("/hello", &rm, true) != 0) return false;
        }
        goto perm_done;
    perm_fail:
        sched::wenkernel_task_set_ids(0, 0, 0, 0);
        return false;
    perm_done:;
    }

    /* ---- M30：bind mount / 传播属性 / 惰性卸载 ----
     * 根就是 tmpfs，所以 bind 自己的一棵子树就够覆盖全部三条路径。
     * 注意这里的挂载点用完必须摘掉：后面的阶段（以及 userland）都假设
     * / 下只有它自己创建的那些目录。 */
    {
        wenkernel_vfs_attr sa;
        if (vfs_mkdir_mode("/bind_src", 0755) != 0) return false;
        if (vfs_mkdir_mode("/bind_dst", 0755) != 0) return false;
        if (vfs_create("/bind_src/f.txt", WENKERNEL_NODE_FILE) != 0) return false;
        if (vfs_create("/bind_dst/marker", WENKERNEL_NODE_FILE) != 0) return false;
        int wfd = -1;
        if (vfs_open("/bind_src/f.txt", WENKERNEL_O_WRONLY, &wfd) != 0) return false;
        if (vfs_write(wfd, content, clen) != (int64_t)clen) { vfs_close(wfd); return false; }
        vfs_close(wfd);

        /* 目录 bind：/bind_dst 之后看到的是 /bind_src 的内容，
         * 原来的 marker 被盖住。 */
        if (vfs_bind_mount("/bind_src", "/bind_dst", false) != 0) return false;
        if (vfs_stat("/bind_dst/f.txt", &sa) != 0) return false;
        if (sa.size != clen) return false;
        if (vfs_stat("/bind_dst/marker", &sa) == 0) return false;
        /* 目录 bind 到普通文件：类型不匹配必须拒绝（-ENOTDIR，与 Linux 一致）。 */
        if (vfs_bind_mount("/bind_src", "/hello", false) != -WENKERNEL_ENOTDIR) return false;

        /* 文件 bind（/etc/resolv.conf 那类用法）：解析结果的节点类型必须是
         * FILE 而不是 DIR，内容就是被 bind 的那个文件。 */
        if (vfs_create("/bind_file", WENKERNEL_NODE_FILE) != 0) return false;
        if (vfs_bind_mount("/hello", "/bind_file", false) != 0) return false;
        if (vfs_stat("/bind_file", &sa) != 0) return false;
        if (sa.size != clen) return false;
        if (sa.type != WENKERNEL_NODE_FILE) return false;

        /* 传播属性：make-shared 之后 mountinfo 必须打出 shared:N 标记，
         * unbindable 同理打 unbindable（systemd 的 MS_REC|MS_SHARED 走这里）。 */
        char mi[3072];
        long ml = 0;
        if (vfs_set_propagation("/", WENKERNEL_PROP_SHARED, false) != 0) return false;
        ml = ::wenkernel_vfs_mountinfo(mi, sizeof(mi));
        if (ml <= 0) return false;
        if (!text_has(mi, ml, "shared:")) return false;
        if (vfs_set_propagation("/", WENKERNEL_PROP_PRIVATE, false) != 0) return false;
        if (vfs_set_propagation("/bind_dst", WENKERNEL_PROP_UNBINDABLE, false) != 0) return false;
        ml = ::wenkernel_vfs_mountinfo(mi, sizeof(mi));
        if (ml <= 0) return false;
        if (!text_has(mi, ml, "unbindable")) return false;
        if (vfs_set_propagation("/bind_dst", WENKERNEL_PROP_PRIVATE, false) != 0) return false;

        /* 惰性卸载（MNT_DETACH）：fd 还开着时普通卸载 -EBUSY、lazy 成功，
         * 摘掉之后路径立刻回到原来的目录内容。 */
        int keep = -1;
        if (vfs_open("/bind_dst/f.txt", WENKERNEL_O_RDONLY, &keep) != 0) return false;
        if (vfs_umount("/bind_dst") != -WENKERNEL_EBUSY) { vfs_close(keep); return false; }
        if (vfs_umount_lazy("/bind_dst") != 0) { vfs_close(keep); return false; }
        if (vfs_stat("/bind_dst/marker", &sa) != 0) { vfs_close(keep); return false; }
        vfs_close(keep);
        vfs_mounts_gc(); /* fd 全部关掉之后，detached 槽位必须能回收 */

        /* 清场：摘掉文件 bind，删掉临时文件/目录。 */
        if (vfs_umount("/bind_file") != 0) return false;
        if (vfs_stat("/bind_file", &sa) != 0) return false;
        if (sa.size != 0) return false;
        if (vfs_unlink("/bind_file") != 0) return false;
        if (vfs_unlink("/bind_dst/marker") != 0) return false;
        if (vfs_rmdir("/bind_dst") != 0) return false;
        if (vfs_unlink("/bind_src/f.txt") != 0) return false;
        if (vfs_rmdir("/bind_src") != 0) return false;
    }
    return true;
}

/* M10.21：access(2)/faccessat(2) 的实现（wenkernel::vfs 内，可见匿名
 * namespace 的 vfs_permission）。mode 位与 Linux 一致：F_OK=0（只查
 * 存在）、X_OK=1、W_OK=2、R_OK=4。follow_last=false 实现
 * AT_SYMLINK_NOFOLLOW：末段符号链接本身不跟随。 */
int vfs_access_path_ex(const char* path, int mode, bool follow_last) {
    if (!path) {
        return -WENKERNEL_EFAULT;
    }
    char abs[VFS_PATH_MAX];
    if (vfs_normalize(path, abs, sizeof(abs)) != 0) {
        return -WENKERNEL_ENOENT;
    }
    Inode in = {};
    const int rc = vfs_resolve_ex(abs, &in, follow_last);
    if (rc != 0) {
        return rc;
    }
    if (mode == 0) {
        return 0; /* F_OK：resolve 成功即存在 */
    }
    const bool want_r = (mode & 4) != 0;
    const bool want_w = (mode & 2) != 0;
    const bool want_x = (mode & 1) != 0;
    return vfs_permission(in, want_r, want_w, want_x);
}

int vfs_access_path(const char* path, int mode) {
    return vfs_access_path_ex(path, mode, true);
}

/* M13：上面两个 C 桥（wenkernel_vfs_sec_fd_create/wenkernel_vfs_sec_fd_obj）的实体。
 * 必须放在 namespace wenkernel::vfs 内——只有这里能看见匿名 namespace 的
 * FileObj/fileobj_alloc/fd_alloc/current_fds/fileobj_put/fd_get 与 KIND_* 枚举；
 * 全局 extern "C" 桥只做薄转发。 */
int vfs_sec_fd_create(void* obj, bool is_landlock, int obj_type) {
    if (obj == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    FileObj* fo = fileobj_alloc(is_landlock ? KIND_LANDLOCK : KIND_BPF);
    if (fo == nullptr) {
        return -WENKERNEL_EMFILE;
    }
    fo->sec_obj = obj;
    fo->sec_type = obj_type;
    const int fd = fd_alloc(current_fds(), fo);
    if (fd < 0) {
        fo->sec_obj = nullptr;
        fileobj_put(fo);
        return -WENKERNEL_EMFILE;
    }
    return fd;
}

void* vfs_sec_fd_obj(int fd, bool is_landlock) {
    FileObj* fo = static_cast<FileObj*>(fd_get(fd));
    if (fo == nullptr || !fo->used) {
        return nullptr;
    }
    if (is_landlock ? (fo->kind != KIND_LANDLOCK) : (fo->kind != KIND_BPF)) {
        return nullptr;
    }
    return fo->sec_obj;
}

/* M16.1：页缓存桥的公共入口——把 fd 解析成 (超级块, inode)。
 * 返回 nullptr 表示「该 fd 不走页缓存」（不是普通文件，或超级块没 attach），
 * 调用方按「写直达后端」语义退化：fsync 立即成功、fadvise/readahead 空操作、
 * mmap_page 返回 -EOPNOTSUPP 让 uspace 走老的逐页拷贝路径。 */
wenkernel_vfs_superblock* cache_target(int fd, uint64_t* out_ino) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo) return nullptr;
    if (fo->kind != KIND_FILE) return nullptr;
    Inode& in = fo->inode;
    if (!in.sb) return nullptr;
    if (!wenkernel::pcache::attached(in.sb)) return nullptr;
    if (out_ino) *out_ino = in.ino;
    return in.sb;
}

/* ---- M21：咨询文件锁的 fd 面 ----
 * fcntl/flock 的底座：把 fd 折算成（超级块, inode, 打开文件描述 token,
 * 当前偏移），再把 struct flock 的 (whence, start, len) 折算成绝对半开区间
 * [start, end)。锁表本身与冲突/拆分/合并逻辑在 kernel/fs/filelock.cpp。 */

/* 只有普通文件能加锁。管道/socket/设备/匿名对象没有可加锁的 inode，
 * 与 Linux 一致按 -EBADF 拒绝（Linux 对非普通文件是 -EBADF 或 -EINVAL）。 */
static int lock_fd_ident(int fd, FileObj** out_fo) {
    FileObj* fo = (FileObj*)fd_get(fd);
    if (!fo || fo->kind != KIND_FILE || fo->inode.sb == nullptr) return -WENKERNEL_EBADF;
    *out_fo = fo;
    return 0;
}

/* whence 折算 + 区间规范化。l_len == 0 表示「到文件尾并延伸到未来」，
 * 折算成 end = kLockEndInfinity；l_len < 0 是反向区间 [start+len, start)。 */
static int lock_fd_range(FileObj* fo, int whence, long long start, long long len,
                         uint64_t* out_start, uint64_t* out_end) {
    int64_t base = 0;
    switch (whence) {
    case 0: /* SEEK_SET */
        base = 0;
        break;
    case 1: /* SEEK_CUR */
        base = (int64_t)fo->offset;
        break;
    case 2: { /* SEEK_END：需要后端给 size */
        if (fo->inode.sb->ops == nullptr || fo->inode.sb->ops->getattr == nullptr) {
            return -WENKERNEL_EOPNOTSUPP;
        }
        wenkernel_vfs_attr attr{};
        const int rc = fo->inode.sb->ops->getattr(fo->inode.sb, fo->inode.ino, &attr);
        if (rc != 0) return rc;
        base = (int64_t)attr.size;
        break;
    }
    default:
        return -WENKERNEL_EINVAL;
    }
    int64_t abs = 0;
    if (__builtin_add_overflow(start, base, &abs)) return -WENKERNEL_EOVERFLOW;
    if (abs < 0) return -WENKERNEL_EINVAL;
    uint64_t s = (uint64_t)abs;
    uint64_t e;
    if (len > 0) {
        const uint64_t span = (uint64_t)len;
        if (span > kLockEndInfinity - s) return -WENKERNEL_EOVERFLOW;
        e = s + span;
    } else if (len < 0) {
        const uint64_t back = (uint64_t)0 - (uint64_t)len;
        if (back > s) return -WENKERNEL_EINVAL;
        e = s;
        s -= back;
    } else {
        if (s == kLockEndInfinity) return -WENKERNEL_EINVAL;
        e = kLockEndInfinity;
    }
    if (s >= e) return -WENKERNEL_EINVAL;
    *out_start = s;
    *out_end = e;
    return 0;
}

/* 锁属主：传统记录锁属主是线程组，OFD 锁与 flock 属主是打开文件描述 token。 */
static LockOwner lock_fd_owner(FileObj* fo, bool ofd) {
    LockOwner owner{};
    owner.pid = filelock_current_pid();
    if (ofd) {
        owner.ofd = fileobj_token_of(fo);
    } else {
        owner.tgid = filelock_current_tgid();
    }
    return owner;
}

static int filelock_fd_setlk(int fd, int type, int whence, long long start, long long len,
                             bool ofd, bool wait) {
    FileObj* fo = nullptr;
    int rc = lock_fd_ident(fd, &fo);
    if (rc != 0) return rc;
    uint64_t s = 0, e = 0;
    rc = lock_fd_range(fo, whence, start, len, &s, &e);
    if (rc != 0) return rc;
    return filelock_setlk(fo->inode.sb, fo->inode.ino, lock_fd_owner(fo, ofd), (uint8_t)type, s,
                          e, wait);
}

static int filelock_fd_getlk(int fd, int type, int whence, long long start, long long len,
                             bool ofd, int* out_type, long long* out_start,
                             long long* out_len, int* out_pid) {
    FileObj* fo = nullptr;
    int rc = lock_fd_ident(fd, &fo);
    if (rc != 0) return rc;
    uint64_t s = 0, e = 0;
    rc = lock_fd_range(fo, whence, start, len, &s, &e);
    if (rc != 0) return rc;
    uint8_t t = WENKERNEL_F_UNLCK;
    uint64_t hit_s = 0, hit_e = 0;
    int32_t pid = 0;
    rc = filelock_getlk(fo->inode.sb, fo->inode.ino, lock_fd_owner(fo, ofd), (uint8_t)type, s, e,
                        &t, &hit_s, &hit_e, &pid);
    if (rc != 0) return rc;
    if (out_type) *out_type = t;
    /* 回给用户态的区间一律是 SEEK_SET 绝对偏移；「到文件尾」用 l_len = 0 表达。 */
    if (out_start) *out_start = (long long)hit_s;
    if (out_len) *out_len = (hit_e == kLockEndInfinity) ? 0 : (long long)(hit_e - hit_s);
    if (out_pid) *out_pid = pid;
    return 0;
}

static int filelock_fd_flock(int fd, int op) {
    const int kAllowed = WENKERNEL_LOCK_SH | WENKERNEL_LOCK_EX | WENKERNEL_LOCK_NB |
                         WENKERNEL_LOCK_UN;
    if ((op & ~kAllowed) != 0) return -WENKERNEL_EINVAL;
    const bool unlock = (op & WENKERNEL_LOCK_UN) != 0;
    const bool shared = (op & WENKERNEL_LOCK_SH) != 0;
    const bool exclusive = (op & WENKERNEL_LOCK_EX) != 0;
    /* LOCK_SH 与 LOCK_EX 必须恰好给一个（LOCK_UN 时都不给）。 */
    if (!unlock && shared == exclusive) return -WENKERNEL_EINVAL;
    FileObj* fo = nullptr;
    const int rc = lock_fd_ident(fd, &fo);
    if (rc != 0) return rc;
    const uint8_t type =
        unlock ? WENKERNEL_F_UNLCK : (shared ? WENKERNEL_F_RDLCK : WENKERNEL_F_WRLCK);
    const bool wait = !unlock && (op & WENKERNEL_LOCK_NB) == 0;
    return filelock_flock(fo->inode.sb, fo->inode.ino, fileobj_token_of(fo),
                          filelock_current_pid(), type, wait);
}

} // namespace wenkernel::vfs

extern "C" int wenkernel_vfs_mount_root(void* sb) {
    return wenkernel::vfs::vfs_mount_root((wenkernel_vfs_superblock*)sb);
}

extern "C" int wenkernel_vfs_mount(const char* path, void* sb) {
    return wenkernel::vfs::vfs_mount(path, (wenkernel_vfs_superblock*)sb);
}

/* M10.11：卸载挂载点（umount2(2)）。 */
extern "C" int wenkernel_vfs_umount(const char* path) {
    return wenkernel::vfs::vfs_umount(path);
}

/* M30：umount2(MNT_DETACH)。 */
extern "C" int wenkernel_vfs_umount_lazy(const char* path) {
    return wenkernel::vfs::vfs_umount_lazy(path);
}

/* M30：bind 挂载（mount --bind / mount --rbind）。src 可以是文件。 */
extern "C" int wenkernel_vfs_bind_mount(const char* src, const char* dst, int recursive) {
    return wenkernel::vfs::vfs_bind_mount(src, dst, recursive != 0);
}

/* M30：MS_MOVE。src 必须是挂载点。 */
extern "C" int wenkernel_vfs_move_mount_path(const char* src, const char* dst) {
    return wenkernel::vfs::vfs_move_mount_path(src, dst);
}

/* M30：挂载传播属性。prop = 0 private / 1 shared / 2 slave / 3 unbindable。 */
extern "C" int wenkernel_vfs_set_propagation(const char* path, unsigned prop, int recursive) {
    return wenkernel::vfs::vfs_set_propagation(path, (uint32_t)prop, recursive != 0);
}

extern "C" long wenkernel_vfs_open(const char* path, unsigned long flags, unsigned long mode) {
    int fd = -1;
    bool created = false;
    int rc = wenkernel::vfs::vfs_open(path, (uint32_t)flags, &fd, &created);
    if (rc != 0) {
        return (long)rc;
    }
    /* M10.13：O_CREAT 且本次确实新建了文件时才按 Linux 语义落 mode
     * （调用方已应用 umask）。旧实现只看 O_CREAT，打开已存在文件也会
     * 顺手 chmod，可能把 0600 改成 0666（或反过来收紧）。 */
    if (created && (flags & WENKERNEL_O_CREAT) && (mode & 0xFFFu)) {
        struct wenkernel_vfs_setattr sa = {};
        sa.valid = WENKERNEL_ATTR_MODE;
        sa.mode = mode & 0xFFFu;
        (void)wenkernel::vfs::vfs_setattr(path, &sa, true);
    }
    /* M33：新建的普通文件继承父目录的默认 ACL（Linux posix_acl_create）。 */
    if (created) {
        char pdir[wenkernel::vfs::VFS_PATH_MAX];
        const char* base = wenkernel::vfs::split_parent(path, pdir, sizeof(pdir));
        if (base[0]) wenkernel::vfs::acl_inherit_child(pdir, path, false);
    }
    return (long)fd;
}

extern "C" long wenkernel_vfs_read(long fd, void* buf, unsigned long len) {
    const long rc = (long)wenkernel::vfs::vfs_read((int)fd, buf, len);
    /* M13：/proc/<pid>/io 的 rchar/syscr 记账（Linux 语义：只记成功的搬运量）。 */
    wenkernel::sched::Task* const t = wenkernel::sched::current();
    if (t != nullptr) {
        t->io_rsys++;
        if (rc > 0) {
            t->io_rchar += (unsigned long long)rc;
            t->io_rbytes += (unsigned long long)rc;
        }
    }
    return rc;
}

extern "C" long wenkernel_vfs_write(long fd, const void* buf, unsigned long len) {
    const long rc = (long)wenkernel::vfs::vfs_write((int)fd, buf, len);
    wenkernel::sched::Task* const t = wenkernel::sched::current();
    if (t != nullptr) {
        t->io_wsys++;
        if (rc > 0) {
            t->io_wchar += (unsigned long long)rc;
            t->io_wbytes += (unsigned long long)rc;
        }
    }
    return rc;
}

extern "C" long wenkernel_vfs_close(long fd) {
    return (long)wenkernel::vfs::vfs_close((int)fd);
}

extern "C" long wenkernel_vfs_lseek(long fd, long off, long whence) {
    return (long)wenkernel::vfs::vfs_lseek((int)fd, (int64_t)off, (int)whence);
}

extern "C" int wenkernel_vfs_stat(const char* path, struct wenkernel_vfs_attr* out) {
    return wenkernel::vfs::vfs_stat(path, out);
}

/* M36：statfs 的 f_type 来源（Rust 侧 fill_statfs 调用）。 */
extern "C" int wenkernel_vfs_fs_magic(const char* path, unsigned long long* out) {
    uint64_t magic = 0;
    const int rc = wenkernel::vfs::vfs_fs_magic(path, &magic);
    if (rc != 0) return rc;
    if (out) *out = magic;
    return 0;
}

extern "C" int wenkernel_vfs_fd_fs_magic(long fd, unsigned long long* out) {
    uint64_t magic = 0;
    const int rc = wenkernel::vfs::vfs_fd_fs_magic((int)fd, &magic);
    if (rc != 0) return rc;
    if (out) *out = magic;
    return 0;
}

/* M36：挂载 ID 桥（statx 的 STATX_MNT_ID；与 name_to_handle_at 同源）。 */
extern "C" int wenkernel_vfs_path_mnt_id(const char* path, unsigned long long* out) {
    uint64_t id = 1;
    const int rc = wenkernel::vfs::vfs_mnt_id_path(path, &id);
    if (rc != 0) return rc;
    if (out) *out = id;
    return 0;
}

extern "C" int wenkernel_vfs_fd_mnt_id(long fd, unsigned long long* out) {
    uint64_t id = 1;
    const int rc = wenkernel::vfs::vfs_mnt_id_fd((int)fd, &id);
    if (rc != 0) return rc;
    if (out) *out = id;
    return 0;
}

/* M10.21：access(2)/faccessat(2) 的真检查（实现在 wenkernel::vfs 内的
 * vfs_access_path，桥见下）。mode 位与 Linux 一致：F_OK=0（只查存在）、
 * X_OK=1、W_OK=2、R_OK=4。faccessat 的 AT_SYMLINK_NOFOLLOW 走
 * wenkernel_vfs_access_nofollow。 */
extern "C" int wenkernel_vfs_access(const char* path, int mode) {
    return wenkernel::vfs::vfs_access_path(path, mode);
}

extern "C" int wenkernel_vfs_access_nofollow(const char* path, int mode) {
    return wenkernel::vfs::vfs_access_path_ex(path, mode, false);
}

extern "C" int wenkernel_vfs_fstat(long fd, struct wenkernel_vfs_attr* out) {
    return wenkernel::vfs::vfs_fstat((int)fd, out);
}

/* M16.1：页缓存桥。见 vfs.h 的注释。 */
extern "C" int wenkernel_vfs_mmap_page(long fd, unsigned long long index, int want_write,
                                   unsigned long long* out_phys) {
    if (!out_phys) return -WENKERNEL_EINVAL;
    uint64_t ino = 0;
    wenkernel_vfs_superblock* sb = wenkernel::vfs::cache_target((int)fd, &ino);
    if (!sb) return -WENKERNEL_EOPNOTSUPP;
    uint64_t phys = 0;
    const int rc = wenkernel::pcache::map_page(sb, ino, (uint64_t)index, want_write != 0, &phys);
    if (rc != 0) return rc;
    *out_phys = phys;
    return 0;
}

extern "C" int wenkernel_vfs_unmap_page(long fd, unsigned long long phys) {
    uint64_t ino = 0;
    if (!wenkernel::vfs::cache_target((int)fd, &ino)) return 0;
    wenkernel::pcache::unmap_page((uint64_t)phys);
    return 0;
}

extern "C" int wenkernel_vfs_fsync(long fd) {
    uint64_t ino = 0;
    wenkernel_vfs_superblock* sb = wenkernel::vfs::cache_target((int)fd, &ino);
    if (!sb) return 0; /* 写直达后端：本次 write 已经落盘，同步是空操作 */
    return wenkernel::pcache::flush_inode(sb, ino);
}

extern "C" int wenkernel_vfs_msync(long fd, unsigned long long off, unsigned long long len,
                               int flags) {
    uint64_t ino = 0;
    wenkernel_vfs_superblock* sb = wenkernel::vfs::cache_target((int)fd, &ino);
    if (!sb) return 0;
    return wenkernel::pcache::msync(sb, ino, (uint64_t)off, (uint64_t)len, flags);
}

extern "C" int wenkernel_vfs_readahead(long fd, unsigned long long off, unsigned long long len) {
    uint64_t ino = 0;
    wenkernel_vfs_superblock* sb = wenkernel::vfs::cache_target((int)fd, &ino);
    if (!sb) return 0;
    return wenkernel::pcache::readahead(sb, ino, (uint64_t)off, (uint64_t)len);
}

extern "C" int wenkernel_vfs_fadvise(long fd, unsigned long long off, unsigned long long len,
                                 int advice) {
    uint64_t ino = 0;
    wenkernel_vfs_superblock* sb = wenkernel::vfs::cache_target((int)fd, &ino);
    if (!sb) return 0;
    if (advice == 3) return wenkernel::pcache::readahead(sb, ino, (uint64_t)off, (uint64_t)len);
    if (advice == 4) return wenkernel::pcache::discard(sb, ino, (uint64_t)off, (uint64_t)len);
    return 0; /* NORMAL/RANDOM/SEQUENTIAL/NOREUSE：只影响预读策略，当前无差别 */
}

extern "C" int wenkernel_vfs_truncate_cache(long fd, unsigned long long new_size) {
    uint64_t ino = 0;
    wenkernel_vfs_superblock* sb = wenkernel::vfs::cache_target((int)fd, &ino);
    if (!sb) return 0;
    wenkernel::pcache::truncate(sb, ino, (uint64_t)new_size);
    return 0;
}

extern "C" int wenkernel_vfs_sync_all(void) {
    return wenkernel::pcache::flush_all();
}

extern "C" long wenkernel_vfs_socket_alloc(long socket_id) {
    return wenkernel::vfs::vfs_socket_alloc((int)socket_id);
}

extern "C" long wenkernel_vfs_socket_id(long fd) {
    return wenkernel::vfs::vfs_socket_id((int)fd);
}

extern "C" long wenkernel_vfs_epoll_slot(long fd) {
    return wenkernel::vfs::vfs_epoll_slot((int)fd);
}

extern "C" long wenkernel_vfs_getfl(long fd) {
    return wenkernel::vfs::vfs_getfl((int)fd);
}

extern "C" long wenkernel_vfs_setfl(long fd, unsigned long flags) {
    return wenkernel::vfs::vfs_setfl((int)fd, (uint32_t)flags);
}

extern "C" long wenkernel_vfs_poll(long fd, unsigned long events) {
    return wenkernel::vfs::vfs_poll((int)fd, (uint32_t)events);
}

extern "C" long wenkernel_vfs_dup_from(long fd, long minfd) {
    return wenkernel::vfs::vfs_dup_from(fd, minfd);
}

extern "C" long wenkernel_vfs_getdents(long fd, unsigned long index, char* name_out,
                                   unsigned long long* out_ino, unsigned* out_type) {
    return (long)wenkernel::vfs::vfs_getdents_fd((int)fd, index, name_out,
                                             (uint64_t*)out_ino, (uint32_t*)out_type);
}

extern "C" int wenkernel_vfs_mkdir(const char* path) {
    return wenkernel::vfs::vfs_create(path, WENKERNEL_NODE_DIR);
}

/* M33：POSIX ACL 启动自测入口（与其它后端 selftest 一样由 kmain 的表驱动）。 */
extern "C" int wenkernel_acl_selftest(void) {
    return wenkernel::vfs::acl_selftest();
}

/* M10.13：带 mode 的 mkdir（sys_mkdir/mkdirat 用，mode 已应用 umask）。 */
extern "C" int wenkernel_vfs_mkdir_mode(const char* path, unsigned mode) {
    return wenkernel::vfs::vfs_mkdir_mode(path, (uint32_t)mode);
}

/* M10.12：mknod（syscall.rs 使用）。 */
extern "C" int wenkernel_vfs_mknod(const char* path, unsigned mode, unsigned long long rdev) {
    return wenkernel::vfs::vfs_mknod(path, (uint32_t)mode, (uint64_t)rdev);
}

/* M10.12：创建 epoll 实例 fd（syscall.rs 使用）。 */
extern "C" int wenkernel_vfs_epollfd_create(void) {
    int fd = -1;
    int rc = wenkernel::vfs::vfs_epollfd_create(&fd);
    if (rc != 0) return rc;
    return fd;
}

/* eventfd(2)/eventfd2(2)：syscall.rs 使用。 */
extern "C" int wenkernel_vfs_eventfd(unsigned initval, int flags, int* out_fd) {
    return wenkernel::vfs::vfs_eventfd(initval, flags, out_fd);
}

/* M22：pty 主/从 fd 桥（syscall.rs 的 open 特判使用）。 */
extern "C" int wenkernel_vfs_pty_alloc(int pty_slot, int is_master, unsigned flags,
                                       int* out_fd) {
    return wenkernel::vfs::vfs_pty_alloc(pty_slot, is_master != 0,
                                         static_cast<uint32_t>(flags), out_fd);
}

extern "C" int wenkernel_vfs_fd_pty(long fd, int* out_slot, int* out_is_master) {
    return wenkernel::vfs::vfs_fd_pty(static_cast<int>(fd), out_slot, out_is_master);
}

/* M18：userfaultfd(2) 与 UFFDIO_* ioctl（syscall.rs 使用）。 */
extern "C" int wenkernel_vfs_userfaultfd(int flags, int* out_fd) {
    return wenkernel::vfs::vfs_userfaultfd(flags, out_fd);
}

extern "C" long long wenkernel_uffd_ioctl(int fd, unsigned req, unsigned long long arg) {
    return wenkernel::vfs::vfs_uffd_ioctl(fd, req, arg);
}

/* M15：timerfd(2) 三件套 + signalfd(2)（syscall.rs 使用）。 */
extern "C" int wenkernel_vfs_timerfd_create(int clockid, int flags, int* out_fd) {
    return wenkernel::vfs::vfs_timerfd_create(clockid, flags, out_fd);
}

extern "C" int wenkernel_vfs_timerfd_settime(long fd, int flags,
                                         unsigned long long value_ns,
                                         unsigned long long interval_ns,
                                         unsigned long long* out_value_ns,
                                         unsigned long long* out_interval_ns) {
    /* 桥参数用 unsigned long long（跨 C/Rust 边界固定宽度），内核内部用
     * uint64_t；两者在 x86_64 上是不同的类型（unsigned long），指针不能隐式
     * 互换，必须像上面的 getdents 桥一样显式转换。 */
    return wenkernel::vfs::vfs_timerfd_settime(static_cast<int>(fd), flags, value_ns,
                                           interval_ns, (uint64_t*)out_value_ns,
                                           (uint64_t*)out_interval_ns);
}

extern "C" int wenkernel_vfs_timerfd_gettime(long fd,
                                         unsigned long long* value_ns,
                                         unsigned long long* interval_ns) {
    return wenkernel::vfs::vfs_timerfd_gettime(static_cast<int>(fd), (uint64_t*)value_ns,
                                           (uint64_t*)interval_ns);
}

extern "C" int wenkernel_vfs_signalfd_create(unsigned long long mask, int flags,
                                         int* out_fd) {
    return wenkernel::vfs::vfs_signalfd_create(mask, flags, out_fd);
}

extern "C" int wenkernel_vfs_signalfd_set_mask(long fd, unsigned long long mask) {
    return wenkernel::vfs::vfs_signalfd_set_mask(static_cast<int>(fd), mask);
}

/* M15：inotify 桥。add_watch/rm_watch 的 fd 是 VFS fd（不是实例槽号），
 * 由这三个包装把 fd 换成 FileObj::inotify_slot 再交给 inotify.cpp。 */
extern "C" int wenkernel_vfs_inotify_create(int flags, int* out_fd) {
    return wenkernel::vfs::vfs_inotify_create(flags, out_fd);
}

extern "C" int wenkernel_vfs_inotify_add_watch(long fd, const char* path,
                                           unsigned mask, int* out_wd) {
    return wenkernel::vfs::vfs_inotify_add_watch(static_cast<int>(fd), path, mask,
                                             out_wd);
}

extern "C" int wenkernel_vfs_inotify_rm_watch(long fd, int wd) {
    return wenkernel::vfs::vfs_inotify_rm_watch(static_cast<int>(fd), wd);
}

/* M15 第十四批：新 mount API 桥。 */
extern "C" int wenkernel_vfs_fsopen(const char* fstype, unsigned flags, int* out_fd) {
    return wenkernel::vfs::vfs_fsopen(fstype, static_cast<uint32_t>(flags), out_fd);
}

extern "C" int wenkernel_vfs_fsconfig(long fd, int cmd, const char* key,
                                 const char* value) {
    return wenkernel::vfs::vfs_fsconfig(static_cast<int>(fd), cmd, key, value);
}

extern "C" int wenkernel_vfs_fsctx_get(long fd, int what, char* out, int cap) {
    return wenkernel::vfs::vfs_fsctx_get(static_cast<int>(fd), what, out, cap);
}

extern "C" int wenkernel_vfs_fsmount(long ctx_fd, void* sb, unsigned attr_set,
                                int* out_fd) {
    return wenkernel::vfs::vfs_fsmount(static_cast<int>(ctx_fd), sb,
                                   static_cast<uint32_t>(attr_set), out_fd);
}

extern "C" int wenkernel_vfs_move_mount(long mfd, const char* target) {
    return wenkernel::vfs::vfs_move_mount(static_cast<int>(mfd), target);
}

extern "C" int wenkernel_vfs_open_tree_fd(const char* path, int clone, int* out_fd) {
    return wenkernel::vfs::vfs_open_tree_fd(path, clone, out_fd);
}

extern "C" int wenkernel_vfs_mount_setattr(long mfd, unsigned attr_set,
                                      unsigned attr_clr, unsigned propagation,
                                      int recursive) {
    return wenkernel::vfs::vfs_mount_setattr(static_cast<int>(mfd), attr_set,
                                         attr_clr, propagation, recursive != 0);
}

/* M15 第十三批：file handle 桥。 */
/* M15 batch 15: io_uring bridges. */
extern "C" int wenkernel_vfs_iouring_create(unsigned entries, unsigned char* params,
                                        int* out_fd) {
    return wenkernel::vfs::vfs_iouring_create(entries, params, out_fd);
}

extern "C" int wenkernel_vfs_iouring_enter(long fd, unsigned to_submit,
                                       unsigned min_complete, unsigned flags) {
    return wenkernel::vfs::vfs_iouring_enter(fd, to_submit, min_complete, flags);
}

extern "C" int wenkernel_vfs_iouring_register(long fd, unsigned opcode,
                                          const void* arg, unsigned nr) {
    return wenkernel::vfs::vfs_iouring_register(fd, opcode, arg, nr);
}

extern "C" int wenkernel_vfs_iouring_mmap_resolve(long fd, unsigned long long offset,
                                              unsigned long long size,
                                              unsigned long long* out_pages,
                                              unsigned long long max_pages) {
    return wenkernel::vfs::vfs_iouring_mmap_resolve(fd, offset, size, (uint64_t*)out_pages,
                                                max_pages);
}

extern "C" int wenkernel_vfs_name_to_handle_at(const char* path, unsigned char* out,
                                          int* handle_bytes, int* mount_id) {
    return wenkernel::vfs::vfs_name_to_handle_at(path, out, handle_bytes, mount_id);
}

extern "C" int wenkernel_vfs_open_by_handle_at(const unsigned char* handle,
                                          int handle_len, int flags,
                                          int* out_fd) {
    return wenkernel::vfs::vfs_open_by_handle_at(handle, handle_len, flags, out_fd);
}

/* M15 第十二批：fanotify 桥。FAN_NONBLOCK 与 VFS 的 O_NONBLOCK 不同号位，
 * 由 vfs_fanotify_create 负责换算。 */
extern "C" int wenkernel_vfs_fanotify_create(unsigned flags, int event_f_flags,
                                         int* out_fd) {
    return wenkernel::vfs::vfs_fanotify_create(static_cast<int>(flags),
                                           event_f_flags, out_fd);
}

extern "C" int wenkernel_vfs_fanotify_mark(long fd, unsigned flags,
                                       unsigned long long mask,
                                       const char* path, int* out_wd) {
    return wenkernel::vfs::vfs_fanotify_mark(static_cast<int>(fd),
                                         static_cast<uint32_t>(flags), mask,
                                         path, out_wd);
}

/* M15 第四批：pidfd 桥。 */
extern "C" int wenkernel_vfs_pidfd_open(long pid, int flags, int* out_fd) {
    return wenkernel::vfs::vfs_pidfd_open(pid, flags, out_fd);
}

extern "C" long wenkernel_vfs_pidfd_pid(long fd, long* out_pid) {
    return wenkernel::vfs::vfs_pidfd_pid(fd, out_pid);
}

/* M15 第六批：POSIX 消息队列桥（队列记账在 kernel/ipc/mqueue.cpp）。 */
extern "C" int wenkernel_vfs_mqueue_open(const char* name, long long oflag,
                                     const void* attr, long long attr_len,
                                     int* out_fd) {
    return wenkernel::vfs::vfs_mqueue_open(name, oflag, attr, attr_len, out_fd);
}
extern "C" int wenkernel_vfs_mqueue_unlink(const char* name) {
    return wenkernel::ipc::mqueue_unlink(name);
}
extern "C" long long wenkernel_vfs_mqueue_send(long fd, const void* data,
                                           unsigned long long len,
                                           unsigned long long prio) {
    return wenkernel::vfs::vfs_mqueue_send(fd, data, len, prio);
}
extern "C" long long wenkernel_vfs_mqueue_receive(long fd, void* out,
                                              unsigned long long cap,
                                              unsigned long long* out_len,
                                              unsigned long long* out_prio) {
    return wenkernel::vfs::vfs_mqueue_receive(fd, out, cap, out_len, out_prio);
}
extern "C" int wenkernel_vfs_mqueue_getattr(long fd, void* out, long long out_len) {
    return wenkernel::vfs::vfs_mqueue_getattr(fd, out, out_len);
}
extern "C" int wenkernel_vfs_mqueue_setattr(long fd, const void* attr,
                                        long long attr_len) {
    return wenkernel::vfs::vfs_mqueue_setattr(fd, attr, attr_len);
}
extern "C" int wenkernel_vfs_mqueue_notify(long fd, long long notify,
                                       long long signo) {
    return wenkernel::vfs::vfs_mqueue_notify(fd, notify, signo);
}
extern "C" long wenkernel_vfs_pidfd_getfd(long pidfd, long target_fd) {
    return wenkernel::vfs::vfs_pidfd_getfd(pidfd, target_fd);
}

/* M10.12：查询 fd 的 FileKind（epoll ctl/close 校验用，防 fd 复用串扰）。 */
extern "C" long wenkernel_vfs_fd_kind(long fd) {
    return wenkernel::vfs::vfs_fd_kind(fd);
}

extern "C" long wenkernel_vfs_write_path(const char* path, const void* buf, unsigned long len) {
    int fd = -1;
    int rc = wenkernel::vfs::vfs_open(path, WENKERNEL_O_CREAT | WENKERNEL_O_RDWR, &fd);
    if (rc != 0) return (long)rc;
    long n = (long)wenkernel::vfs::vfs_write(fd, buf, len);
    wenkernel::vfs::vfs_close(fd);
    return n;
}

/* ---- M10.2：符号链接的 C 桥（syscall.rs 使用） ---- */

extern "C" int wenkernel_vfs_symlink(const char* target, const char* linkpath) {
    return wenkernel::vfs::vfs_symlink(target, linkpath);
}

extern "C" long wenkernel_vfs_readlink(const char* path, char* buf, unsigned long bufsz) {
    return wenkernel::vfs::vfs_readlink(path, buf, bufsz);
}

extern "C" int wenkernel_vfs_lstat(const char* path, struct wenkernel_vfs_attr* out) {
    return wenkernel::vfs::vfs_lstat(path, out);
}

extern "C" int wenkernel_vfs_unlink(const char* path) {
    return wenkernel::vfs::vfs_unlink(path);
}

extern "C" int wenkernel_vfs_rmdir(const char* path) {
    return wenkernel::vfs::vfs_rmdir(path);
}

extern "C" int wenkernel_vfs_rename(const char* oldpath, const char* newpath, uint32_t flags) {
    return wenkernel::vfs::vfs_rename(oldpath, newpath, flags);
}

/* ---- M10.3：硬链接的 C 桥（syscall.rs 使用） ---- */

extern "C" int wenkernel_vfs_linkat(const char* oldpath, const char* newpath, uint64_t follow_last) {
    return wenkernel::vfs::vfs_link_ex(oldpath, newpath, follow_last != 0);
}

extern "C" int wenkernel_vfs_link(const char* oldpath, const char* newpath) {
    return wenkernel::vfs::vfs_link(oldpath, newpath);
}

/* ---- M10.3：当前工作目录的 C 桥 ---- */

extern "C" int wenkernel_vfs_setattr(const char* path, const struct wenkernel_vfs_setattr* req,
                                 uint64_t follow_last) {
    return wenkernel::vfs::vfs_setattr(path, req, follow_last != 0);
}

/* M16.1：memfd 密封桥（fcntl F_ADD_SEALS/F_GET_SEALS）。 */
extern "C" long wenkernel_uspace_has_writable_shared(const void* sb, unsigned long long ino);

extern "C" int wenkernel_vfs_get_seals(long fd) {
    wenkernel::vfs::FileObj* fo = (wenkernel::vfs::FileObj*)wenkernel::vfs::fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if (!fo->sealable && fo->seals == 0) return -WENKERNEL_EINVAL;
    return (int)fo->seals;
}

extern "C" int wenkernel_vfs_add_seals(long fd, unsigned int seals) {
    wenkernel::vfs::FileObj* fo = (wenkernel::vfs::FileObj*)wenkernel::vfs::fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    if ((seals & ~wenkernel::vfs::SEAL_ALL) != 0) return -WENKERNEL_EINVAL;
    /* 非 memfd（没开 MFD_ALLOW_SEALING）与已加 F_SEAL_SEAL 的描述都拒绝。 */
    if (!fo->sealable) return -WENKERNEL_EPERM;
    if ((fo->seals & wenkernel::vfs::SEAL_SEAL) != 0) return -WENKERNEL_EPERM;
    /* F_SEAL_WRITE 要求当前没有可写的共享映射（扫描当前进程页表中指向该
     * inode 页缓存的 PTE_SHARED|PTE_WRITE 叶项；命中返回 EBUSY）。 */
    if ((seals & wenkernel::vfs::SEAL_WRITE) != 0 &&
        wenkernel_uspace_has_writable_shared(fo->inode.sb, fo->inode.ino) > 0) {
        return -WENKERNEL_EBUSY;
    }
    fo->seals |= seals;
    return 0;
}

extern "C" int wenkernel_vfs_set_sealable(long fd) {
    wenkernel::vfs::FileObj* fo = (wenkernel::vfs::FileObj*)wenkernel::vfs::fd_get((int)fd);
    if (!fo) return -WENKERNEL_EBADF;
    fo->sealable = true;
    return 0;
}

extern "C" int wenkernel_vfs_fsetattr(long fd, const struct wenkernel_vfs_setattr* req) {
    return wenkernel::vfs::vfs_fsetattr((int)fd, req);
}

/* M13：扩展属性桥。 */
extern "C" int64_t wenkernel_vfs_getxattr(const char* path, const char* name, void* value,
                                      uint64_t size, uint64_t follow_last) {
    return wenkernel::vfs::vfs_getxattr(path, name, value, size, follow_last != 0);
}

extern "C" int64_t wenkernel_vfs_fgetxattr(long fd, const char* name, void* value, uint64_t size) {
    return wenkernel::vfs::vfs_fgetxattr((int)fd, name, value, size);
}

extern "C" int wenkernel_vfs_setxattr(const char* path, const char* name, const void* value,
                                  uint64_t size, uint32_t flags, uint64_t follow_last) {
    return wenkernel::vfs::vfs_setxattr(path, name, value, size, flags, follow_last != 0);
}

extern "C" int wenkernel_vfs_fsetxattr(long fd, const char* name, const void* value, uint64_t size,
                                    uint32_t flags) {
    return wenkernel::vfs::vfs_fsetxattr((int)fd, name, value, size, flags);
}

extern "C" int64_t wenkernel_vfs_listxattr(const char* path, char* out, uint64_t size,
                                        uint64_t follow_last) {
    return wenkernel::vfs::vfs_listxattr(path, out, size, follow_last != 0);
}

extern "C" int64_t wenkernel_vfs_flistxattr(long fd, char* out, uint64_t size) {
    return wenkernel::vfs::vfs_flistxattr((int)fd, out, size);
}

extern "C" int wenkernel_vfs_removexattr(const char* path, const char* name, uint64_t follow_last) {
    return wenkernel::vfs::vfs_removexattr(path, name, follow_last != 0);
}

extern "C" int wenkernel_vfs_fremovexattr(long fd, const char* name) {
    return wenkernel::vfs::vfs_fremovexattr((int)fd, name);
}

/* M13：把内核不透明句柄（bpf map/prog、landlock 规则集）包装成 fd。
 * obj_type 只对 KIND_BPF 有意义（1=map，2=prog），KIND_LANDLOCK 传 0。
 * 成功返回 fd（>=3），失败返回负 errno。 */
extern "C" int wenkernel_vfs_sec_fd_create(void* obj, int is_landlock, int obj_type) {
    return wenkernel::vfs::vfs_sec_fd_create(obj, is_landlock != 0, obj_type);
}

/* M13：取 fd 携带的安全句柄。类型不符返回 nullptr。 */
extern "C" void* wenkernel_vfs_sec_fd_obj(long fd, int is_landlock) {
    return wenkernel::vfs::vfs_sec_fd_obj((int)fd, is_landlock != 0);
}

/* M13：execve 用的文件凭证快照——权限位 + 属主 + security.capability 原始字节。
 * uspace.cpp 用它一次拿到「是否 setuid/setgid、属主是谁、带哪些 file caps」，
 * 不必直接依赖 security/caps.h 的内部结构。caps 不存在或读不到时 caplen=0。 */

extern "C" int wenkernel_vfs_exec_creds(const char* path, uint32_t* mode, uint32_t* uid,
                                    uint32_t* gid, void* capbuf, uint64_t capsz,
                                    uint64_t* caplen) {
    if (!path) return -WENKERNEL_EINVAL;
    if (caplen) *caplen = 0;
    struct wenkernel_vfs_attr a = {};
    int rc = wenkernel::vfs::vfs_stat(path, &a);
    if (rc != 0) return rc;
    if (mode) *mode = a.mode;
    if (uid) *uid = a.uid;
    if (gid) *gid = a.gid;
    if (!capbuf || capsz == 0) return 0;
    const int64_t n = wenkernel::vfs::vfs_getxattr(path, "security.capability", capbuf, capsz, true);
    if (n > 0 && caplen) *caplen = (uint64_t)n;
    return 0;
}

extern "C" int wenkernel_vfs_chdir(const char* path) {
    return wenkernel::vfs::vfs_chdir(path);
}

extern "C" int64_t wenkernel_vfs_getcwd(char* buf, uint64_t bufsz) {
    return wenkernel::vfs::vfs_getcwd(buf, bufsz);
}

/* M10.3：路径规范化桥（uspace.cpp 记录 exe 绝对路径用）。相对路径按当前
 * 任务 cwd 展开，折叠 '.'/'..' 与重复 '/'；成功返回 0，否则负 errno。
 * 纯文本处理，不检查路径是否存在。 */
extern "C" int wenkernel_vfs_normalize(const char* path, char* out, uint64_t outsz) {
    return wenkernel::vfs::vfs_normalize(path, out, outsz);
}

extern "C" int wenkernel_vfs_fchdir(long fd) {
    return wenkernel::vfs::vfs_fchdir((int)fd);
}

/* M28：chroot/pivot_root 桥。 */
extern "C" int wenkernel_vfs_chroot(const char* path) {
    return wenkernel::vfs::vfs_chroot(path);
}

extern "C" int wenkernel_vfs_pivot_root(const char* new_root, const char* put_old) {
    return wenkernel::vfs::vfs_pivot_root(new_root, put_old);
}

extern "C" int64_t wenkernel_vfs_fd_path(long fd, char* buf, uint64_t bufsz) {
    return wenkernel::vfs::vfs_fd_path((int)fd, buf, bufsz);
}

/* M24：按 fd 取超级块魔数与 inode 号，供 syscall.rs 判断 /dev/ttyN 对应
 * 哪个 VT。fd 0..2（console 占位）与非文件 fd 返回 -1，调用方回退 tty1。 */
extern "C" int wenkernel_vfs_fd_inode(long fd, uint64_t* out_magic, uint64_t* out_ino) {
    return wenkernel::vfs::vfs_fd_inode((int)fd, out_magic, out_ino);
}

extern "C" int wenkernel_vfs_fd_is_fb(long fd) {
    uint64_t magic = 0;
    uint64_t ino = 0;
    if (wenkernel_vfs_fd_inode(fd, &magic, &ino) != 0) {
        return 0;
    }
    return magic == 0x00001cd1ULL && wenkernel_devfs_fb_index(ino) == 1 ? 1 : 0;
}

extern "C" int wenkernel_vfs_fb_mmap_resolve(
    long fd, unsigned long long offset, unsigned long long size,
    unsigned long long* out_pa) {
    if (out_pa == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (!wenkernel_vfs_fd_is_fb(fd)) {
        return 0;
    }
    if (!wenkernel::fb::present()) {
        return -WENKERNEL_ENODEV;
    }
    const wenkernel::fb::Info* info = wenkernel::fb::info();
    if (info == nullptr || (info->phys & 0xFFFULL) != 0 ||
        (offset & 0xFFFULL) != 0 || offset > info->size ||
        size > info->size - offset) {
        return -WENKERNEL_EINVAL;
    }
    *out_pa = info->phys + offset;
    return 1;
}

/* M10.7：/proc/self/fd 的链接目标（含结尾 0 的长度；fd 未打开 -EBADF）。
 * 目标形态见 vfs_fd_link 注释。 */
extern "C" int64_t wenkernel_vfs_fd_link(long fd, char* buf, uint64_t bufsz) {
    return wenkernel::vfs::vfs_fd_link((int)fd, buf, bufsz);
}

/* M36：/proc/self/fdinfo/<fd> 的文本（长度不含结尾 0；失败负 errno）。 */
extern "C" int64_t wenkernel_vfs_fdinfo(long fd, char* buf, uint64_t bufsz) {
    return wenkernel::vfs::vfs_fdinfo_in((void* const*)wenkernel::vfs::current_fds(),
                                         (int)fd, buf, bufsz);
}

/* M10.7：按升序取当前任务第 index 个打开的 fd；越界返回 1。 */
extern "C" int64_t wenkernel_vfs_fd_nth(uint64_t index, long* out_fd) {
    int fd = 0;
    int64_t rc = wenkernel::vfs::vfs_fd_nth(index, &fd);
    if (rc == 0 && out_fd) *out_fd = fd;
    return rc;
}

/* ---- M8.6：每任务 fd 表的 C 桥（task.cpp / syscall.rs 使用） ---- */

extern "C" void wenkernel_vfs_task_fds_init(void** fds) {
    wenkernel::vfs::vfs_task_fds_init(fds);
}

extern "C" void wenkernel_vfs_task_fds_fork(void* const* parent, void** child) {
    wenkernel::vfs::vfs_task_fds_fork(parent, child);
}

extern "C" void wenkernel_vfs_task_fds_release(void** fds) {
    wenkernel::vfs::vfs_task_fds_release(fds);
}

extern "C" long wenkernel_vfs_dup(long fd) {
    return wenkernel::vfs::vfs_dup(fd);
}

extern "C" long wenkernel_vfs_dup2(long oldfd, long newfd) {
    return wenkernel::vfs::vfs_dup2(oldfd, newfd);
}

extern "C" int wenkernel_vfs_memfd_alloc(int* out_fd) {
    return wenkernel::vfs::vfs_memfd_alloc(out_fd);
}

extern "C" int wenkernel_vfs_fd_get_cloexec(long fd) {
    if (fd < 0 || fd >= wenkernel::vfs::FDS_MAX) return -WENKERNEL_EBADF;
    const unsigned long long flags = wenkernel::vfs::fd_lock_acquire();
    const void* p = wenkernel::vfs::current_fds()[fd];
    const int v = p ? (wenkernel::vfs::cloexec_test(wenkernel::vfs::current_cloexec(), (int)fd) ? 1 : 0) : -WENKERNEL_EBADF;
    wenkernel::vfs::fd_lock_release(flags);
    return v;
}

extern "C" int wenkernel_vfs_fd_set_cloexec(long fd, int on) {
    if (fd < 0 || fd >= wenkernel::vfs::FDS_MAX) return -WENKERNEL_EBADF;
    const unsigned long long flags = wenkernel::vfs::fd_lock_acquire();
    const void* p = wenkernel::vfs::current_fds()[fd];
    if (!p) {
        wenkernel::vfs::fd_lock_release(flags);
        return -WENKERNEL_EBADF;
    }
    wenkernel::vfs::cloexec_set(wenkernel::vfs::current_cloexec(), (int)fd, on != 0);
    wenkernel::vfs::fd_lock_release(flags);
    return 0;
}

extern "C" int wenkernel_vfs_set_cloexec_range(long first, long last) {
    if (first < 0) first = 0;
    if (last >= wenkernel::vfs::FDS_MAX) last = wenkernel::vfs::FDS_MAX - 1;
    if (first > last) return 0;
    const unsigned long long flags = wenkernel::vfs::fd_lock_acquire();
    void** fds = wenkernel::vfs::current_fds();
    unsigned long long* bits = wenkernel::vfs::current_cloexec();
    for (long i = first; i <= last; ++i) {
        if (fds[i]) wenkernel::vfs::cloexec_set(bits, (int)i, true);
    }
    wenkernel::vfs::fd_lock_release(flags);
    return 0;
}

extern "C" int wenkernel_vfs_close_cloexec(void) {
    for (long i = 0; i < (long)wenkernel::vfs::FDS_MAX; ++i) {
        bool close_it = false;
        const unsigned long long flags = wenkernel::vfs::fd_lock_acquire();
        void** fds = wenkernel::vfs::current_fds();
        unsigned long long* bits = wenkernel::vfs::current_cloexec();
        if (fds[i] && wenkernel::vfs::cloexec_test(bits, (int)i)) {
            wenkernel::vfs::cloexec_set(bits, (int)i, false);
            close_it = true;
            if (i == 0) {
                serial_write_str("[vfs] execve CLOEXEC closes fd 0\r\n");
            }
        }
        wenkernel::vfs::fd_lock_release(flags);
        if (close_it) wenkernel::vfs::vfs_close((int)i);
    }
    return 0;
}

extern "C" long wenkernel_vfs_pipe(long* out2) {
    return wenkernel::vfs::vfs_pipe(out2);
}


/* M15 第八批：tee(2) 桥。 */
extern "C" long wenkernel_vfs_pipe_tee(long in_fd, long out_fd, unsigned long long len) {
    return wenkernel::vfs::vfs_pipe_tee(in_fd, out_fd, len);
}
/* ---- M12.1：挂载命名空间表 ---- */

extern "C" void* wenkernel_vfs_default_mounts() {
    return &wenkernel::vfs::g_default_mounts;
}

extern "C" void* wenkernel_vfs_mounts_clone(void* src) {
    using namespace wenkernel::vfs;
    const VfsMountTable* from = src ? static_cast<const VfsMountTable*>(src)
                                    : &g_default_mounts;
    for (int i = 0; i < MAX_MOUNT_TABLES; ++i) {
        if (!g_mount_table_used[i]) {
            g_mount_table_used[i] = true;
            g_mount_tables[i] = *from;
            return &g_mount_tables[i];
        }
    }
    return nullptr;
}

extern "C" void wenkernel_vfs_mounts_release(void* table) {
    using namespace wenkernel::vfs;
    VfsMountTable* t = static_cast<VfsMountTable*>(table);
    for (int i = 0; i < MAX_MOUNT_TABLES; ++i) {
        if (&g_mount_tables[i] == t) {
            g_mount_table_used[i] = false;
            return;
        }
    }
}

/* setns(2)：读 KIND_NSFS fd 的（类型, id）。非命名空间 fd 返回 -EINVAL。 */
extern "C" long wenkernel_vfs_fd_ns_info(long fd, int* out_kind, unsigned long long* out_id) {
    using namespace wenkernel::vfs;
    FileObj* fo = static_cast<FileObj*>(fd_get(static_cast<int>(fd)));
    if (!fo || fo->kind != KIND_NSFS) return -22;
    if (out_kind) *out_kind = fo->ns_kind;
    if (out_id) *out_id = fo->ns_id;
    return 0;
}


/* ---- M13：/proc/<pid>/mountinfo 文本 ----
 * 采用 Linux 第 5 版格式（字段以空格分隔）：
 *   <id> <parent_id> <major>:<minor> <root> <mountpoint> <options> [optional...] - <fstype> <source> <superopts>
 * M30 起：id 稳定（根挂载 = 1，挂载槽 i = i + 2），parent_id 按挂载点的
 * (superblock, inode) 反查真实父挂载（不再是恒 0）；shared:N / master:N /
 * unbindable 作为可选项输出，unsupported/传播语义的简化记在
 * docs/m10_compat.md。设备号统一 1:0（与 stat 的 st_dev 一致）；bind 挂载的
 * root 字段记录源在子文件系统内的路径；source 对内存文件系统为 none。 */
static const char* mount_fstype_name(uint64_t magic) {
    switch (magic) {
    /* M36：伪文件系统改用 Linux 标准 magic（systemd/udev 靠 statfs 判定）。 */
    case 0x0000000000009fa0ull: return "proc";       /* PROC_SUPER_MAGIC */
    case 0x0000000062656572ull: return "sysfs";      /* SYSFS_MAGIC */
    case 0x0000000000001cd1ull: return "devtmpfs";   /* DEVTMPFS_MAGIC */
    case 0x0000000063677270ull: return "cgroup2";    /* CGROUP2_SUPER_MAGIC */
    case 0x000000000027e0ebull: return "cgroup";     /* CGROUP_SUPER_MAGIC */
    case 0x0000000001021994ull: return "tmpfs";      /* TMPFS_MAGIC */
    /* 兼容旧镜像/旧自测里可能残留的自定义值。 */
    case 0x57454E4F53465331ull: return "tmpfs";
    case 0x57454E4F5350524Full: return "proc";
    case 0x57454E4F53444556ull: return "devtmpfs";
    case 0x57454E4F53535953ull: return "sysfs";
    case 0x57454E4B45524E46ull: return "fuse";       /* fuse.rs FUSE_MAGIC */
    case 0x000000000000EF53ull: return "ext2";       /* ext2.rs EXT2_MAGIC */
    case 0x0000000073717368ull: return "squashfs";   /* SQUASHFS_MAGIC */
    case 0x00000000794c7630ull: return "overlay";    /* OVERLAYFS_SUPER_MAGIC */
    default:                    return "unknown";
    }
}

/* 无符号十进制写进 out（不带 NUL），返回写入字节数；0 = 放不下。 */
static unsigned long fmt_u32_dec(char* out, unsigned long cap, uint32_t v) {
    char tmp[12];
    int k = 0;
    if (v == 0) tmp[k++] = '0';
    while (v != 0 && k < (int)sizeof(tmp)) {
        tmp[k++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    }
    if ((unsigned long)k > cap) return 0;
    for (int i = 0; i < k; ++i) out[i] = tmp[k - 1 - i];
    return (unsigned long)k;
}

/* M30：把可选的传播标签写进 opt（" shared:N" / " master:N" / " unbindable"）。
 * 返回写入长度，0 表示没有标签。 */
static unsigned long fmt_prop_tag(char* opt, unsigned long cap, uint32_t prop, uint32_t group) {
    using namespace wenkernel::vfs;
    if (prop == WENKERNEL_PROP_UNBINDABLE) {
        if (cap < 11) return 0;
        const char* s = " unbindable";
        unsigned long i = 0;
        while (s[i]) { opt[i] = s[i]; ++i; }
        return i;
    }
    if (group == 0) return 0;
    const char* name = nullptr;
    if (prop == WENKERNEL_PROP_SHARED) name = " shared:";
    else if (prop == WENKERNEL_PROP_SLAVE) name = " master:";
    if (!name) return 0;
    unsigned long n = 0;
    while (name[n]) {
        if (n + 1 >= cap) return 0;
        opt[n] = name[n];
        ++n;
    }
    unsigned long d = fmt_u32_dec(opt + n, cap - n, group);
    if (d == 0) return 0;
    return n + d;
}

/* M30：挂载点 mp 的父挂载 id —— 取路径上最近一层封套挂载（mp_path 是 mp 的
 * 真前缀且最长者），没有就是根挂载（id 1）。按路径判而不是按 (sb, ino) 判，
 * 因为 bind 之后多个挂载共享同一个 superblock，按 sb 追父会串味。 */
static int mountinfo_parent_id(void* table, const char* mp, int self, int fallback) {
    using namespace wenkernel::vfs;
    VfsMountTable* t = static_cast<VfsMountTable*>(table);
    if (t == nullptr || mp == nullptr) return fallback;
    int best = fallback;
    uint64_t best_len = 0;
    for (int i = 0; i < MAX_MOUNTS; ++i) {
        const Mount& m = t->m[i];
        if (i == self || !m.used || m.detached || !m.mp_path[0]) continue;
        if (str_eq(m.mp_path, mp)) continue;
        if (!path_is_under(mp, m.mp_path)) continue;
        uint64_t l = (uint64_t)str_len(m.mp_path);
        if (l > best_len) {
            best_len = l;
            best = i + 2;
        }
    }
    return best;
}

static long mountinfo_impl(void* table, char* buf, unsigned long len) {
    using namespace wenkernel::vfs;
    VfsMountTable* t = static_cast<VfsMountTable*>(table);
    if (t == nullptr || buf == nullptr || len == 0) {
        return -WENKERNEL_EINVAL;
    }
    char line[512];
    char opt[24];
    unsigned long n = 0;
    wenkernel_vfs_superblock* const root = t->root;
    /* M36：pivot_root 后任务根是全局路径前缀（如 /run/systemd/mount-rootfs）。
     * 当前进程看 mountinfo 时应看到前缀剥离后的根视图，且最顶层根挂载
     * 呈现为第 1 行（与 Linux 的 mount id/父子关系一致）。 */
    const char* view_root = (t == cur_table()) ? process_root() : "/";
    const bool shifted = view_root && view_root[0] == '/' && view_root[1] != '\0';
    int root_slot = -1;
    if (shifted) {
        for (int i = 0; i < MAX_MOUNTS; ++i) {
            if (t->m[i].used && !t->m[i].detached && t->m[i].mp_path[0]
                && str_eq(t->m[i].mp_path, view_root)) root_slot = i;
        }
    }
    if (root != nullptr) {
        const int root_id = root_slot >= 0 ? root_slot + 2 : 1;
        wenkernel_vfs_superblock* rfs = (root_slot >= 0 && t->m[root_slot].child)
                                            ? t->m[root_slot].child : root;
        const char* fs = mount_fstype_name(rfs->magic);
        unsigned long ol = root_slot >= 0
            ? fmt_prop_tag(opt, sizeof(opt), t->m[root_slot].prop, t->m[root_slot].peer_group)
            : fmt_prop_tag(opt, sizeof(opt), t->root_prop, t->root_group);
        opt[ol] = '\0';
        const char* root_path = (root_slot >= 0 && t->m[root_slot].root_path[0])
                                    ? t->m[root_slot].root_path : "/";
        unsigned long m = klog_format(line, sizeof(line), "%d 0 1:0 %s / rw%s - %s none rw\n",
                                     root_id, root_path, opt, fs);
        if (m == 0 || m >= sizeof(line)) return -WENKERNEL_EINVAL;
        if (n + m >= len) return -WENKERNEL_ENOSPC;
        for (unsigned long k = 0; k < m; ++k) buf[n++] = line[k];
    }
    for (int i = 0; i < MAX_MOUNTS; ++i) {
        if (!t->m[i].used || t->m[i].detached) continue;
        if (i == root_slot) continue;
        const char* fs = mount_fstype_name(t->m[i].child ? t->m[i].child->magic : 0);
        const char* mp = t->m[i].mp_path[0] ? t->m[i].mp_path : "/";
        int pid = mountinfo_parent_id(table, mp, i, root_slot >= 0 ? root_slot + 2 : 1);
        if (shifted && path_is_under(mp, view_root)) {
            const char* suf = path_suffix_of(mp, view_root);
            mp = (suf[0] == '\0') ? "/" : suf;
        }
        unsigned long ol = fmt_prop_tag(opt, sizeof(opt), t->m[i].prop, t->m[i].peer_group);
        opt[ol] = '\0';
        const char* root_path = t->m[i].root_path[0] ? t->m[i].root_path : "/";
        unsigned long m = klog_format(line, sizeof(line), "%d %d 1:0 %s %s rw%s - %s none rw\n",
                                     i + 2, pid, root_path, mp, opt, fs);
        if (m == 0 || m >= sizeof(line)) return -WENKERNEL_EINVAL;
        if (n + m >= len) return -WENKERNEL_ENOSPC;
        for (unsigned long k = 0; k < m; ++k) buf[n++] = line[k];
    }
    return (long)n;
}

extern "C" long wenkernel_vfs_mountinfo(char* buf, unsigned long len) {
    using namespace wenkernel::vfs;
    return mountinfo_impl(cur_table(), buf, len);
}

/* M28：按挂载表输出，供 /proc/<pid>/mountinfo 显示目标进程的视图。 */
extern "C" long wenkernel_vfs_mountinfo_table(void* table, char* buf, unsigned long len) {
    return mountinfo_impl(table, buf, len);
}

/* ---- M21：咨询文件锁（fcntl 的 F_GETLK/F_SETLK/F_SETLKW 与 OFD 变体、flock） ---- */

extern "C" int wenkernel_filelock_setlk(int fd, int type, int whence, long long start,
                                        long long len, int ofd, int wait) {
    return wenkernel::vfs::filelock_fd_setlk(fd, type, whence, start, len, ofd != 0, wait != 0);
}

extern "C" int wenkernel_filelock_getlk(int fd, int type, int whence, long long start,
                                        long long len, int ofd, int* out_type,
                                        long long* out_start, long long* out_len,
                                        int* out_pid) {
    return wenkernel::vfs::filelock_fd_getlk(fd, type, whence, start, len, ofd != 0, out_type,
                                             out_start, out_len, out_pid);
}

extern "C" int wenkernel_filelock_flock(int fd, int op) {
    return wenkernel::vfs::filelock_fd_flock(fd, op);
}
