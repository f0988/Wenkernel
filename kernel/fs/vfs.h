/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_VFS_H
#define WENKERNEL_KERNEL_FS_VFS_H

#include <stdint.h>
#include <stddef.h>

/* 路径分量最大长度（含结尾 0）。 */
#define WENKERNEL_VFS_NAME_MAX 256

/* 节点类型。 */
enum {
    WENKERNEL_NODE_NONE     = 0,
    WENKERNEL_NODE_FILE     = 1,
    WENKERNEL_NODE_DIR      = 2,
    WENKERNEL_NODE_CHARDEV  = 3,
    WENKERNEL_NODE_BLOCKDEV = 4,
    WENKERNEL_NODE_SYMLINK  = 5,
    WENKERNEL_NODE_SOCKET   = 6,
    /* M36：FIFO（systemd-initctl 等 socket unit 用 mkfifo 建 /run/initctl）。 */
    WENKERNEL_NODE_FIFO     = 7,
};

/* 打开标志（与 Linux O_* 对齐的子集）。 */
enum {
    WENKERNEL_O_RDONLY    = 0000000,
    WENKERNEL_O_WRONLY    = 0000001,
    WENKERNEL_O_RDWR      = 0000002,
    WENKERNEL_O_ACCMODE   = 0000003,
    WENKERNEL_O_CREAT     = 0000100,
    /* M34：O_EXCL 与 O_CREAT 同用时，已存在必须返回 EEXIST；O_NOFOLLOW
     * 让末段符号链接返回 ELOOP 而不是跟随。此前两位都被静默忽略。 */
    WENKERNEL_O_EXCL      = 0000200,
    WENKERNEL_O_TRUNC     = 0001000,
    WENKERNEL_O_APPEND    = 0002000,
    WENKERNEL_O_NONBLOCK  = 0004000,
    WENKERNEL_O_NOFOLLOW  = 0400000,
    /* M32：O_DIRECT —— 读写绕过页缓存，要求偏移/长度/用户缓冲按 512 字节
     * 对齐（Linux 同样以逻辑块大小为粒度，本内核块设备一律 512B 扇区）。
     * 语义是「尽量不经过缓存」：本内核的页缓存是写回缓存，若不清空就会
     * 读到旧数据，因此直读前先把该 inode 的脏页刷盘并整体失效。 */
    WENKERNEL_O_DIRECT    = 0040000,
    WENKERNEL_O_DIRECTORY = 00200000,
    /* Linux `__O_TMPFILE`（用户态 O_TMPFILE = 该位 | O_DIRECTORY）。
     * 本 VFS 不支持匿名临时文件：必须显式拒绝，否则 O_DIRECTORY 位会让
     * openat(dirfd, ".") 成功打开目录，apk 随后 write() 拿到 -EISDIR。 */
    WENKERNEL_O_TMPFILE   = 020000000,
    /* M36：O_PATH（010000000）——只取文件句柄，不检查读写权限；与
     * O_NOFOLLOW 同用时可以打开符号链接本身（systemd chaseat 回退路径依赖
     * 这个组合，否则 /etc/os-release 这种符号链接一律 -ELOOP）。 */
    WENKERNEL_O_PATH      = 010000000,
};

/* eventfd(2) 标志（与 Linux 数值一致）。 */
enum {
    WENKERNEL_EFD_SEMAPHORE = 0x00000001,
    WENKERNEL_EFD_NONBLOCK  = 0x00000800,
    WENKERNEL_EFD_CLOEXEC   = 0x00080000,
};

/* M15：timerfd 标志（uapi/linux/timerfd.h）。TFD_TIMER_ABSTIME 只对
 * timerfd_settime 有效；TFD_TIMER_CANCEL_ON_SET 需要 CLOCK_REALTIME 且
 * 本内核没有 RTC 变更通知源，调用方显式传它就按 -EINVAL 拒绝。 */
enum {
    WENKERNEL_TFD_TIMER_ABSTIME       = 0x00000001,
    WENKERNEL_TFD_TIMER_CANCEL_ON_SET = 0x00000002,
    WENKERNEL_TFD_NONBLOCK            = 00004000,
    WENKERNEL_TFD_CLOEXEC             = 02000000,
};

/* M15：signalfd 标志（uapi/linux/signalfd.h）。 */
enum {
    WENKERNEL_SFD_NONBLOCK = 00004000,
    WENKERNEL_SFD_CLOEXEC  = 02000000,
};

/* M15：inotify 标志（uapi/linux/inotify.h 的 IN_NONBLOCK/IN_CLOEXEC，
 * 与 O_NONBLOCK/O_CLOEXEC 同值）。 */
enum {
    WENKERNEL_IN_NONBLOCK = 00004000,
    WENKERNEL_IN_CLOEXEC  = 02000000,
};

/* M15 第四批：pidfd_open 的 flags（PIDFD_NONBLOCK 与 O_NONBLOCK 同值）。 */
enum {
    WENKERNEL_PIDFD_NONBLOCK = 00004000,
};

/* VFS 错误码（负 Linux errno 的绝对值）。 */
enum {
    WENKERNEL_EPERM       = 1,
    WENKERNEL_ENOENT      = 2,
    /* M13：/proc/<pid> 查不到目标任务。 */
    WENKERNEL_ESRCH       = 3,
    WENKERNEL_EINTR       = 4,
    WENKERNEL_EIO         = 5,
    /* M28：open() 一个 AF_UNIX socket 节点（/dev/log）。 */
    WENKERNEL_ENXIO       = 6,
    WENKERNEL_EBADF       = 9,
    WENKERNEL_EAGAIN      = 11,
    /* M15：SysV IPC/mlock 等需要明确的 ENOMEM（此前内核侧没有该名字）。 */
    WENKERNEL_ENOMEM      = 12,
    /* M10.21：mode 权限检查失败。 */
    WENKERNEL_EACCES      = 13,
    WENKERNEL_EFAULT      = 14,
    WENKERNEL_EBUSY       = 16,
    WENKERNEL_EEXIST      = 17,
    WENKERNEL_EXDEV       = 18,
    /* M11.8：evdev EVIOCREVOKE 之后旧描述符读写。 */
    WENKERNEL_ENODEV      = 19,
    WENKERNEL_ENOTDIR     = 20,
    WENKERNEL_EISDIR      = 21,
    WENKERNEL_EINVAL      = 22,
    WENKERNEL_EMFILE      = 24,
    /* M18：userfaultfd 对未注册区间/未知 UFFDIO 命令的 errno（Linux ENOTTY）。 */
    WENKERNEL_ENOTTY      = 25,
    /* M15：semop 的 sem_num 越界。 */
    WENKERNEL_EFBIG       = 27,
    WENKERNEL_ENOSPC      = 28,
    WENKERNEL_ESPIPE      = 29,
    WENKERNEL_EROFS       = 30,
    WENKERNEL_EPIPE       = 32,
    WENKERNEL_ERANGE      = 34,
    WENKERNEL_ENAMETOOLONG= 36,
    /* M21：文件锁表打满（或解锁需要拆分却无空槽）。Linux 同值。 */
    WENKERNEL_ENOLCK      = 37,
    WENKERNEL_ENOSYS      = 38,
    WENKERNEL_ENOTEMPTY   = 39,
    WENKERNEL_ELOOP       = 40,
    /* M15：msgrcv 在空队列上（IPC_NOWAIT 或轮转重试耗尽）。 */
    WENKERNEL_ENOMSG      = 42,
    WENKERNEL_EOVERFLOW   = 75,
    WENKERNEL_ENOTSOCK    = 88,
    WENKERNEL_EMSGSIZE    = 90,
    WENKERNEL_EPROTONOSUPPORT = 93,
    WENKERNEL_EOPNOTSUPP  = 95,
    WENKERNEL_EAFNOSUPPORT= 97,
    WENKERNEL_EADDRINUSE  = 98,
    WENKERNEL_EADDRNOTAVAIL = 99,
    WENKERNEL_ENETDOWN    = 100,
    WENKERNEL_ENETUNREACH = 101,
    WENKERNEL_ECONNRESET  = 104,
    WENKERNEL_ENOBUFS     = 105,
    WENKERNEL_EISCONN     = 106,
    WENKERNEL_ENOTCONN    = 107,
    WENKERNEL_ETIMEDOUT   = 110,
    WENKERNEL_ECONNREFUSED= 111,
    /* M15 第九批：密钥环（add_key/request_key/keyctl）。 */
    WENKERNEL_ENOKEY      = 126,
    WENKERNEL_EKEYREVOKED = 128,
    WENKERNEL_EKEYREJECTED= 129,
    /* M13：扩展属性不存在（Linux ENODATA=61）。 */
    WENKERNEL_ENODATA     = 61,
};

/* M13：setxattr 的 flags（与 Linux 数值一致）。 */
enum {
    WENKERNEL_XATTR_CREATE  = 0x1,
    WENKERNEL_XATTR_REPLACE = 0x2,
};

struct wenkernel_vfs_superblock;

/* 节点属性（POD，C++ 与 Rust 布局一致，共 96 字节）。
 * M10.4 起追加 uid/gid/rdev 与三个时间戳；追加在尾部以保持既有字段偏移不变，
 * 三处镜像（本文件、rust/wenkernel-sys/src/fsabi.rs、syscall.rs 的 VfsAttr）必须
 * 同步修改。时间戳的 sec 为有符号 Unix 秒（无 RTC 时以启动时刻为 0）。 */
struct wenkernel_vfs_attr {
    uint64_t ino;
    uint32_t type;
    uint32_t mode;
    uint64_t size;
    uint64_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint64_t rdev;        /* 设备号，Linux 老式编码 (major << 8) | minor */
    int64_t atime_sec;
    uint64_t atime_nsec;
    int64_t mtime_sec;
    uint64_t mtime_nsec;
    int64_t ctime_sec;
    uint64_t ctime_nsec;
};

/* M36：statfs(2) 需要的超级块身份。Linux 的 systemd/udev 用 f_type 判定
 * proc/sysfs/cgroup2/tmpfs，因此 magic 必须来自真实挂载的 sb，而不是写死
 * tmpfs。容量字段仍取全局 PMM（tmpfs 语义）；其它文件系统只保证 magic /
 * bsize / namelen 正确。 */
struct wenkernel_vfs_statfs {
    uint64_t magic;
    uint64_t bsize;
    uint64_t frsize;
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint64_t namelen;
};

/* M10.4：setattr 请求的有效位。ctime 不可显式设置——任何 setattr 成功都会
 * 由后端把它刷成当前时间（与 Linux 一致）。 */
enum {
    WENKERNEL_ATTR_MODE  = 0x01,
    WENKERNEL_ATTR_UID   = 0x02,
    WENKERNEL_ATTR_GID   = 0x04,
    WENKERNEL_ATTR_SIZE  = 0x08,
    WENKERNEL_ATTR_ATIME = 0x10,
    WENKERNEL_ATTR_MTIME = 0x20,
    WENKERNEL_ATTR_RDEV  = 0x40,
};

/* setattr 请求（POD，64 字节）。只有 valid 置位的字段被读取。 */
struct wenkernel_vfs_setattr {
    uint32_t valid;
    uint32_t mode;        /* 低 12 位：权限 + setuid/setgid/sticky */
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    int64_t atime_sec;
    uint64_t atime_nsec;
    int64_t mtime_sec;
    uint64_t mtime_nsec;
    uint64_t rdev;        /* 设备节点 rdev（老式 (major<<8)|minor 编码） */
};

/* 文件系统后端操作表（由各 FS 以 extern "C" 函数实现）。 */
struct wenkernel_vfs_inodeops {
    int (*lookup)(struct wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name,
                  uint64_t* out_ino, uint32_t* out_type);
    int (*getattr)(struct wenkernel_vfs_superblock* sb, uint64_t ino, struct wenkernel_vfs_attr* out);
    int64_t (*read)(struct wenkernel_vfs_superblock* sb, uint64_t ino, void* buf,
                    uint64_t off, uint64_t len);
    int64_t (*write)(struct wenkernel_vfs_superblock* sb, uint64_t ino, const void* buf,
                     uint64_t off, uint64_t len);
    int (*readdir)(struct wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index,
                   char* name_out, uint64_t* out_ino, uint32_t* out_type);
    int (*create)(struct wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name,
                  uint32_t type, uint64_t* out_ino);
    /* M10.2：从父目录摘除目录项（unlink/rmdir 共用）。只负责删除名字，
     * 类型校验（unlink 不得删目录）、非空校验（rmdir）、挂载点校验由 VFS 层
     * 统一完成；返回 0 或负 errno，名字不存在返回 -WENKERNEL_ENOENT。 */
    int (*unlink)(struct wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name);
    /* M10.3：硬链接——把已存在的 src_ino 以 name 再挂进 dir_ino。
     * 源必须是同一 superblock 的非目录节点（目录校验在 VFS 层做）；后端负责
     * 同名冲突（-WENKERNEL_EEXIST）与 nlink 计数。未实现的 FS 置 NULL。 */
    int (*link)(struct wenkernel_vfs_superblock* sb, uint64_t dir_ino, const char* name,
                uint64_t src_ino);
    /* M10.3：同一超级块内改名/移动（rename 系共用）。目标名已存在时由后端在
     * 同一把锁下原子替换（tmpfs 惰性删除，已打开的 fd 照旧可用）；flags 带
     * WENKERNEL_RENAME_NOREPLACE 时目标存在必须返回 -WENKERNEL_EEXIST。跨超级块的组合
     * 由 VFS 层先拦掉（-WENKERNEL_EXDEV），后端不必判。 */
    int (*rename)(struct wenkernel_vfs_superblock* sb, uint64_t olddir_ino, const char* oldname,
                  uint64_t newdir_ino, const char* newname, uint32_t flags);
    /* M10.4：修改节点属性（chmod/chown/truncate/utimens 共用）。只处理
     * req->valid 置位的字段；成功时后端负责把 ctime 刷成当前时间。
     * SIZE 位即 truncate/extend（扩展部分补 0）。对符号链接改 MODE 返回
     * -WENKERNEL_EOPNOTSUPP（Linux 同语义）。只读文件系统置 NULL，VFS 层
     * 统一返回 -WENKERNEL_EROFS。 */
    int (*setattr)(struct wenkernel_vfs_superblock* sb, uint64_t ino,
                   const struct wenkernel_vfs_setattr* req);
    /* M13：扩展属性（extended attributes）。name 必须是带命名空间的全名
     * （"security.capability"/"user.foo"…）。约定：
     * - getxattr：value 为 NULL 或 size 不足时只返回所需长度（不写）。
     * - setxattr：flags 用 WENKERNEL_XATTR_CREATE/REPLACE 约束。
     * - listxattr：一次返回全部 "name\0" 串接（index 由 VFS 层展开），
     *   out 为 NULL 或 size 不足时只返回所需字节数。
     * - removexattr：不存在返回 -WENKERNEL_ENODATA。
     * 不支持的文件系统置 NULL，VFS 层统一返回 -WENKERNEL_EOPNOTSUPP。 */
    int64_t (*getxattr)(struct wenkernel_vfs_superblock* sb, uint64_t ino, const char* name,
                        void* value, uint64_t size);
    int (*setxattr)(struct wenkernel_vfs_superblock* sb, uint64_t ino, const char* name,
                    const void* value, uint64_t size, uint32_t flags);
    int64_t (*listxattr)(struct wenkernel_vfs_superblock* sb, uint64_t ino, char* out,
                         uint64_t size);
    int (*removexattr)(struct wenkernel_vfs_superblock* sb, uint64_t ino, const char* name);
};

/* 超级块（POD）。root_ino 为根 inode 号。 */
struct wenkernel_vfs_superblock {
    uint64_t magic;
    void* fs_data;
    const struct wenkernel_vfs_inodeops* ops;
    uint64_t root_ino;
};

#ifdef __cplusplus

namespace wenkernel::vfs {

struct Inode {
    wenkernel_vfs_superblock* sb;
    uint64_t ino;
    uint32_t type;
};

struct File {
    Inode inode;
    uint64_t offset;
    uint32_t flags;
};

/* 初始化 VFS（清空挂载表与文件表）。 */
void vfs_init();

/* 将以 "/" 为根的文件系统挂载为根。 */
int vfs_mount_root(wenkernel_vfs_superblock* sb);

/* 将 path 处的目录挂载为 sb 的根。 */
int vfs_mount(const char* path, wenkernel_vfs_superblock* sb);

/* M30：挂载传播类型，与 mount(2) 的 MS_PRIVATE/MS_SHARED/MS_SLAVE/
 * MS_UNBINDABLE 一一对应。状态存在挂载表里并如实反映到 mountinfo；
 * shared/slave 带一个 peer 组号（0 = 无组）。 */
#define WENKERNEL_PROP_PRIVATE    0u
#define WENKERNEL_PROP_SHARED     1u
#define WENKERNEL_PROP_SLAVE      2u
#define WENKERNEL_PROP_UNBINDABLE 3u

/* M30：bind mount（MS_BIND）。把 src 解析到的 inode 原样再挂到 dst——
 * 目录配目录、文件配文件（不匹配时两个方向都 -WENKERNEL_ENOTDIR，
 * 与 Linux do_loopback 的 d_is_dir 比较一致），
 * dst 已经是挂载点则 -WENKERNEL_EBUSY。recursive（MS_REC）时把 src 子树里
 * 已存在的挂载点一并复刻到 dst 子树。成功返回 0。 */
int vfs_bind_mount(const char* src, const char* dst, bool recursive);

/* M30：mount --move（MS_MOVE）。src 必须是挂载点，dst 必须是已存在且不是
 * 挂载点的目录；成功后该挂载点连同子树整体搬到 dst。 */
int vfs_move_mount_path(const char* src, const char* dst);

/* M30：设置挂载传播类型。path 必须是挂载点本身，"/" 表示本命名空间根
 * （systemd 的 mount(NULL, "/", NULL, MS_REC|MS_SHARED, NULL) 走这条）；
 * recursive 时作用于 path 及其下全部挂载点（含根自身）。path 为 NULL 或不是
 * 挂载点、类型未知，均 -WENKERNEL_EINVAL（Linux 对非挂载点也是 EINVAL）。
 * 本命名空间的挂载新建时一律先为 private，与 Linux 一致。 */
int vfs_set_propagation(const char* path, uint32_t prop, bool recursive);

/* M30：传播是 vfs_mount/vfs_bind_mount 的内部步骤（按 peer 组把一次挂载事件
 * 复制到同名路径的其它 peer 上），不对外导出。 */

/* M10.11：卸载挂载点（umount2 的底座）。path 必须指向挂载点本身；
 * 有 fd 引用或嵌套挂载返回 -EBUSY；根不可卸载（-EINVAL）。 */
int vfs_umount(const char* path);
/* M30：umount2(MNT_DETACH)——立即从命名空间摘掉，引用清零后才真正回收。 */
int vfs_umount_lazy(const char* path);
/* M30：回收被 detach 且已无 fd 引用的挂载槽（vfs_mount/vfs_bind_mount 内部也会调）。 */
void vfs_mounts_gc();
int vfs_mknod(const char* path, uint32_t mode, uint64_t rdev = 0);

/* 路径解析为 Inode。返回 0 或负 errno。 */
int vfs_resolve(const char* path, Inode* out);

/* 同上，但可指定末段符号链接是否跟随（follow_last=false 时取链接自身）。
 * M30 起挂载/bind 代码与 M33 的 ACL 继承都要用它，故导出到公共头。 */
int vfs_resolve_ex(const char* path, Inode* out, bool follow_last);

/* 打开（按 flags；O_CREAT 时不存在则创建普通文件）。返回 0 或负 errno，fd 写入 out_fd。
 * created 非空时回填「本次调用是否真的创建了节点」（M33 默认 ACL 继承要用）。 */
int vfs_open(const char* path, uint32_t flags, int* out_fd, bool* created = nullptr);

/* 创建节点（type=FILE/DIR）。返回 0 或负 errno。 */
int vfs_create(const char* path, uint32_t type);

/* M10.13：带 mode 的 mkdir（sys_mkdir/mkdirat 用，mode 由调用方应用 umask）。
 * 规范化 → 已存在返回 -EEXIST → vfs_create 建目录 → setattr 落权限位。 */
int vfs_mkdir_mode(const char* path, uint32_t mode);

/* M10.2：符号链接。
 * vfs_symlink 在 linkpath 处创建指向 target 的链接（target 原样存储，不解析、
 * 不校验存在性，允许悬空链接）。
 * vfs_readlink 把 linkpath 的目标写入 buf（不含结尾 0），返回写入字节数或负 errno；
 * path 不是符号链接时返回 -WENKERNEL_EINVAL。 */
int vfs_symlink(const char* target, const char* linkpath);
long vfs_readlink(const char* path, char* buf, unsigned long bufsz);

/* M10.2：目录项删除。
 * vfs_unlink 删除任意非目录节点（末段是符号链接时删除链接本身，不跟随）；
 * vfs_rmdir 只删空目录，非空返回 -WENKERNEL_ENOTEMPTY。
 * 两者在挂载点上返回 -WENKERNEL_EBUSY；成功后清空 dentry 缓存。 */
int vfs_unlink(const char* path);
int vfs_rmdir(const char* path);

/* renameat2(2) 的标志位；当前只实现 RENAME_NOREPLACE，其余位由 syscall 层
 * 以 -WENKERNEL_EINVAL 拒绝（RENAME_EXCHANGE 需要后端支持原子交换）。 */
#define WENKERNEL_RENAME_NOREPLACE 0x1u

/* M10.3：rename/renameat/renameat2 的公共实现。两个路径必须在同一超级块内，
 * 否则 -WENKERNEL_EXDEV；源不存在 -WENKERNEL_ENOENT；目录与非目录互相覆盖按 Linux
 * 语义返 -WENKERNEL_EISDIR/-WENKERNEL_ENOTDIR，目标目录非空 -WENKERNEL_ENOTEMPTY；
 * 挂载点不可移动 -WENKERNEL_EBUSY。成功后清空 dentry 缓存。 */
int vfs_rename(const char* oldpath, const char* newpath, uint32_t flags);

/* M10.3：硬链接。
 * vfs_link_ex 把 oldpath 指向的 inode 以 newpath 再挂一个名字；oldpath 是目录
 * 返回 -WENKERNEL_EPERM，源与目标不在同一文件系统返回 -WENKERNEL_EXDEV，newpath 同名
 * 冲突返回 -WENKERNEL_EEXIST；同名后 nlink 加一，unlink 摘名减回，数据共享。
 * follow_last=false 时末段符号链接不跟随（linkat 默认）；follow_last=true
 * 时跟随（link(2) 默认），成功后清空 dentry 缓存。 */
int vfs_link_ex(const char* oldpath, const char* newpath, bool follow_last);
int vfs_link(const char* oldpath, const char* newpath);

/* M10.4：属性修改（chmod/chown/truncate/utimens 的公共底座）。
 * vfs_setattr 解析 path（follow_last=false 时末段符号链接不跟随）后交给后端；
 * 目标不存在 -WENKERNEL_ENOENT，后端未实现 -WENKERNEL_EROFS。
 * vfs_fsetattr 作用于 fd：普通文件正常下发；目录带 SIZE 位返回 -WENKERNEL_EINVAL
 * （对应 ftruncate(EBADF/EINVAL) 语义）；控制台/管道/socket 上 SIZE 位同样
 * -WENKERNEL_EINVAL，仅改 mode/uid/gid 时无副作用地返回 0（Linux 对 socket/pipe
 * 的 fchmod 也成功）。路径版对目录带 SIZE 位返回 -WENKERNEL_EISDIR，与 Linux
 * truncate(2) 一致。 */
int vfs_setattr(const char* path, const struct wenkernel_vfs_setattr* req, bool follow_last);
int vfs_fsetattr(int fd, const struct wenkernel_vfs_setattr* req);

/* M13：扩展属性。name 必须带命名空间（"security.capability" 等）。
 * get/list 在 out 为 NULL 或 size 不足时返回所需字节数（不写数据）。
 * 后端未实现返回 -WENKERNEL_EOPNOTSUPP；属性不存在返回 -WENKERNEL_ENODATA。 */
int64_t vfs_getxattr(const char* path, const char* name, void* value, uint64_t size,
                     bool follow_last);
int64_t vfs_fgetxattr(int fd, const char* name, void* value, uint64_t size);
int vfs_setxattr(const char* path, const char* name, const void* value, uint64_t size,
                 uint32_t flags, bool follow_last);
int vfs_fsetxattr(int fd, const char* name, const void* value, uint64_t size, uint32_t flags);
int64_t vfs_listxattr(const char* path, char* out, uint64_t size, bool follow_last);
int64_t vfs_flistxattr(int fd, char* out, uint64_t size);
int vfs_removexattr(const char* path, const char* name, bool follow_last);
int vfs_fremovexattr(int fd, const char* name);

/* M13：把内核不透明句柄（bpf map/prog、landlock 规则集）包成 fd，以及反查。
 * 实体必须在 namespace 内（要看见匿名 namespace 的 FileObj/KIND_*）；
 * 对外的全局入口是 extern "C" 的 wenkernel_vfs_sec_fd_create/wenkernel_vfs_sec_fd_obj。 */
int vfs_sec_fd_create(void* obj, bool is_landlock, int obj_type);
void* vfs_sec_fd_obj(int fd, bool is_landlock);

/* 文件操作。返回 >=0 或负 errno。 */
int64_t vfs_read(int fd, void* buf, uint64_t len);
int64_t vfs_write(int fd, const void* buf, uint64_t len);
int vfs_close(int fd);
int64_t vfs_lseek(int fd, int64_t off, int whence);
int vfs_fstat(int fd, wenkernel_vfs_attr* out);
/* 查询/设置文件状态标志（F_GETFL/F_SETFL）；返回 flags 或负 errno。 */
int vfs_getfl(int fd);
int vfs_setfl(int fd, uint32_t flags);
/* 就绪查询（poll/select）；socket 返回 -WENKERNEL_ENOTSOCK，其余返回 POLL* 位。 */
int vfs_poll(int fd, uint32_t events);
/* F_DUPFD：返回 >= minfd 的最小空闲 fd；失败为负 errno。 */
long vfs_dup_from(long fd, long minfd);

/* 把网络层 socket 句柄绑定到当前任务的 fd 表；返回 fd 或负 errno。 */
int vfs_socket_alloc(int socket_id);

/* eventfd(2)：创建匿名计数器 fd。initval 为初值，flags 只接受
 * WENKERNEL_EFD_{SEMAPHORE,NONBLOCK,CLOEXEC}。成功返回 0 并把 fd 写入 out_fd，
 * 失败返回负 errno（未知标志 -WENKERNEL_EINVAL，fd 表满 -WENKERNEL_EMFILE）。 */
int vfs_eventfd(unsigned initval, int flags, int* out_fd);

/* M22：pty 主/从设备的匿名 fd（对应 /dev/ptmx 与 /dev/pts/N 的 open）。
 * is_master 决定 KIND_PTY_MASTER/SLAVE，flags 取 O_* 位（O_NONBLOCK 被
 * 读写路径消费）。成功返回 0 并把 fd 写入 out_fd。 */
int vfs_pty_alloc(int pty_slot, bool is_master, uint32_t flags, int* out_fd);

/* 查询 fd 是否为 pty 端；是则回填槽号与主/从标志并返回 0，否则
 * -WENKERNEL_ENOTTY。sys_ioctl 用它把 TCGETS/TIOCGPTN 一族转给 pty 层。 */
int vfs_fd_pty(int fd, int* out_slot, int* out_is_master);

/* M15：timerfd(2)。timerfd_create 只接受 CLOCK_REALTIME(0)/CLOCK_MONOTONIC(1)
 * 及其 COARSE 变体(5/6)，其余时钟（进程/线程 CPU 时钟等）返回 -WENKERNEL_EINVAL。
 * settime/gettime 的时间值以纳秒表达（Rust 侧已把 itimerspec 折算好），
 * gets 的初值按对应时钟的绝对时刻解释；到期次数在每次 read/poll 时按
 * uptime 惰性推进，不做定时器中断回调。 */
int vfs_timerfd_create(int clockid, int flags, int* out_fd);
/* 返回 0 或负 errno；成功时把旧值（绝对时刻纳秒 + 间隔纳秒）写到 out_*。 */
int vfs_timerfd_settime(int fd, int flags, uint64_t value_ns,
                        uint64_t interval_ns, uint64_t* out_value_ns,
                        uint64_t* out_interval_ns);
/* 返回 0 或负 errno；value_ns 为距到期的剩余纳秒（未武装为 0）。 */
int vfs_timerfd_gettime(int fd, uint64_t* value_ns, uint64_t* interval_ns);

/* M15：signalfd(2)。mask 为 64 位信号位图（bit = sig-1），flags 只接受
 * WENKERNEL_SFD_{NONBLOCK,CLOEXEC}；读返回 128 字节 signalfd_siginfo。 */
int vfs_signalfd_create(uint64_t mask, int flags, int* out_fd);
/* 已有 signalfd 换关注集（Linux signalfd(fd, mask, size) 的更新形式）。 */
int vfs_signalfd_set_mask(int fd, uint64_t mask);

/* M15：inotify(2)。实例与 watch 状态在 inotify.cpp；这里只做 fd 面。
 * flags 只接受 WENKERNEL_IN_{NONBLOCK,CLOEXEC}。 */
int vfs_inotify_create(int flags, int* out_fd);
/* path 相对当前工作目录解析；成功返回 0 并把 watch 描述符写 out_wd。 */
int vfs_inotify_add_watch(int fd, const char* path, uint32_t mask, int* out_wd);
int vfs_inotify_rm_watch(int fd, int wd);
/* M15 第十三批：name_to_handle_at(303)/open_by_handle_at(304)。handle 是本
 * 内核自定义的 16 字节不透明串（magic + 挂载表序号 + inode 号），只在同一份
 * 挂载表内自洽，不是 Linux 的跨重启稳定 handle。 */
int vfs_name_to_handle_at(const char* path, unsigned char* out,
                          int* handle_bytes, int* mount_id);
int vfs_open_by_handle_at(const unsigned char* handle, int handle_len, int flags,
                          int* out_fd);
/* 自测：对 / 取句柄 → 按句柄打开 → 核对 inode 与缓冲不足路径。 */
bool vfs_handle_selftest();
/* M15 第十四批：新 mount API（428-433/442）的 fd 面。
 * 上下文与分离挂载的状态在 fscontext.cpp；这里只做 fd ↔ 槽号转接。
 * 超级块由 Rust 侧按 fstype 造好后经 vfs_fsmount 传进来。 */
int vfs_fsopen(const char* fstype, uint32_t flags, int* out_fd);
int vfs_fsconfig(int fd, int cmd, const char* key, const char* value);
/* what：0=type、1=source、2=opts、3=已 CMD_CREATE。 */
int vfs_fsctx_get(int fd, int what, char* out, int cap);
int vfs_fsmount(int ctx_fd, void* sb, uint32_t attr_set, int* out_fd);
int vfs_move_mount(int mfd, const char* target);
int vfs_open_tree_fd(const char* path, int clone, int* out_fd);
/* recursive：AT_RECURSIVE，递归作用于该挂载下的整棵子树。 */
int vfs_mount_setattr(int mfd, uint32_t attr_set, uint32_t attr_clr,
                      uint32_t propagation, bool recursive);
/* M15 第十五批：io_uring(2)。ring 页与 SQ/CQE 记账在 iouring.cpp，这里只做
 * fd 面；enter 在调用者上下文里同步执行 SQ 里的请求并回填 CQE。 */
int vfs_iouring_create(unsigned entries, unsigned char* params, int* out_fd);
int vfs_iouring_enter(long fd, unsigned to_submit, unsigned min_complete,
                      unsigned flags);
int vfs_iouring_register(long fd, unsigned opcode, const void* arg, unsigned nr);
/* 返回 1 = 本 fd 是 ring 且 offset 属于 ring 区域（out_pages 已填）；
 * 0 = 不是 ring fd（调用方按普通文件映射继续）；<0 = 错误。 */
int vfs_iouring_mmap_resolve(long fd, uint64_t offset, uint64_t size,
                             uint64_t* out_pages,
                             unsigned long long max_pages);
/* M15 第十二批：fanotify(2)。实例与标记状态在 fanotify.cpp，这里只做 fd 面。
 * fanotify 的 FAN_NONBLOCK(0x2) 与 VFS 的 O_NONBLOCK(0x800) 不同号位，
 * 由 vfs_fanotify_create 换算后再存进 FileObj::flags。 */
int vfs_fanotify_create(int flags, int event_f_flags, int* out_fd);
/* path 相对当前工作目录解析；成功返回 0 并把标记描述符写 out_wd。 */
int vfs_fanotify_mark(int fd, uint32_t flags, uint64_t mask, const char* path,
                      int* out_wd);
/* M15 第六批：POSIX 消息队列（mq_open 族）。队列记账在 kernel/ipc/mqueue.cpp，
 * 这里做 fd 包装（KIND_MQUEUE）；oflag 认 O_CREAT/O_EXCL/O_NONBLOCK 与
 * O_RDONLY/O_WRONLY/O_RDWR，attr 是 64 字节 mq_attr（可为 NULL）。 */
int vfs_mqueue_open(const char* name, long long oflag, const void* attr,
                    long long attr_len, int* out_fd);
long long vfs_mqueue_send(long fd, const void* data, unsigned long long len,
                          unsigned long long prio);
long long vfs_mqueue_receive(long fd, void* out, unsigned long long cap,
                             unsigned long long* out_len,
                             unsigned long long* out_prio);
int vfs_mqueue_getattr(long fd, void* out, long long out_len);
int vfs_mqueue_setattr(long fd, const void* attr, long long attr_len);
int vfs_mqueue_notify(long fd, long long notify, long long signo);


/* M15 第八批：tee(2) 的内核侧管道对拷（不消费源，返复制字节数）。 */
int64_t vfs_pipe_tee(long in_fd, long out_fd, uint64_t len);
/* M15 第四批：pidfd(2)。pidfd_open 只认 PIDFD_NONBLOCK，目标不存在 -ESRCH；
 * pidfd 可 poll（目标退出后 POLLIN）、可转发信号（sig 见 Rust 侧）、
 * pidfd_getfd 复制目标进程的 fd（需 CAP_SYS_PTRACE）。 */
int vfs_pidfd_open(long pid, int flags, int* out_fd);
long vfs_pidfd_pid(long fd, long* out_pid);
long vfs_pidfd_getfd(long pidfd, long target_fd);
/* 查询 fd 对应的网络 socket 句柄；非 socket 返回 -WENKERNEL_ENOTSOCK。 */
int vfs_socket_id(int fd);

/* 路径操作。 */
int vfs_stat(const char* path, wenkernel_vfs_attr* out);
/* M36：statfs(2) 的 f_type —— 返回路径/fd 所在超级块的真实 magic。 */
int vfs_fs_magic(const char* path, uint64_t* out);
int vfs_fd_fs_magic(int fd, uint64_t* out);
/* M36：挂载 ID（statx STATX_MNT_ID / name_to_handle_at mount_id）。 */
int vfs_mnt_id_path(const char* path, uint64_t* out);
int vfs_mnt_id_fd(int fd, uint64_t* out);
/* access(2)/faccessat(2) 的判定：mode 位 F_OK=0 / X_OK=1 / W_OK=2 / R_OK=4。
 * follow_last=false 时末段符号链接不跟随（AT_SYMLINK_NOFOLLOW）。 */
int vfs_access_path(const char* path, int mode);
int vfs_access_path_ex(const char* path, int mode, bool follow_last);
/* lstat 语义：末段是符号链接时报告链接自身（typ=WENKERNEL_NODE_SYMLINK），
 * 不跟随；中间段仍跟随。返回 0 或负 errno。 */
int vfs_lstat(const char* path, wenkernel_vfs_attr* out);
int64_t vfs_readdir(const char* path, uint64_t index, char* name_out,
                    uint64_t* out_ino, uint32_t* out_type);

/* M10.3：当前工作目录。chdir 先把 path 规范化为绝对路径（相对路径按当前
 * cwd 前缀展开，折叠 '.'/'..'），必须是已存在目录才写入任务 cwd；返回 0
 * 或负 errno（-WENKERNEL_ENOTDIR/-WENKERNEL_ENOENT/-WENKERNEL_ENAMETOOLONG）。
 * getcwd 按字符串原样返回（逻辑路径，符号链接段保留），buf 放不下返回
 * -WENKERNEL_ERANGE，成功返回含结尾 0 的长度。 */
int vfs_chdir(const char* path);
int64_t vfs_getcwd(char* buf, uint64_t bufsz);
/* M28：chroot/pivot_root。chroot 把进程根切到已存在目录；pivot_root 要求
 * new_root 是挂载点、put_old 在 new_root 下且本身不是挂载点，旧根 bind 到
 * put_old。均返回 0 或负 errno。 */
int vfs_chroot(const char* path);
int vfs_pivot_root(const char* new_root, const char* put_old);
/* M10.3：fchdir 把 fd（须为目录且是 vfs_open 打开的）设为当前工作目录；
 * vfs_fd_path 供 *at 系取 dirfd 的路径（成功返回含结尾 0 的长度，否则负 errno）。 */
int vfs_fchdir(int fd);
int64_t vfs_fd_path(int fd, char* buf, uint64_t bufsz);

/* M10.7：/proc/self/fd 支持。vfs_fd_link 返回 fd 的链接目标（含结尾 0 的
 * 长度；文件/目录为记录的绝对路径，console 为 "/dev/console"，pipe/socket
 * 为 "pipe:[n]"/"socket:[n]"）；vfs_fd_nth 按升序取当前任务第 index 个
 * 打开的 fd，越界返回 1（readdir 结束语义）。 */
int64_t vfs_fd_link(int fd, char* buf, uint64_t bufsz);
int64_t vfs_fd_nth(uint64_t index, int* out_fd);

/* M10.18：显式 fd 表版本（/proc/<pid>/fd 用）。fds 指向 32 个 void* 的数组
 * （Task.fdtab->fds），不读当前任务；其余语义与上面两个一致。 */
int64_t vfs_fd_link_in(void* const* fds, int fd, char* buf, uint64_t bufsz);
int64_t vfs_fd_nth_in(void* const* fds, uint64_t index, int* out_fd);
/* M36：fdinfo 文本（systemd pidfd_get_pid 依赖其中的 Pid 行）。 */
int64_t vfs_fdinfo_in(void* const* fds, int fd, char* buf, uint64_t bufsz);

/* 内核自检：创建/写入/读取/列举/属性。返回是否通过。 */
bool vfs_selftest();

}

extern "C" {
#endif

/* C ABI 桥（供 Rust syscall 层调用）。 */

/* 注册并以 "/" 挂载一个超级块。返回 0 或负 errno。 */
int wenkernel_vfs_mount_root(void* sb);

/* 将 path 处的目录挂载为 sb 的根。返回 0 或负 errno。 */
int wenkernel_vfs_mount(const char* path, void* sb);

/* M10.11：卸载 path 处的挂载点（umount2）。返回 0 或负 errno。 */
int wenkernel_vfs_umount(const char* path);
/* M30：延迟卸载（umount2 的 MNT_DETACH=2）。仍被引用时把挂载点从表里摘掉
 * 但保留超级块（交给仍在用它的 fd），能卸就按普通卸载处理。 */
int wenkernel_vfs_umount_lazy(const char* path);

/* M30：bind mount / mount --move / 挂载传播（MS_BIND / MS_MOVE /
 * MS_SHARED 等）的 C 桥，实现在 kernel/fs/vfs.cpp。 */
int wenkernel_vfs_bind_mount(const char* src, const char* dst, int recursive);
int wenkernel_vfs_move_mount_path(const char* src, const char* dst);
int wenkernel_vfs_set_propagation(const char* path, unsigned prop, int recursive);

/* 打开 path，返回 fd（>=0）或负 errno。 */
long wenkernel_vfs_open(const char* path, unsigned long flags, unsigned long mode);
long wenkernel_vfs_read(long fd, void* buf, unsigned long len);
long wenkernel_vfs_write(long fd, const void* buf, unsigned long len);
long wenkernel_vfs_close(long fd);
long wenkernel_vfs_lseek(long fd, long off, long whence);
unsigned long long wenkernel_vfs_file_getoff(long fd);
void wenkernel_vfs_file_setoff(long fd, unsigned long long off);
int wenkernel_vfs_stat(const char* path, struct wenkernel_vfs_attr* out);
int wenkernel_vfs_fstat(long fd, struct wenkernel_vfs_attr* out);
/* M36：挂载 ID 桥（statx 的 STATX_MNT_ID，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_path_mnt_id(const char* path, unsigned long long* out);
int wenkernel_vfs_fd_mnt_id(long fd, unsigned long long* out);
long wenkernel_vfs_socket_alloc(long socket_id);
long wenkernel_vfs_socket_id(long fd);
long wenkernel_vfs_getfl(long fd);
long wenkernel_vfs_setfl(long fd, unsigned long flags);
long wenkernel_vfs_poll(long fd, unsigned long events);
long wenkernel_vfs_dup_from(long fd, long minfd);
long wenkernel_vfs_getdents(long fd, unsigned long index, char* name_out,
                            unsigned long long* out_ino, unsigned* out_type);
int wenkernel_vfs_mkdir(const char* path);
/* M10.13：带 mode 的 mkdir（mode 由 Rust 侧应用 umask 后传入）。 */
int wenkernel_vfs_mkdir_mode(const char* path, unsigned mode);
/* M10.12：mknod 与 epoll 实例 fd。fd_kind 返回 FileKind（0..7）或 -WENKERNEL_EBADF。 */
int wenkernel_vfs_mknod(const char* path, unsigned mode, unsigned long long rdev);
int wenkernel_vfs_epollfd_create(void);
/* M36：epoll fd 的槽号（KIND_EPOLL 的 socket_id 字段复用；非 epoll 返回
 * -WENKERNEL_EINVAL，无效 fd 返回 -WENKERNEL_EBADF）。 */
long wenkernel_vfs_epoll_slot(long fd);
/* eventfd(2)/eventfd2(2) 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_eventfd(unsigned initval, int flags, int* out_fd);
/* M22：pty 主/从 fd 桥（syscall.rs 的 open 特判使用）。 */
int wenkernel_vfs_pty_alloc(int pty_slot, int is_master, unsigned flags, int* out_fd);
int wenkernel_vfs_fd_pty(long fd, int* out_slot, int* out_is_master);
/* M18：userfaultfd 桥（C++ 实现，见 kernel/fs/vfs.cpp + kernel/mm/userfaultfd.cpp）。
 * 返回 fd，ioctl 走 UFFDIO_* 私有命令字（type 0xAA），read 取 32 字节 uffd_msg。 */
int wenkernel_vfs_userfaultfd(int flags, int* out_fd);
long long wenkernel_uffd_ioctl(int fd, unsigned req, unsigned long long arg);
/* M15：timerfd/signalfd 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_timerfd_create(int clockid, int flags, int* out_fd);
int wenkernel_vfs_timerfd_settime(long fd, int flags,
                                  unsigned long long value_ns,
                                  unsigned long long interval_ns,
                                  unsigned long long* out_value_ns,
                                  unsigned long long* out_interval_ns);
int wenkernel_vfs_timerfd_gettime(long fd, unsigned long long* value_ns,
                                  unsigned long long* interval_ns);
int wenkernel_vfs_signalfd_create(unsigned long long mask, int flags, int* out_fd);
int wenkernel_vfs_signalfd_set_mask(long fd, unsigned long long mask);
/* M15：inotify 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_inotify_create(int flags, int* out_fd);
int wenkernel_vfs_inotify_add_watch(long fd, const char* path, unsigned mask,
                                    int* out_wd);
int wenkernel_vfs_inotify_rm_watch(long fd, int wd);
/* M15 第十三批：file handle 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_name_to_handle_at(const char* path, unsigned char* out,
                                    int* handle_bytes, int* mount_id);
int wenkernel_vfs_open_by_handle_at(const unsigned char* handle, int handle_len,
                                    int flags, int* out_fd);
/* M15 第十四批：新 mount API 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_fsopen(const char* fstype, unsigned flags, int* out_fd);
int wenkernel_vfs_fsconfig(long fd, int cmd, const char* key, const char* value);
int wenkernel_vfs_fsctx_get(long fd, int what, char* out, int cap);
int wenkernel_vfs_fsmount(long ctx_fd, void* sb, unsigned attr_set, int* out_fd);
int wenkernel_vfs_move_mount(long mfd, const char* target);
int wenkernel_vfs_open_tree_fd(const char* path, int clone, int* out_fd);
int wenkernel_vfs_mount_setattr(long mfd, unsigned attr_set, unsigned attr_clr,
                                unsigned propagation, int recursive);
/* M15 第十五批：io_uring 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_iouring_create(unsigned entries, unsigned char* params,
                                 int* out_fd);
int wenkernel_vfs_iouring_enter(long fd, unsigned to_submit, unsigned min_complete,
                                unsigned flags);
int wenkernel_vfs_iouring_register(long fd, unsigned opcode, const void* arg,
                                   unsigned nr);
int wenkernel_vfs_iouring_mmap_resolve(long fd, unsigned long long offset,
                                       unsigned long long size,
                                       unsigned long long* out_pages,
                                       unsigned long long max_pages);
/* M15 第十七批：Linux AIO 桥（C++ 实现，见 kernel/fs/aio.cpp）。
 * aio_context_t 不是 fd，句柄由 aio.cpp 自己的槽表解释。 */
int wenkernel_aio_setup(unsigned nr_events, unsigned long long* out_ctx);
int wenkernel_aio_destroy(unsigned long long ctx);
int wenkernel_aio_submit(unsigned long long ctx, unsigned nr, const void* iocbs);
int wenkernel_aio_getevents(unsigned long long ctx, unsigned nr, void* out);
int wenkernel_aio_cancel(unsigned long long ctx, unsigned long long iocb_ptr,
                         void* out);
/* M15 第十二批：fanotify 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_fanotify_create(unsigned flags, int event_f_flags, int* out_fd);
int wenkernel_vfs_fanotify_mark(long fd, unsigned flags, unsigned long long mask,
                                const char* path, int* out_wd);
/* M15 第六批：POSIX 消息队列桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_mqueue_open(const char* name, long long oflag, const void* attr,
                              long long attr_len, int* out_fd);
int wenkernel_vfs_mqueue_unlink(const char* name);
long long wenkernel_vfs_mqueue_send(long fd, const void* data,
                                    unsigned long long len,
                                    unsigned long long prio);
long long wenkernel_vfs_mqueue_receive(long fd, void* out, unsigned long long cap,
                                       unsigned long long* out_len,
                                       unsigned long long* out_prio);
int wenkernel_vfs_mqueue_getattr(long fd, void* out, long long out_len);
int wenkernel_vfs_mqueue_setattr(long fd, const void* attr, long long attr_len);
int wenkernel_vfs_mqueue_notify(long fd, long long notify, long long signo);
/* M15 第八批：tee(2)。in_fd 必须是管道读端、out_fd 必须是管道写端；不消费
 * in_fd，只把可复制的字节追加进 out_fd（读端为空返 0）。 */
long wenkernel_vfs_pipe_tee(long in_fd, long out_fd, unsigned long long len);
/* M15 第四批：pidfd 桥（C++ 实现，见 kernel/fs/vfs.cpp）。 */
int wenkernel_vfs_pidfd_open(long pid, int flags, int* out_fd);
long wenkernel_vfs_pidfd_pid(long fd, long* out_pid);
long wenkernel_vfs_pidfd_getfd(long pidfd, long target_fd);
long wenkernel_vfs_fd_kind(long fd);
long wenkernel_vfs_write_path(const char* path, const void* buf, unsigned long len);
int wenkernel_vfs_symlink(const char* target, const char* linkpath);
long wenkernel_vfs_readlink(const char* path, char* buf, unsigned long bufsz);
int wenkernel_vfs_lstat(const char* path, struct wenkernel_vfs_attr* out);
int wenkernel_vfs_unlink(const char* path);
int wenkernel_vfs_rmdir(const char* path);
int wenkernel_vfs_rename(const char* oldpath, const char* newpath, uint32_t flags);
int wenkernel_vfs_linkat(const char* oldpath, const char* newpath, uint64_t follow_last);
int wenkernel_vfs_link(const char* oldpath, const char* newpath);
/* M10.4：属性修改桥。req 为内核指针（syscall 层在栈上构造），follow_last
 * 为 1 时末段符号链接跟随。返回 0 或负 errno。 */
int wenkernel_vfs_setattr(const char* path, const struct wenkernel_vfs_setattr* req, uint64_t follow_last);
int wenkernel_vfs_fsetattr(long fd, const struct wenkernel_vfs_setattr* req);

/* M13：扩展属性桥（Rust syscall 层用）。路径/值均为内核指针。 */
int64_t wenkernel_vfs_getxattr(const char* path, const char* name, void* value, uint64_t size,
                               uint64_t follow_last);
int64_t wenkernel_vfs_fgetxattr(long fd, const char* name, void* value, uint64_t size);
int wenkernel_vfs_setxattr(const char* path, const char* name, const void* value, uint64_t size,
                           uint32_t flags, uint64_t follow_last);
int wenkernel_vfs_fsetxattr(long fd, const char* name, const void* value, uint64_t size,
                            uint32_t flags);
int64_t wenkernel_vfs_listxattr(const char* path, char* out, uint64_t size, uint64_t follow_last);
int64_t wenkernel_vfs_flistxattr(long fd, char* out, uint64_t size);
int wenkernel_vfs_removexattr(const char* path, const char* name, uint64_t follow_last);
int wenkernel_vfs_fremovexattr(long fd, const char* name);

/* M13：execve 用的文件凭证快照——权限位 + 属主 + `security.capability` 原始
 * 字节（无该属性时 *caplen=0）。uspace.cpp 两条 exec 路径共用，避免它直接
 * 依赖 security/caps.h 的内部结构。返回 0 或负 errno。 */
int wenkernel_vfs_exec_creds(const char* path, uint32_t* mode, uint32_t* uid, uint32_t* gid,
                             void* capbuf, uint64_t capsz, uint64_t* caplen);

/* M13：把内核不透明句柄（bpf map/prog、landlock 规则集）包装成 fd，以及反查。
 * obj_type 只对 bpf 有效（1=map，2=prog）；is_landlock 非 0 时忽略 obj_type。 */
int wenkernel_vfs_sec_fd_create(void* obj, int is_landlock, int obj_type);
void* wenkernel_vfs_sec_fd_obj(long fd, int is_landlock);

int wenkernel_vfs_chdir(const char* path);
int64_t wenkernel_vfs_getcwd(char* buf, uint64_t bufsz);
int wenkernel_vfs_fchdir(long fd);
int64_t wenkernel_vfs_fd_path(long fd, char* buf, uint64_t bufsz);
int64_t wenkernel_vfs_fd_link(long fd, char* buf, uint64_t bufsz);
int64_t wenkernel_vfs_fd_nth(uint64_t index, long* out_fd);
int64_t wenkernel_vfs_fdinfo(long fd, char* buf, uint64_t bufsz);

/* M10.3：路径规范化（相对路径按当前任务 cwd 展开，折叠 '.'/'..' 与重复 '/'）。
 * 纯文本处理，不检查路径存在性；成功返回 0，否则负 errno。
 * execve 用它把用户传入的路径变成 /proc/self/exe 的绝对目标。 */
int wenkernel_vfs_normalize(const char* path, char* out, uint64_t outsz);

/* M13：/proc/<pid>/mountinfo 的文本（Linux 第 5 版格式，含根文件系统与
 * 当前任务挂载表里的每个挂载点）。返回写入字节数，缓冲不足返回 -ENOSPC。 */
long wenkernel_vfs_mountinfo(char* buf, unsigned long len);

/* M13：/proc/<pid> 的其余节点（实现见 kernel/fs/procinfo.cpp）。
 * 全部返回写入字节数或负 errno；pid 是全局 pid。 */
long wenkernel_proc_task_maps(unsigned pid, char* buf, unsigned long len, int smaps);
long wenkernel_proc_task_statm(unsigned pid, unsigned long long* size, unsigned long long* resident,
                               unsigned long long* shared, unsigned long long* text,
                               unsigned long long* lib, unsigned long long* data,
                               unsigned long long* dt);
long wenkernel_proc_task_wchan(unsigned pid, char* buf, unsigned long len);
long wenkernel_proc_task_syscall(unsigned pid, char* buf, unsigned long len);
long wenkernel_proc_task_schedstat(unsigned pid, unsigned long long* runtime_ns,
                                   unsigned long long* wait_ns, unsigned long long* slices);
long wenkernel_proc_task_limits(unsigned pid, char* buf, unsigned long len);
long wenkernel_proc_task_thread_nth(unsigned pid, unsigned index, long* out_tid);
long wenkernel_proc_task_io(unsigned pid, unsigned long long* rchar, unsigned long long* wchar,
                            unsigned long long* syscr, unsigned long long* syscw,
                            unsigned long long* rbytes, unsigned long long* wbytes);

/* M16.1：页缓存桥（实现在 kernel/fs/pagecache.cpp，按 fd 的 inode 转调）。
 * 只有挂载时 attach 过的超级块（ext2/ext4）才走缓存；其余文件系统这些桥
 * 直接落到后端 ops，语义不变。全部返回 0 或负 errno。 */
/* 取文件第 index 页（4 KiB）的物理地址，并加一次映射引用（pgref）。
 * want_write 非 0 表示调用方要写这页（内部保证页可写并置脏）。 */
int wenkernel_vfs_mmap_page(long fd, unsigned long long index, int want_write,
                            unsigned long long* out_phys);
/* 解除一次映射引用（munmap/替换映射时逐页调）。 */
int wenkernel_vfs_unmap_page(long fd, unsigned long long phys);
/* fsync(2)/fdatasync(2)：回写该 fd 的 inode 全部脏页并等待完成。 */
int wenkernel_vfs_fsync(long fd);
/* msync(2)：flags bit2（0x4=MS_SYNC）时等待落盘。 */
int wenkernel_vfs_msync(long fd, unsigned long long off, unsigned long long len, int flags);
/* readahead(2)/posix_fadvise(WILLNEED)：预装入 [off,off+len)。 */
int wenkernel_vfs_readahead(long fd, unsigned long long off, unsigned long long len);
/* posix_fadvise(2)：advice 0=NORMAL 1=RANDOM 2=SEQUENTIAL 3=WILLNEED
 * 4=DONTNEED 5=NOREUSE；只有 WILLNEED/DONTNEED 有实际动作。 */
int wenkernel_vfs_fadvise(long fd, unsigned long long off, unsigned long long len, int advice);
/* 截断/延展后同步缓存视图（ftruncate 路径用；失败返回负 errno）。 */
int wenkernel_vfs_truncate_cache(long fd, unsigned long long new_size);
/* sync(2)：回写所有超级块的脏页。 */
int wenkernel_vfs_sync_all(void);
/* memfd 密封（fcntl 的 F_ADD_SEALS/F_GET_SEALS）：位供用户态与内核共用。
 * 非 memfd（未 MFD_ALLOW_SEALING）add_seals 返回 -EPERM。 */
#define WENKERNEL_SEAL_SEAL 0x1u
#define WENKERNEL_SEAL_SHRINK 0x2u
#define WENKERNEL_SEAL_GROW 0x4u
#define WENKERNEL_SEAL_WRITE 0x8u
#define WENKERNEL_SEAL_FUTURE_WRITE 0x10u
int wenkernel_vfs_get_seals(long fd);
int wenkernel_vfs_add_seals(long fd, unsigned int seals);
/* memfd_create(MFD_ALLOW_SEALING)：把该 fd 标成可密封。 */
int wenkernel_vfs_set_sealable(long fd);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_FS_VFS_H */

