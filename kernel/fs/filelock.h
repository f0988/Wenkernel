/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_FILELOCK_H
#define WENKERNEL_KERNEL_FS_FILELOCK_H


#include <stdint.h>

#include "kernel/fs/vfs.h"

#ifdef __cplusplus

namespace wenkernel::vfs {

/* fcntl 的 l_type / flock 折算后的锁类型（uapi/linux/fcntl.h）。 */
enum {
    WENKERNEL_F_RDLCK = 0,
    WENKERNEL_F_WRLCK = 1,
    WENKERNEL_F_UNLCK = 2,
};

/* flock(2) 的 op 位（uapi/linux/file.h）。 */
enum {
    WENKERNEL_LOCK_SH = 1,
    WENKERNEL_LOCK_EX = 2,
    WENKERNEL_LOCK_NB = 4,
    WENKERNEL_LOCK_UN = 8,
};

/* l_len == 0 表示「到文件尾/无限远」；区间以 [start, end) 半开表达。 */
constexpr uint64_t kLockEndInfinity = 0xFFFFFFFFFFFFFFFFull;

/* 锁属主。ofd != 0 时表示 OFD 锁族（属主是打开文件描述），否则是传统
 * 记录锁（属主是线程组）。tgid 为 0 表示内核上下文（没有进程身份）。 */
struct LockOwner {
    uint64_t ofd;
    uint64_t tgid;
    uint32_t pid;
};

/* 区间加锁。type 为 F_RDLCK/F_WRLCK/F_UNLCK；wait 非 0 表示阻塞版本。
 * 返回 0 或负 errno：冲突（非阻塞）= -WENKERNEL_EAGAIN，被信号打断 =
 * -WENKERNEL_EINTR，锁表打满/无法拆分 = -WENKERNEL_ENOLCK。 */
int filelock_setlk(wenkernel_vfs_superblock* sb, uint64_t ino, const LockOwner& owner,
                   uint8_t type, uint64_t start, uint64_t end, bool wait);

/* 查询第一个冲突锁（F_GETLK）。无冲突时 *out_type = F_UNLCK。
 * out_pid 为持有者 pid（OFD 锁按 Linux 惯例填 -1）。 */
int filelock_getlk(wenkernel_vfs_superblock* sb, uint64_t ino, const LockOwner& owner,
                   uint8_t type, uint64_t start, uint64_t end,
                   uint8_t* out_type, uint64_t* out_start, uint64_t* out_end,
                   int32_t* out_pid);

/* flock(2)。type 只取 F_RDLCK（共享）/F_WRLCK（独占）/F_UNLCK。 */
int filelock_flock(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t ofd, uint32_t pid,
                   uint8_t type, bool wait);

/* 打开文件描述关闭（引用归零）时的释放钩子：撤销该 OFD 的 flock/OFD 锁，
 * 并撤销 tgid 在该 inode 上的全部传统记录锁（Linux「关闭任一 fd 释放该
 * 进程在此文件上的所有记录锁」）。tgid 为 0 时只做 OFD 侧清理。 */
void filelock_file_closing(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t ofd,
                           uint64_t tgid);

/* close(2) 的逐 fd 钩子：传统记录锁属主是线程组，POSIX/Linux 语义是「关闭
 * 任一 fd 即释放本进程在该文件上的全部记录锁」（dup 出来的其余 fd 也拦不住）。
 * 只清 tgid 的记录锁，绝不动该描述上的 flock/OFD 锁——那些要等最后一个引用
 * 消失（filelock_file_closing）才释放。 */
void filelock_posix_close(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t tgid);

/* 进程退出兜底：撤销该线程组的全部传统记录锁。 */
void filelock_task_exit(uint64_t tgid);

/* 当前传统记录锁属主（tgid；无任务上下文为 0）。 */
uint64_t filelock_current_tgid();

/* 当前任务的 lwp pid（GETLK 报告用；无任务上下文为 0）。 */
uint32_t filelock_current_pid();

/* 当前在用的锁条目数（观测/自测用）。 */
int filelock_count();

/* 启动自测：返回 0 表示全部通过，否则为失败的步骤号（1..N）。 */
int filelock_selftest();

} // namespace wenkernel::vfs

#endif /* __cplusplus */

#ifdef __cplusplus
extern "C" {
#endif

/* fd 面的 C 桥（实现于 vfs.cpp，需要看见 FileObj）：fcntl/flock 的底座。
 * 返回 0 或负 errno；getlk 成功时写 out_*（无冲突 out_type = F_UNLCK）。 */
int wenkernel_filelock_setlk(int fd, int type, int whence, long long start, long long len,
                             int ofd, int wait);
int wenkernel_filelock_getlk(int fd, int type, int whence, long long start, long long len,
                             int ofd, int* out_type, long long* out_start,
                             long long* out_len, int* out_pid);
int wenkernel_filelock_flock(int fd, int op);
void wenkernel_filelock_task_exit(long long tgid);
long long wenkernel_filelock_current_tgid(void);
int wenkernel_filelock_selftest(void);
int wenkernel_filelock_count(void);
/* M21：/proc/locks 枚举——按序号取第 index 条仍生效的锁，返回 1/0。
 * out_pid 对 OFD 锁为 -1，out_end 为半开区间上界。 */
int wenkernel_filelock_snapshot(unsigned int index, unsigned int* out_family,
                                unsigned int* out_owner_kind, unsigned int* out_type,
                                int* out_pid, unsigned long long* out_ino,
                                unsigned long long* out_start, unsigned long long* out_end);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_FS_FILELOCK_H */
