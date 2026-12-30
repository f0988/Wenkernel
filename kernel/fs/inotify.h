/* SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef WENKERNEL_KERNEL_FS_INOTIFY_H
#define WENKERNEL_KERNEL_FS_INOTIFY_H

#ifdef __cplusplus

#include <stdint.h>

namespace wenkernel::vfs {

/* 实例上限：并发 inotify fd 数量（与 epoll 一样是静态表）。 */
constexpr int kInotifyMaxInstances = 8;
/* 每实例 watch 上限。 */
constexpr int kInotifyMaxWatches = 64;
/* 每实例待投递事件上限（超出丢新事件 + IN_Q_OVERFLOW）。 */
constexpr int kInotifyQueueEvents = 32;
/* 事件名最大字节数（含结尾 NUL）。 */
constexpr int kInotifyNameMax = 64;
/* 单条事件的线上长度：wd + mask + cookie + len + name。 */
constexpr int kInotifyEventHeader = 16;

/* inotify 事件掩码（Linux uapi 值）。 */
constexpr uint32_t kInAccess = 0x00000001;
constexpr uint32_t kInModify = 0x00000002;
constexpr uint32_t kInAttrib = 0x00000004;
constexpr uint32_t kInCloseWrite = 0x00000008;
constexpr uint32_t kInCloseNowrite = 0x00000010;
constexpr uint32_t kInOpen = 0x00000020;
constexpr uint32_t kInMovedFrom = 0x00000040;
constexpr uint32_t kInMovedTo = 0x00000080;
constexpr uint32_t kInCreate = 0x00000100;
constexpr uint32_t kInDelete = 0x00000200;
constexpr uint32_t kInDeleteSelf = 0x00000400;
constexpr uint32_t kInMoveSelf = 0x00000800;
constexpr uint32_t kInUnmount = 0x00002000;
constexpr uint32_t kInQOverflow = 0x00004000;
constexpr uint32_t kInIgnored = 0x00008000;
constexpr uint32_t kInOnlyDir = 0x01000000;
constexpr uint32_t kInDontFollow = 0x02000000;
constexpr uint32_t kInExclUnlink = 0x04000000;
constexpr uint32_t kInMaskCreate = 0x10000000;
constexpr uint32_t kInMaskAdd = 0x20000000;
constexpr uint32_t kInIsDir = 0x40000000;
constexpr uint32_t kInOneShot = 0x80000000;
constexpr uint32_t kInAllEvents = 0x00000FFF;

/* inotify_init(2)（253）/inotify_init1(2)（294）。flags 只认
 * kInNonBlock/kInCloExec（由调用方做位校验），返回 0 或负 errno，
 * fd 槽号写 out_instance。 */
int inotify_inst_create(int flags, int* out_fd);

/* inotify_add_watch(2)（254）：watch 或更新 path 上的掩码。
 * mask 含 kInMaskCreate 且该路径无 watch 时返回 -ENOENT；命中已有 watch
 * 且未置 kInMaskAdd 时替换掩码（Linux 语义）。成功返回 wd（>=1）。 */
int inotify_inst_add_watch(int fd, const char* path, uint32_t mask, int* out_wd);

/* inotify_rm_watch(2)（255）：删除 wd，并向该实例投递一条 IN_IGNORED。 */
int inotify_inst_rm_watch(int fd, int wd);

/* 就绪判定（供 vfs_poll）：队列非空即可读。 */
bool inotify_inst_readable(int slot);

/* 读一条事件（供 vfs_read）：buf 至少 16 字节；len 小于该事件总长时
 * 返回 -EINVAL（Linux 同样要求缓冲容纳整条）。无事件返回 -EAGAIN。 */
int64_t inotify_inst_read(int slot, void* buf, uint64_t len);

/* 打开文件描述回收（fileobj_put）：清空实例与其全部 watch。 */
void inotify_inst_release(int slot);

/* VFS 钩子。self_mask 与 dir_mask 对 path 的解释不同（两种调用形态不要混用）：
 *  - self_mask：path 是**操作对象自身**的绝对路径，事件投给该 inode 上的 watch，
 *    name 恒为空（IN_OPEN/IN_MODIFY/IN_CLOSE_WRITE/IN_ATTRIB 用这种）。
 *  - dir_mask：path 是**父目录**的绝对路径，child 是子项名（可空），事件投给该父
 *    目录上的 watch，事件名取 child（IN_CREATE/IN_DELETE/IN_MOVED_* 用这种，
 *    见 kernel/fs/vfs.cpp:1420 等）。早期实现把 dir_mask 的 path 当子项全路径再
 *    split_parent 一次，事件因此投给祖父目录。
 * 只有 inode 没有路径时直接调 inotify_notify_ino。
 * cookie 用于 IN_MOVED_FROM/IN_MOVED_TO 配对。 */
void inotify_notify_ino(const void* sb, uint64_t ino, uint32_t mask, const char* name, uint32_t cookie);
void inotify_notify_path(const char* path, uint32_t self_mask, uint32_t dir_mask,
                         const char* child, uint32_t cookie);

/* 改名事件的配对 cookie：单调递增、跳过 0（0 表示「无 cookie」）。 */
uint32_t inotify_cookie_next();

/* 启动链自测（kmain 的 `[inotify] self-test`）：真造文件/unlink 走一遍
 * watch → 事件 → rm_watch 全链，不依赖用户 mm。 */
bool inotify_selftest();

}  // namespace wenkernel::vfs

#endif /* __cplusplus */

#endif /* WENKERNEL_KERNEL_FS_INOTIFY_H */

