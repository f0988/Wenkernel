/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15 第十四批：新 mount API（fsopen/fsconfig/fsmount/move_mount/open_tree）
 *
 * 设计要点与偏差（实装未验，QEMU 未实测）：
 * - 老 mount(2) 是「一次性把 fstype + source + 选项 + 目标路径」全给齐；新 API
 *   把它拆成「上下文对象（fs_context）→ 分离挂载（detached mount）→ 挂上去」。
 *   本模块只负责两件事的状态与生命周期：fs_context 与 detached mount。
 * - **超级块仍由 Rust 侧按 fstype 构造**（procfs/sysfs/cgroup/ext2/fat 的 make_sb
 *   都在 Rust），所以 `fsmount` 的流程是：Rust 读上下文里的 fstype/source →
 *   造 sb → 交给 `mountfd_alloc` 存成一条分离挂载记录。C++ 不复制那套工厂。
 * - 分离挂载只是「持有一个 sb + 一个已挂标记」，没有独立的挂载实例状态
 *   （没有 per-mount 的 flags/rw 计数/传播属性），所以：
 *     * `open_tree(OPEN_TREE_CLONE)` 克隆出的是**同一超级块**的新引用，
 *       不是独立挂载实例；
 *     * `mount_setattr` 只能受理全零属性（真 no-op），任何非零 attr_set/
 *       attr_clr/propagation 一律 `-EOPNOTSUPP`（宁可直接拒绝，也不假装改了）。
 * - fuse 走的是「按路径直接挂」的老入口，没有可分离的 sb，`fsmount` 对它
 *   返回 `-EOPNOTSUPP`。
 */
#ifndef WENKERNEL_KERNEL_FS_FSCONTEXT_H
#define WENKERNEL_KERNEL_FS_FSCONTEXT_H

#include <stdint.h>

struct wenkernel_vfs_superblock;

namespace wenkernel::vfs {

constexpr int kMaxFsContexts = 8;
constexpr int kMaxDetachedMounts = 16;
constexpr int kFsTypeMax = 32;
constexpr int kFsSourceMax = 128;
constexpr int kFsOptsMax = 256;
/* 分离挂载记录里记下「挂到了哪个路径」，mount_setattr 改传播属性时要用。 */
constexpr int kMntPathMax = 256;

/* fsopen(2)：建一个文件系统上下文。fstype 不认识时返回 -ENODEV。 */
int fsctx_create(const char* fstype, uint32_t flags, int* out_slot);
/* fsconfig(2)：cmd 见 kernel 侧常量；key 可为 nullptr（SET_FLAG 除外）。 */
int fsctx_set(int slot, int cmd, const char* key, const char* value);
/* 读回上下文内容（Rust 侧造 sb 要用）。cap 不足返回 -ERANGE。 */
int fsctx_type(int slot, char* out, int cap);
int fsctx_source(int slot, char* out, int cap);
int fsctx_opts(int slot, char* out, int cap);
uint32_t fsctx_flags(int slot);
/* 上下文是否已 CMD_CREATE（fsmount 要求先 create）。 */
bool fsctx_created(int slot);
int fsctx_release(int slot);

/* fsmount(2)：把 sb 存成一条分离挂载记录（此时还没挂到任何路径）。 */
int mountfd_alloc(wenkernel_vfs_superblock* sb, uint32_t attr_set, int* out_slot);
/* move_mount(2)：把分离挂载挂到 target（绝对路径，目录必须已存在）。 */
int mountfd_attach(int slot, const char* target);
bool mountfd_used(int slot);
int mountfd_release(int slot);
/* open_tree(2)：取 path 所在超级块；clone!=0 时记成一条分离挂载。 */
int mountfd_probe(const char* path, int clone, int* out_slot);
/* M30：分离挂载记录里的路径（挂上去时记 target，open_tree 时记 path）。
 * 还没挂上去则写空串。cap 不足返回 -ERANGE。 */
int mountfd_path(int slot, char* out, int cap);

/* 启动链自测：只覆盖 fs_context 的字段存取与生命周期（不真挂载）。 */
bool fscontext_selftest();

}  // namespace wenkernel::vfs

extern "C" {
/* Note: fsopen(430)/fsconfig(431)/fsmount(432)/open_tree(428)/move_mount(429)
 * outbound bridges are in kernel/fs/vfs.cpp -- those APIs expose fds, FileObj
 * belongs to vfs.cpp, bridge must be where fd allocation happens. This file
 * only exports slot-level accessors and selftest. */
int wenkernel_vfs_fsctx_type(int slot, char* out, int cap);
int wenkernel_vfs_fsctx_source(int slot, char* out, int cap);
int wenkernel_vfs_fsctx_opts(int slot, char* out, int cap);
int wenkernel_vfs_fsctx_created(int slot);
/* Selftest entry (called from kmain). */
bool wenkernel_fscontext_selftest(void);
}

#endif  // WENKERNEL_KERNEL_FS_FSCONTEXT_H
