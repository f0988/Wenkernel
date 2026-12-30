/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_PAGECACHE_H
#define WENKERNEL_KERNEL_FS_PAGECACHE_H

#include <stdint.h>

#include "kernel/fs/vfs.h"

/* 页缓存 + 回写（M16.1）。
 *
 * 现状（改造前）：VFS 的 read/write 直接落到后端，ext2 每次 write 都写穿到盘，
 * 文件 mmap 在 uspace_mmap 里逐页 pmm_alloc + ops->read 拷进私有页。
 * 结果是每次 read 都是一次 4 KiB 停等块 IO，mmap 的文件与 fd 读写彼此不可见，
 * fsync 恒 0（因为压根没有缓存）。
 *
 * 本模块提供：
 *  - 以 (superblock, inode, 页号) 为键的页缓存，页本身是 pmm 的 0 阶页，
 *    内核经 direct_map 访问；
 *  - 读路径命中直接拷贝、未命中按需装入（含整段预读）；
 *  - 写路径先写缓存并置脏，由 kflushd 周期回写，fsync/fdatasync 走
 *    flush_inode 真等落盘；
 *  - 文件 mmap：MAP_SHARED 直接映射缓存页（写即改缓存，脏位由回写线程收割），
 *    MAP_PRIVATE 映射同一页只读 + PTE_COW（写时复制，语义与 Linux 一致）；
 *  - 缓存页由 pgref 记账：有映射时引用计数 > 1，绝不会被回收。
 *
 * 之所以 opt-in（attach）而不是对所有文件系统生效：tmpfs 本身就在内存里，
 * 再套一层页缓存等于同一份数据存两份。只有真正落在块设备上的文件系统
 * （ext2/ext4）需要在挂载时调用 attach。 */

#ifdef __cplusplus
extern "C" {
#endif

/* 挂载时登记（重复 attach 幂等）。返回 0 或负 errno。 */
int wenkernel_pagecache_attach(void* sb);

/* 该超级块是否走页缓存。 */
int wenkernel_pagecache_attached(const void* sb);

/* 读/写：语义与 InodeOps::read/write 一致（返回字节数或负 errno）。
 * 只在 attached(sb) 时由 VFS 调用。 */
long long wenkernel_pagecache_read(void* sb, unsigned long long ino, void* buf,
                               unsigned long long off, unsigned long long len);
long long wenkernel_pagecache_write(void* sb, unsigned long long ino, const void* buf,
                                unsigned long long off, unsigned long long len);

/* fsync/fdatasync 的底座：回写该 inode 的全部脏页并等待完成。
 * 返回 0 或负 errno（后端写失败 → -EIO）。 */
int wenkernel_pagecache_fsync(void* sb, unsigned long long ino);

/* 回写所有超级块的所有脏页（sync(2) / syncfs）。失败返回负 errno。 */
int wenkernel_pagecache_fsync_all(void);

/* 截断/延展缓存视图：丢弃 EOF 之后的页，收缩页尾清零。
 *
 * **只裁缓存视图，不改变后端文件长度**：i_size 归文件系统后端所有，调用方必须
 * 先 `sb->ops->setattr(..., WENKERNEL_ATTR_SIZE)` 让后端落新长度，再调本函数
 * （vfs.cpp 的 vfs_setattr/vfs_fsetattr/vfs_open(O_TRUNC) 就是这个顺序）。
 * 只调本函数时后端 write 只增不减，文件会保留旧尾巴。 */
int wenkernel_pagecache_truncate(void* sb, unsigned long long ino, unsigned long long new_size);

/* 丢弃某 inode 的全部缓存页（unlink 最后一个名字时用；丢弃前先回写）。 */
int wenkernel_pagecache_invalidate(void* sb, unsigned long long ino);

/* msync(2)：收割映射上的脏位并回写 [off,off+len)。flags 的 MS_SYNC 位
 * （0x4）决定是否等待落盘。返回 0 或负 errno。 */
int wenkernel_pagecache_msync(void* sb, unsigned long long ino, unsigned long long off,
                          unsigned long long len, int flags);

/* readahead/posix_fadvise(WILLNEED)：预装入 [off,off+len) 的页。 */
int wenkernel_pagecache_readahead(void* sb, unsigned long long ino, unsigned long long off,
                              unsigned long long len);

/* posix_fadvise(DONTNEED)：回写后丢弃 [off,off+len) 的干净页。 */
int wenkernel_pagecache_discard(void* sb, unsigned long long ino, unsigned long long off,
                            unsigned long long len);

/* 文件 mmap：取第 index 页的物理地址并加一次映射引用（pgref）。
 * 未命中则装入。want_write 非 0 时调用方要写这页（内部置脏、保证页可写）。
 * 成功返回 0 并把 phys 写入 *out_phys；失败返回负 errno。 */
int wenkernel_pagecache_map_page(void* sb, unsigned long long ino, unsigned long long index,
                             int want_write, unsigned long long* out_phys);

/* 解除一次映射引用（munmap 时按页调用）。只退「文件映射」那 1 份引用：
 * 缓存页自身那份由淘汰/截断/失效路径归还，所以本函数永远不会把仍属于缓存的
 * 物理页还给 PMM（旧的实现走 pgref_release，在「还有 1 个所有者」时也释放，
 * 与 page_drop 撞成 `[pmm] DOUBLE RELEASE`：pc:unmap 紧随 pc:invalid）。
 * 缓存条目已经不存在（页被 truncate/invalidate 踢掉但映射还在）时照常退引用。 */
void wenkernel_pagecache_unmap_page(unsigned long long phys);

/* munmap 前收割该页映射上的 PTE 脏位（MAP_SHARED 写回的唯一来源）。 */
void wenkernel_pagecache_note_dirty(unsigned long long phys);

/* 该物理页是否属于页缓存（swap/evict 判定用：缓存页不得被换出）。 */
int wenkernel_pagecache_owns(unsigned long long phys);
int wenkernel_pagecache_owns_inode(unsigned long long phys, const void* sb,
                                   unsigned long long ino);

/* 只回写某一物理页（msync(2) 用）：先收割映射脏位，脏则立刻写后端。
 * 物理页不属于缓存（匿名页/共享段页）返回 0。 */
int wenkernel_pagecache_flush_phys(unsigned long long phys);

/* 统计：缓存页数 / 脏页数 / 命中 / 未命中 / 回写页数 / 淘汰页数。
 * pages/dirty 是现扫缓存槽得到的真值，与内部增量计数（/proc/meminfo 的
 * Cached/Dirty、脏页限流阈值）必须一致；截断后 pages 随丢弃的页下降，
 * 回写后 dirty 归零。 */
long long wenkernel_pagecache_stats(unsigned long long* pages, unsigned long long* dirty,
                                unsigned long long* hits, unsigned long long* misses,
                                unsigned long long* written, unsigned long long* evicted);

/* 内存压力下的回收：先回写再丢弃最多 pages 个干净缓存页。返回回收页数。 */
int wenkernel_pagecache_shrink(unsigned long long pages);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus

namespace wenkernel::pcache {

void init(void);
bool attached(wenkernel_vfs_superblock* sb);
int64_t read(wenkernel_vfs_superblock* sb, uint64_t ino, void* buf, uint64_t off, uint64_t len);
int64_t write(wenkernel_vfs_superblock* sb, uint64_t ino, const void* buf, uint64_t off, uint64_t len);
int flush_inode(wenkernel_vfs_superblock* sb, uint64_t ino);
int flush_sb(wenkernel_vfs_superblock* sb);
int flush_all(void);
void truncate(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t new_size);
int invalidate_inode(wenkernel_vfs_superblock* sb, uint64_t ino);
int msync(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t off, uint64_t len, int flags);
int readahead(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t off, uint64_t len);
int discard(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t off, uint64_t len);
int map_page(wenkernel_vfs_superblock* sb, uint64_t ino, uint64_t index, bool want_write,
             uint64_t* out_phys);
void unmap_page(uint64_t phys);
void note_dirty(uint64_t phys);
bool owns_page(uint64_t phys);
int flush_phys(uint64_t phys);
int shrink(unsigned long long pages);
void start_flush_thread(void);
bool selftest(void);

} // namespace wenkernel::pcache

#endif /* __cplusplus */

#endif /* WENKERNEL_KERNEL_FS_PAGECACHE_H */

