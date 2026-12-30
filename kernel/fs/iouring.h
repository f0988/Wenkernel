/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_IOURING_H
#define WENKERNEL_KERNEL_FS_IOURING_H

#include <stdint.h>

/* M15 第十五批：io_uring_setup(425) / io_uring_enter(426) / io_uring_register(427)。
 *
 * 目标不是复刻 Linux 的异步引擎，而是让「用 io_uring 的现代程序」能跑起来并
 * 得到正确结果：ring 布局按 Linux uapi 摆放（liburing 的 offsets/sizes 假设
 * 全部满足），提交的请求在 io_uring_enter 里**同步执行并立刻回填 CQE**。
 *
 * 结构（全部由内核持有物理页，用户经 mmap 共享映射；所有权归本模块）：
 *   sq ring 1 页（head@0 tail@4 mask@8 entries@12 flags@16 dropped@20 array@32）
 *   cq ring 1 页（head@0 tail@4 mask@8 entries@12 overflow@16 flags@20 cqes@64）
 *   sqe 区  2 页（entries * 64 字节）
 * entries 上限 128（取 2 的幂），cq_entries = entries * 2。
 *
 * 明确偏差（都写进 docs/m10_compat.md）：
 *   1) 没有异步：请求在 enter 里同步做完，CQE 由 enter 填；因此
 *      IORING_SETUP_SQPOLL/IOPOLL/提交队列轮询一律 -EINVAL。
 *   2) 只实现 IORING_OP_NOP / READ / WRITE；其余 opcode 回 -EOPNOTSUPP 的
 *      错误 CQE（不是静默丢弃）。
 *   3) io_uring_register 全部子命令 -EOPNOTSUPP（固定缓冲/固定文件不支持）。
 *   4) enter 必须先 mmap 过 ring（mapped==0 时 -EINVAL），否则内核没有用户
 *      可写的 head/tail 通道。
 *   5) SQE 里的 offset 只在 != -1 时生效，语义为「从该偏移读写，结束后恢复
 *      文件游标」。 */

namespace wenkernel::vfs {

constexpr int kMaxIoRings = 8;
constexpr unsigned kIoUringMaxEntries = 128;
constexpr unsigned kIoUringSqRingBytes = 4096;
constexpr unsigned kIoUringCqRingBytes = 4096;
constexpr unsigned kIoUringSqeBytes = 2 * 4096;
constexpr unsigned kIoUringParamsBytes = 120;
constexpr unsigned kIoUringSqeSize = 64;
constexpr unsigned kIoUringCqeSize = 16;

/* mmap 的 offset 约定（与 Linux 一致）。 */
constexpr uint64_t kIoUringOffSqRing = 0ULL;
constexpr uint64_t kIoUringOffCqRing = 0x8000000ULL;
constexpr uint64_t kIoUringOffSqes = 0x10000000ULL;

/* io_uring_setup：entries 向上收敛到 2 的幂并截到上限；params_out 是 120 字节
 * 的内核缓冲（由 syscall 层拷回用户）。成功时 *out_slot 是 ring 槽号。 */
int iouring_create(unsigned entries, unsigned char* params_out, int* out_slot);

/* io_uring_enter：把提交队列里最多 to_submit 条请求做完并回填 CQE，
 * 返回实际处理的请求数（>=0）或负 errno。 */
int iouring_enter(int slot, unsigned to_submit, unsigned min_complete, unsigned flags);

/* io_uring_register：本内核不支持固定缓冲/固定文件，一律 -EOPNOTSUPP。 */
int iouring_register(int slot, unsigned opcode, const void* arg, unsigned nr_args);

/* CQ 里有待取条目（poll/read 用）。 */
bool iouring_readable(int slot);

/* 释放槽位与全部物理页。 */
void iouring_release(int slot);

/* mmap 的物理页解析：offset 命中三个约定之一且 size 不超界时，把该区域的
 * 物理页写进 out_pages 并返回 1（表示「已处理」）；不是本模块的 offset 返回
 * 0；参数非法返回负 errno。 */
int iouring_mmap_resolve(int slot, uint64_t offset, uint64_t size,
                         uint64_t* out_pages, unsigned long long max_pages);

/* 映射建立后由 vfs 侧调用，标记 ring 已可被用户驱动。 */
void iouring_mark_mapped(int slot, int delta);

bool iouring_selftest();

}  // namespace wenkernel::vfs

extern "C" {
/* 自测入口（kmain 调用）。 */
bool wenkernel_iouring_selftest(void);
}

#endif  // WENKERNEL_KERNEL_FS_IOURING_H

