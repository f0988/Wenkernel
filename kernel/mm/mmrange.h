/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_MMRANGE_H
#define WENKERNEL_KERNEL_MM_MMRANGE_H

/* 地址空间区间属性表（M16.1：mlock / madvise / KSM 的落地基础）。
 *
 * WenKernel 没有 Linux 的 VMA 树：用户地址空间由 uspace.cpp 的「映射即页表」
 * 模型管理，mmap/munmap/brk 直接改页表。可 mlock、MADV_DONTDUMP、MADV_MERGEABLE
 * 这类「同一段地址上的策略」必须另存一份，否则无从查询某页是否允许换出。
 * 这个模块就是那份「软 VMA」：按页表根记账的区间表，只存属性位，不存文件
 * 后端（文件语义仍由页缓存按 inode 提供）。
 *
 * 结构：固定池（2048 条）+ 区间切分/合并。操作是 O(表项数) 线性扫描，
 * 对 mlock/madvise 这类低频 syscall 足够；换出扫描的热路径先看全局
 * 「有没有任何 locked 区间」这一字节，没有就零成本放行。 */

#include <stdint.h>

namespace wenkernel::mm {

enum : uint32_t {
    MR_LOCKED = 1u << 0,      /* mlock/mlockall：不得换出、不得迁移 */
    MR_DONTDUMP = 1u << 1,    /* MADV_DONTDUMP */
    MR_MERGEABLE = 1u << 2,   /* MADV_MERGEABLE（KSM 候选） */
    MR_HUGEPAGE = 1u << 3,    /* MADV_HUGEPAGE（M17：可建立 2 MiB 大页） */
    MR_NOHUGEPAGE = 1u << 4,  /* MADV_NOHUGEPAGE */
    MR_DONTFORK = 1u << 5,    /* MADV_DONTFORK：fork 后子进程不继承 */
    MR_WIPEONFORK = 1u << 6,  /* MADV_WIPEONFORK：fork 后子进程清零 */
};

void mmrange_init(void);

/* 在 [start,end) 上置位（set=true）或清位（set=false）。start/end 按页对齐
 * （实现内部会再夹到页边界兜底），end 不含。
 *
 * 语义是「按掩码叠加/清除」，不是整体替换：已有别的属性位的段落保留其余位；
 * 置位时该区间内**还没有记录**的段落会新建一条（清位不新建——没有记录
 * 本来就等于没置位）。等价于 Linux VMA 上 madvise/mlock 的按区间改标志。
 * 返回 false 表示区间表满：此时不修改任何条目（无半成品），调用方应回滚
 * 并返回 -ENOMEM。 */
bool mmrange_apply(uint64_t root, uint64_t start, uint64_t end, uint32_t bits, bool set);

/* 查 va 所在区间的属性位；没有记录返回 0。 */
uint32_t mmrange_query(uint64_t root, uint64_t va);

/* 区间内是否命中任一掩码位。 */
bool mmrange_any(uint64_t root, uint64_t start, uint64_t end, uint32_t mask);

/* 摘掉某页表根的全部区间记录（mm 销毁 / execve 全量重建时）。 */
void mmrange_remove_root(uint64_t root);

/* 遍历某根下命中掩码的区间；cb 返回 false 提前停止。 */
typedef bool (*MmRangeCallback)(void* ctx, uint64_t start, uint64_t end, uint32_t bits);
int mmrange_foreach(uint64_t root, uint32_t mask, MmRangeCallback cb, void* ctx);

/* 已 mlock 的字节数（查 RLIMIT_MEMLOCK 用）。 */
uint64_t mmrange_locked_bytes(uint64_t root);

/* 全局是否存在任何区间记录（换出扫描的快路径判断）。 */
bool mmrange_present(void);

/* 统计：表项数 / 表满次数。 */
unsigned long long mmrange_entry_count(void);
unsigned long long mmrange_overflow_count(void);

bool mmrange_selftest(void);

} // namespace wenkernel::mm

#endif /* WENKERNEL_KERNEL_MM_MMRANGE_H */

