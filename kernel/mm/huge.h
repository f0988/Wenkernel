/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_HUGE_H
#define WENKERNEL_KERNEL_MM_HUGE_H

/* M17：透明大页（Transparent Huge Pages，2 MiB PMD）。
 *
 * 目标：匿名私有映射可以用一个 2 MiB 页表项覆盖 512 个 4 KiB 页，减少 TLB
 * 缺失与页表遍历。实现上刻意「小步」：
 *  - 只支持 2 MiB（PD）大页，不做 1 GiB（PUD）大页；
 *  - 只有 3 种策略：never / madvise / always，默认 madvise（与 Linux 6.8+
 *    一致：只有显式 MADV_HUGEPAGE 的区间才尝试大页，避免影响既有
 *    busybox/apk 等对内存布局敏感的路径）；
 *  - 大页只在「整段未映射」时建立：mmap/brk 的 map_pages 先尝试 2 MiB，
 *    失败就退回 4 KiB；MADV_HUGEPAGE 另行折叠已有 4 KiB 页（先试零拷贝的
 *    原地折叠，失败再走拷贝式折叠，见 `collapse_copy`）；
 *  - 大页不换出（swap 的叶子遍历跳过 HUGE 项）、不参与 KSM（walk 同样跳过）；
 *  - fork 会先拆分父进程大页，再走 4 KiB COW 路径（Linux 的 THP fork 语义
 *    也是拆分为子页）；
 *  - munmap/mprotect/COW 遇到大页时由 pagetable 透明拆分为 512 个 4 KiB
 *    项。拆分后 512 个子页仍属于同一个 order-9 物理块，因此由本文件的
 *    「块登记表」记账，最后一个子页释放时才把整块还给 PMM。
 *
 * 偏差（记 docs/refactor_plan.md §5 / docs/memory.md）：
 *  - khugepaged 只在 MADV_HUGEPAGE 之后启动，且每轮只扫当前存活进程的
 *    MR_HUGEPAGE 区间，折叠预算固定；没有 Linux 的扫描优先级/退避；
 *  - MADV_NOHUGEPAGE 不会拆分已有大页（Linux 同样不拆）；
 *  - 没有 THP 换出、迁移、NUMA、transparent_hugepage/defrag 策略。
 */

#include <stdint.h>

namespace wenkernel::mm {

enum class HugePolicy : int {
    Never = 0,
    Madvise = 1, /* 仅 MR_HUGEPAGE 区间（默认） */
    Always = 2,  /* 除 MR_NOHUGEPAGE 之外都尝试 */
};

struct HugeStats {
    unsigned long long live_pages; /* 当前未拆分的 2 MiB 大页数 */
    unsigned long long live_bytes;
    unsigned long long collapsed;  /* MADV_HUGEPAGE/khugepaged 折叠成功次数 */
    unsigned long long skipped;    /* 折叠尝试但因条件不满足跳过 */
    unsigned long long fallbacks;  /* 建大页失败退回 4 KiB 的次数 */
};

/* 复位统计与策略（默认 madvise）。必须在 PMM/页表就绪之后、任何用户页出现之前调用。 */
void huge_init(void);

HugePolicy huge_policy(void);
bool huge_policy_set(HugePolicy policy);
const char* huge_policy_name(HugePolicy policy);
const char* huge_policy_name(void);

/* va 所在的 2 MiB 段是否允许建立大页（策略 + mmrange 位）。 */
bool huge_range_allowed(uint64_t root, uint64_t va);

/* 在 va 建立 2 MiB 大页（要求 va/整段未映射）。失败返回 false，调用方退回 4 KiB。 */
bool huge_try_map(uint64_t root, uint64_t va, uint64_t flags4k);

/* 从 va 起把尽可能多的完整 2 MiB 段建为大页；返回已建字节数。 */
uint64_t huge_map_range(uint64_t root, uint64_t va, uint64_t len, uint64_t flags4k);

/* 尝试把 [va,va+len) 内的 4 KiB 页折叠为大页；返回折叠数。 */
unsigned huge_collapse_range(uint64_t root, uint64_t va, uint64_t len);

/* MADV_HUGEPAGE 的落地动作：先同步折叠一次，再启动 khugepaged。 */
unsigned huge_apply_madvise(uint64_t root, uint64_t va, uint64_t len);

void huge_stats(HugeStats* out);
bool huge_selftest(void);

/* 以下四个是 pagetable.cpp / pgref.cpp 的记账钩子（内核内部使用）。 */
bool huge_block_register(uint64_t base);
void huge_block_live(uint64_t base, unsigned live);
void huge_block_drop(uint64_t base);
int huge_subpage_release(uint64_t phys);

} // namespace wenkernel::mm

/* C 桥：procfs/sysfs 与 pagetable/pgref 的记账钩子。 */
extern "C" {

int wenkernel_huge_policy(void);
int wenkernel_huge_policy_set(int policy);
const char* wenkernel_huge_policy_name(void);
void wenkernel_huge_stats(unsigned long long* live_pages, unsigned long long* live_bytes,
                          unsigned long long* collapsed, unsigned long long* skipped);

/* 2 MiB 块的归属登记（arch/x86_64/mm/pagetable.cpp 调用）。
 * register 返回 0 表示登记表满，调用方必须拒绝建立大页。 */
int wenkernel_huge_block_register(unsigned long long base);
void wenkernel_huge_block_live(unsigned long long base, unsigned live);
void wenkernel_huge_block_drop(unsigned long long base);

/* pgref 在「最后一个映射者放弃」时调用：返回 1 表示该页属于某个 2 MiB 块、
 * 已由本模块记账（调用方不得再把它单独还给 PMM）。 */
int wenkernel_huge_subpage_release(unsigned long long phys);

} // extern "C"

#endif /* WENKERNEL_KERNEL_MM_HUGE_H */
