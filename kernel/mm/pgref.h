/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_PGREF_H
#define WENKERNEL_KERNEL_MM_PGREF_H

/* 物理页引用计数（M16.1：COW / 页缓存 / KSM 的共享基础）。
 *
 * 为什么不在 pmm 里做：pmm 的 order>0 路径（内核堆、ELF 整文件缓冲）按
 * 「谁分配谁释放」记账，没有「多个所有者」概念，改它的 release 语义会让
 * 大量按 order 释放的调用点失配。这里只在「0 阶用户页」这一层加一层
 * 引用计数，pmm 语义完全不变。
 *
 * 存储语义：S == 0 表示恰好 1 个所有者（绝大多数页从未被共享，不占表项
 * 语义空间也省掉一次写）；S 只能取 0 或 [2, 0xFFFF]。这样刚分配出来、
 * 从没被共享过的页天然就是「引用计数 1」，所有旧的 pmm 调用点不需要
 * 先登记就直接兼容。
 *
 * 满 0xFFFF 表示钉住（不可再共享）：pgref_inc 返回 false，调用方退回深拷贝
 * 或拒绝合并，绝不允许溢出回绕。 */

#include <stdint.h>

namespace wenkernel::mm {

/* 初始化引用计数表（丢给 .bss 即可，但保留显式入口便于自检与复位）。 */
void pgref_init(void);

/* 当前所有者数（未登记过的页返回 1）。 */
uint32_t pgref_count(uint64_t phys);

/* 增引用：成功返回 true。S==0 → 2；否则 ++。溢出（0xFFFF）返回 false。 */
bool pgref_inc(uint64_t phys);

/* 减引用：返回减完后的所有者数（0 表示调用方应真正释放物理页）。 */
uint32_t pgref_dec(uint64_t phys);

/* 减引用并在归零时直接释放物理页（0 阶）。这是「放弃一页」的统一出口，
 * 等价于旧代码里的 pmm_release_pages_tag(phys, 0, tag)。 */
void pgref_release(uint64_t phys, const char* tag);

/* 自检：inc/dec 对称、跨 0/2 边界、未登记页计 1、溢出保护。 */
bool pgref_selftest(void);

} // namespace wenkernel::mm

/* C 桥（pagetable.cpp / uspace.cpp / Rust 侧都走这里）。 */
extern "C" {

/* 放弃一个 0 阶用户页：引用计数归零才真正还给 pmm。 */
void wenkernel_page_release(unsigned long long phys, const char* tag);

/* 当前所有者数。 */
unsigned wenkernel_page_refcount(unsigned long long phys);

/* 增引用（返回 1 成功 / 0 钉住或越界）。 */
int wenkernel_page_ref_inc(unsigned long long phys);

/* 统计：共享页数（owner >= 2）与引用计数表溢出次数，供 /proc/meminfo 用。 */
unsigned long long wenkernel_page_shared_pages(void);
unsigned long long wenkernel_page_ref_overflow(void);

} // extern "C"

#endif /* WENKERNEL_KERNEL_MM_PGREF_H */

