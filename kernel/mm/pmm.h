/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_PMM_H
#define WENKERNEL_KERNEL_MM_PMM_H

/* 物理内存管理：buddy 分配器（C++）。
 * 以 4 KiB 页帧为单位，阶 0..12（最大 16 MiB 连续块）。
 * 内存来源为 kernel/mm 的统一内存映射（e820 / EFI）。
 * 上限取 12 是为了让内核堆能一次拿到放得下 Alpine rootfs 里
 * libcrypto.so.3（约 4.8 MiB）这类单个文件的连续块。 */

#include <stdint.h>

namespace wenkernel::mm {

#define WENKERNEL_PAGE_SHIFT     12
#define WENKERNEL_PAGE_SIZE      (1ULL << WENKERNEL_PAGE_SHIFT)
#define WENKERNEL_PMM_MAX_ORDER  12

/* 初始化：从统一内存映射构建空闲链表位图；保留低 1 MiB 与内核镜像区。 */
void pmm_init(void);

/* 分配 2^order 个连续物理页，返回物理基址；失败返回 0。 */
uint64_t pmm_alloc_pages(unsigned order);

/* M29：分配整块位于 [0, limit) 内的 2^order 个连续物理页；失败返回 0。
 * 供 Linux .ko 加载器使用——低地址在恒等映射内，模块才能用
 * -mcmodel=kernel 生成的 32 位 PC 相对重定位引用内核符号。 */
uint64_t pmm_alloc_pages_below(uint64_t limit, unsigned order);

/* 释放以 phys 起始的 2^order 个物理页（phys 须按块大小对齐）。 */
void pmm_release_pages(uint64_t phys, unsigned order);

/* [dbg] 诊断变体：tag 为调用点标签（<=15 字符，如 "pg:free-leaf"）。
 * 记录进环形历史，DOUBLE RELEASE 时回溯打印该页最近的事件，
 * 用于定位「同一物理页被分给两个所有者」的第一因。 */
uint64_t pmm_alloc_pages_tag(unsigned order, const char* tag);
void pmm_release_pages_tag(uint64_t phys, unsigned order, const char* tag);

uint64_t pmm_total_bytes(void);
uint64_t pmm_free_bytes(void);
unsigned pmm_max_order(void);

/* 分配/释放自检，返回是否通过。 */
bool pmm_selftest(void);

} // namespace wenkernel::mm

#endif /* WENKERNEL_KERNEL_MM_PMM_H */

