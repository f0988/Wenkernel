/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_RMAP_H
#define WENKERNEL_KERNEL_MM_RMAP_H

/* 反向映射（RMAP，M16.1）：物理页 → 所有映射它的 (页表根, 虚拟地址)。
 *
 * 用来回答「这页被谁映射着」，是 COW 批量破坏、KSM 合并、页缓存回收、
 * swap 换出（判断可淘汰）共同需要的信息。桩点在 pagetable 低层：任何建立
 * 用户映射（map_in）、拆除映射（unmap_in）、改 PTE（write_pte_in /
 * walk_user_in 原位改）、销毁页表树（free_user_tree）都同步维护这里。
 *
 * 设计取舍：固定池 + 链式哈希，无分配、无锁、O(1) 平均。**表满时 rmap_add
 * 返回 false（不记录）**，此时 RMAP 不完整但正确性不受影响：COW 只破坏
 * 触发缺页的那一个 PTE 也是正确的（其它映射保持只读，各自缺页时再复制），
 * 只是失去批量能力；KSM 只合并「所有映射都已知」的页，因此不会误合并。
 *
 * 已知限制（与页表的 SMP 无锁一致，见 docs/refactor_plan.md）：
 * 并发 map/unmap 同一物理页时表项可能短暂不一致；本模块只做插入/摘除，
 * 不做跨 CPU 屏障，代价是统计偏差而不是页表破坏。 */

#include <stdint.h>

namespace wenkernel::mm {

void rmap_init(void);

/* 记录一条映射。同一 (phys,root,va) 重复登记会被去重，返回 true。 */
bool rmap_add(uint64_t phys, uint64_t root, uint64_t va);

/* 摘除一条映射。不存在返回 false。 */
bool rmap_remove(uint64_t phys, uint64_t root, uint64_t va);

/* 摘除某个页表根下的全部映射（mm 销毁时调用）。返回摘除条数。 */
int rmap_remove_root(uint64_t root);

/* 该物理页当前记录的映射数。 */
int rmap_count(uint64_t phys);

/* 遍历某物理页的全部映射；cb 返回 false 提前停止。
 * 返回实际回调次数。实现先快照再回调，因此 cb 里可以安全地改 PTE
 * （那会通过 pagetable 的桩点摘除表项）。单页映射超过快照容量（32）时
 * 只处理前 32 条，其余留待下一轮（KSM 周期扫描会收敛）。 */
typedef bool (*RmapCallback)(void* ctx, uint64_t root, uint64_t va);
int rmap_foreach(uint64_t phys, RmapCallback cb, void* ctx);

/* 统计：已登记表项数 / 池耗尽次数（供 /proc/meminfo 与诊断）。 */
unsigned long long rmap_entry_count(void);
unsigned long long rmap_overflow_count(void);

bool rmap_selftest(void);

} // namespace wenkernel::mm

#endif /* WENKERNEL_KERNEL_MM_RMAP_H */

