/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M16.1 KSM（Kernel Same-page Merging）—— 同内容匿名页合并。
 *
 * 设计要点：
 *  - 只有被 MADV_MERGEABLE 标记的区间参与（属性存 kernel/mm/mmrange.h 的
 *    MR_MERGEABLE 位，按 (root, va 区间) 记账）；
 *  - 合并后的页是「只读 + PTE_COW」共享页：任何一方写它都走既有的 COW
 *    #PF 路径私有化，因此不需要为 KSM 单独实现写时复制；
 *  - 物理页归属用 pgref 记账，合并时 survivor 加一次引用、被合并页释放一次；
 *  - **默认不合并**（run=false）：SMP 下扫描器与任务并发改页表时没有页表锁，
 *    自动合并的风险不可控。打开开关后由 kksmd 周期扫描。
 *
 * 偏差（记 docs/memory.md）：
 *  - 候选表是固定大小（kKsmTable 项），满了就停止合并（不淘汰）；
 *  - 不读 PTE_ACCESSED，也不做「先冷后热」的两轮筛选，直接按内容合并；
 *  - 不支持 use_zero_pages（全零页不特殊处理，按普通内容合并）。
 */
#ifndef WENKERNEL_KERNEL_MM_KSM_H
#define WENKERNEL_KERNEL_MM_KSM_H

#include <stdint.h>

namespace wenkernel::mm {

/* 初始化（清表；幂等）。 */
void ksm_init();

/* 开启/关闭合并。开启会创建 kksmd 内核线程（后台周期扫描），
 * 关闭只是让扫描器空转（已合并页保持共享，写时照旧 COW）。 */
bool ksm_set_run(bool run);
bool ksm_running();

struct KsmStats {
    uint64_t scanned;      /* 累计扫描的页数 */
    uint64_t merged;       /* 累计合并次数 */
    uint64_t sharing;      /* 当前合并页数（survivor 被共享的次数-1 累加） */
    uint64_t saved_bytes;  /* 估算节省的字节数 */
};

void ksm_stats(KsmStats* out);

/* 自测：用一个临时页表根合并两页同内容页，校验共享与引用计数。 */
bool ksm_selftest();

} // namespace wenkernel::mm

#endif /* WENKERNEL_KERNEL_MM_KSM_H */

