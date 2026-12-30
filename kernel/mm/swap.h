/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_SWAP_H
#define WENKERNEL_KERNEL_MM_SWAP_H

/*
 * M11.4：swap 交换分区（内存压力兜底）。
 *
 * 形态：cmdline swap=/dev/<name> 指定一个裸块设备，4 KiB slot 粒度；
 * slot 0（首个 4096 字节）为头部（魔数 + slot 数），数据 slot 从字节
 * 4096 起。首次挂载时头部缺失则当场格式化（无 mkswap 工具，偏差）。
 *
 * 换出对象：仅「匿名用户页」——present + PTE_USER + 物理页落在 RAM
 * （PMM 管理范围）内 + 非页表页 + 非 DRM MMIO 映射。换出后 PTE 变为
 * present=0 + PTE_SWAPPED(bit62) + slot 序号(bits 12..47)，保留
 * PTE_WRITE/PTE_USER/PTE_NX；缺页时按原权限换回。
 *
 * 淘汰策略：两段时钟——先全量清访问位（pass 1），再换出 A==0 的页
 * （pass 2），每次 swap_reclaim 只换出 max_pages 页。
 *
 * 触发点：匿名页分配失败（map_pages/mmap/elf 装载）→ 换出后重试一次
 * （真正的 OOM 规避点）；brk/mmap 入口做 ~5% 水位预换出；另有 kswapd
 * 内核线程在水位以下周期性回收（M11.8，任务上下文做停等块 I/O）。
 *
 * 用户态入口：Linux swapon(167)/swapoff(168)，路径按块设备名匹配
 * （/dev/vda 或裸名 vda）；swapfile 不支持（返 -EINVAL）。
 */

#include <stdint.h>

namespace wenkernel::mm {

/* 初始化（kmain 在块设备注册后调用）：读/写头部、确定 slot 数。
 * 返回是否成功（设备不可读/无空间则失败，swap 保持停用）。 */
bool swap_init(unsigned blk_index);

/* swap 是否已启用。 */
bool swap_active(void);

/* 换出至多 max_pages 页（两段时钟）。返回实际换出页数。 */
int swap_reclaim(int max_pages);

/* #PF 缺页路径：当前 CR3 下 va 若为 swap 项则换回内存。
 * 返回是否已恢复（false = 不是 swap 项或换回失败）。 */
bool swap_try_page_in(uint64_t va);

/* 指定根页表下把 va 的 swap 项换回内存（fork 钩子用）。 */
bool swap_page_in_root(uint64_t root, uint64_t va);

/* 水位检查：PMM 空闲 < 总量 5%。 */
bool swap_low_memory(void);

/* 启动后台回收线程 kswapd（幂等；swap 未启用时也会等到启用后再工作）。 */
bool swap_start_background(void);

/* swapon/swapoff 后端：dev_name 为 /dev/<name> 或裸 <name>（块设备名）。
 * 返回 0 或负 errno（-EBUSY 已启用、-ENODEV 无此设备、-EINVAL 参数/
 * 非块设备、-EIO 头部/IO 失败）。swap_disable 会把所有 swap 项换回
 * 内存，任一页换回失败则保持启用并返 -EIO（避免丢页）。 */
int swap_enable(const char* dev_name);
int swap_disable(void);

} // namespace wenkernel::mm

/* pagetable.cpp 的所有权钩子（C 链接）。 */
extern "C" {
/* fork 深拷贝遇到 swap 项：先把源根页表该页换回内存。
 * 返回 1 = 已恢复（或本来就不是 swap 项），0 = 换回失败应跳过该叶子。 */
int wenkernel_swap_fork_page(unsigned long long root, unsigned long long va);
/* 进程退出/解除映射路径释放 swap 项的 slot。 */
void wenkernel_swap_release_entry(unsigned long long pte);
}

#endif /* WENKERNEL_KERNEL_MM_SWAP_H */

