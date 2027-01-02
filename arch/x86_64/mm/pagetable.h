/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_MM_PAGETABLE_H
#define WENKERNEL_ARCH_X86_64_MM_PAGETABLE_H

/* x86_64 4 级页表管理（C++）。
 * 内核采用「低地址恒等映射 + 高半区直接映射」布局：
 *  - 恒等映射 [0, 1GiB)：保证正在执行的引导代码/栈/静态页表可访问；
 *  - 直接映射 [DIRECT_MAP_BASE, +phys_limit)：物理内存线性映射，供内核按物理地址访问。 */

#include <stdint.h>

namespace wenkernel::arch {

constexpr uint64_t PAGE_SIZE = 4096;
constexpr uint64_t PAGE_SIZE_2M = 0x200000;
constexpr uint64_t DIRECT_MAP_BASE = 0xFFFF800000000000ULL;
/* MMIO/ACPI 临时映射窗口：与直接映射、LAPIC 窗口分属不同 PML4 槽。 */
constexpr uint64_t MMIO_BASE = 0xFFFF900000000000ULL;

constexpr uint64_t PTE_PRESENT = 1ULL << 0;
constexpr uint64_t PTE_WRITE = 1ULL << 1;
constexpr uint64_t PTE_USER = 1ULL << 2;
constexpr uint64_t PTE_PCD = 1ULL << 4; /* 禁止缓存（用于 MMIO，如 LAPIC） */
constexpr uint64_t PTE_HUGE = 1ULL << 7;
constexpr uint64_t PTE_NX = 1ULL << 63;
constexpr uint64_t PTE_ADDR_MASK = 0x000FFFFFFFFFF000ULL;
constexpr uint64_t PTE_ACCESSED = 1ULL << 5;  /* 硬件访问位（LRU 依据） */
constexpr uint64_t PTE_DIRTY    = 1ULL << 6;
/* M11.4：swap 项标记。present=0 的表项归软件定义（硬件忽略）；bit 62
 * 作 swap 标记，bits 12..47 存 slot 序号，PTE_WRITE/PTE_USER/PTE_NX
 * 原样保留，swap-in 时按原权限重建映射。 */
constexpr uint64_t PTE_SWAPPED  = 1ULL << 62;
/* M15：共享页标记（软件位 bit 9）。SysV shm 的页由段对象持有、跨进程/跨 fork
 * 别名映射到同一物理页；unmap/进程退出/swap 都必须识别它，绝不能把页归还
 * PMM（否则另一个进程仍在写的页会被别人重新分配），也不能换出。
 * fork 复制页表时保留该位并直接别名同一物理页（Linux 共享映射语义）。 */
constexpr uint64_t PTE_SHARED   = 1ULL << 9;
/* M15.1：写时复制标记（软件位 bit 58）。fork 后父子共享同一物理页，双方
 * 的叶子项都去掉 PTE_WRITE 并置 PTE_COW；任何一方写入触发 #PF，由
 * uspace_cow_fault 复制出私有页并恢复 PTE_WRITE。物理页的共享计数由
 * kernel/mm/pgref 记账（不能用 pmm 的位图：pmm 没有引用计数概念）。
 * bit 58 在 52..58 的软件位区间内，swap 项与 PTE_SHARED/PTE_DIRTY 均不冲突。 */
constexpr uint64_t PTE_COW      = 1ULL << 58;
/* M15：mlock 标记（软件位 bit 10）。mlock(2)/mlockall(MCL_CURRENT) 把区间内
 * 每个 4 KiB 用户叶置上该位，swap 的 evictable() 见到它就拒绝换出；munlock
 * 清除。它只表示「不许回收」，不影响权限位，也不跨 fork 继承（Linux 语义：
 * pagetable_clone_user 复制子进程页表时清除 PTE_LOCKED，父进程保留）。 */
constexpr uint64_t PTE_LOCKED   = 1ULL << 10;

/* 在当前内核页表（CR3）上追加直接映射子树。phys_limit = 需覆盖的物理上界。 */
void pagetable_init(uint64_t phys_limit);

/* 物理地址 -> 直接映射虚拟地址。 */
uint64_t direct_map(uint64_t phys);

/* 将一段物理地址（含页内偏移）映射到内核 MMIO 窗口并返回虚拟地址。
 * size 上限 2 MiB；用于 ACPI 表、ECAM 等不在直接映射范围内的区域。 */
uint64_t mmio_map(uint64_t phys, uint64_t size, uint64_t flags = PTE_WRITE | PTE_PCD);

/* 建立 4 KiB 页映射 virt->phys（按需分配中间页表），返回是否成功。
 * 当 flags 含 PTE_USER 时，逐级页表项都会带上 U/S 位。 */
bool pagetable_map(uint64_t virt, uint64_t phys, uint64_t flags);

/* M9.1：可重指向的 MMIO 扫描窗口。
 * mmio_map 的 bump 分配器单调递增且永不回收，按块反复调用会把「扫过的字节数」
 * 变成永久占用的 MMIO 虚拟地址（RSDP/SMBIOS 内存图扫描可达 16 MiB/轮）。
 * 窗口 API 只分配一次虚拟地址，之后用 mmio_window_point 把同一组页表项重指向
 * 新的物理页（pagetable_map 内部会 invlpg），扫描过程中的 MMIO 虚拟地址占用
 * 恒为窗口大小。返回窗口虚拟地址（页对齐，失败为 0）。 */
uint64_t mmio_window(uint64_t size, uint64_t flags = PTE_WRITE | PTE_PCD);

/* 把 window 的页表项重指向从 phys_page 开始的 size 字节；phys_page 必须页对齐，
 * size 上取整到页。窗口需能容纳 size（否则返回 false，不做半截映射）。
 * 调用方自行叠加页内偏移：virt = window + (phys & (PAGE_SIZE - 1))。 */
bool mmio_window_point(uint64_t window, uint64_t phys_page, uint64_t size,
                       uint64_t flags = PTE_WRITE | PTE_PCD);

/* 窗口占用的虚拟字节数（供 mmio_window_point 判断容量）。 */
uint64_t mmio_window_size(uint64_t window);

/* 查询 virt 的叶子页表项（4 KiB 页）。返回是否已映射。 */
bool pagetable_get(uint64_t virt, uint64_t* out_phys, uint64_t* out_flags);

/* 查询 virt 是否已映射，包含 2 MiB / 1 GiB 大页叶子。
 * pagetable_get 只认 4 KiB 叶子（大页时返回 false），而直接映射区全部由
 * 2 MiB 大页构成；驱动对 DMA 缓冲做“目标地址是否 present”检查时必须用本
 * 函数，否则所有 direct_map 地址都会被误判为未映射（M10.17）。 */
bool pagetable_is_mapped(uint64_t virt);

/* 修改已映射页的权限位（保留物理地址）。 */
bool pagetable_set_flags(uint64_t virt, uint64_t flags);

/* 解除 virt 的 4 KiB 映射（不释放物理页）。 */
bool pagetable_unmap(uint64_t virt);

/* 页表自测：直接映射读写往返 + 高半区动态映射往返，返回是否通过。 */
bool pagetable_selftest(void);

/* ---- M17：透明大页（2 MiB PMD 叶子） ---- */

/* 建立 2 MiB 大页映射：virt/phys 必须 2 MiB 对齐，且 PD 槽当前未映射。
 * flags 与 4 KiB 映射同义（PTE_USER/PTE_WRITE/PTE_NX/...），PTE_HUGE 与
 * PTE_PRESENT 由本函数补上。 */
bool pagetable_map_huge_in(uint64_t root_phys, uint64_t virt, uint64_t phys,
                           uint64_t flags);

/* 查询覆盖 virt 的 2 MiB 大页。命中返回 true，*out_phys 为大页物理基址，
 * *out_flags 含 PTE_HUGE。virt 不在大页上（含 1 GiB 大页）返回 false。 */
bool pagetable_huge_query_in(uint64_t root_phys, uint64_t virt,
                             uint64_t* out_phys, uint64_t* out_flags);

/* 把覆盖 virt 的 2 MiB 大页拆成 512 个 4 KiB 映射（物理页归属不变）。
 * virt 本来不在大页上返回 true（无需拆分）；表页分配失败或大页物理基址
 * 非法返回 false。拆出的 4 KiB 页由调用方逐个释放/记账。 */
bool pagetable_split_huge_in(uint64_t root_phys, uint64_t virt);

/* 把覆盖 virt 的 512 个 4 KiB 映射原地折叠为 2 MiB 大页：要求物理页连续、
 * 2 MiB 对齐、权限全等，且不带 COW/SHARED/SWAPPED/LOCKED。成功后原 4 KiB
 * 页表页归还 PMM。 */
bool pagetable_promote_4k_in(uint64_t root_phys, uint64_t virt);

/* 当前处于「未拆分 2 MiB 大页」状态的叶子数量（统计用）。 */
unsigned long long pagetable_huge_count(void);

/* ---- M8.6：每进程页表 ---- */

/* 读当前 CR3（根页表物理地址）。 */
uint64_t pagetable_current_root(void);

/* 切换 CR3 到指定根页表（mov cr3 会刷新非全局 TLB）。 */
void pagetable_switch(uint64_t root_phys);

/* 在指定根页表上建立 4 KiB 页映射（root_phys=0 表示当前 CR3）。 */
bool pagetable_map_in(uint64_t root_phys, uint64_t virt, uint64_t phys, uint64_t flags);

/* 查询指定根页表的叶子映射（root_phys=0 表示当前 CR3）。 */
bool pagetable_get_in(uint64_t root_phys, uint64_t virt, uint64_t* out_phys, uint64_t* out_flags);

/* 修改指定根页表已映射页的权限位（保留物理地址与存在位）。 */
bool pagetable_set_flags_in(uint64_t root_phys, uint64_t virt, uint64_t flags);

/* 解除指定根页表的 4 KiB 映射（不释放物理页）。 */
bool pagetable_unmap_in(uint64_t root_phys, uint64_t virt);

/* 创建进程根页表：新 PML4 + 复制内核条目（低 1 GiB 恒等与高半区直接映射）。
 * 返回根页表物理地址；失败返回 0。 */
uint64_t pagetable_create_root(void);

/* Privatize low identity-map page-table subtree (PML4[0]) for user ET_EXEC mappings. */
bool pagetable_privatize_low_user(uint64_t root_phys);

/* M10.11 双重分配诊断：phys 是否是当前活动页表页（表页账本查询）。
 * uspace 在分配用户数据页后调用，命中即 pmm 把活动表页双重分配。 */
bool pagetable_is_table_page(uint64_t phys);

/* 将 src 根页表的用户映射（PML4 1..255，跳过内核共享区）复制到 dst：
 *  - PTE_SHARED 的叶子（SysV shm / 页缓存页）直接别名同一物理页；
 *  - 其余叶子走写时复制：双方 PTE 去掉 PTE_WRITE、置 PTE_COW，物理页
 *    的 pgref 计数加一（失败时退化为深拷贝，保证 fork 不会因表满失败）；
 *  - swap 项经 wenkernel_swap_fork_page 复制槽位。
 * 失败时调用方应销毁 dst，以回收已复制的页。 */
bool pagetable_clone_user(uint64_t dst_root, uint64_t src_root);

/* 释放 root 的用户叶子物理页与用户区中间表页并清空用户区（保留根页表与内核条目）。
 * 仅释放带 PTE_USER 的叶子物理页，避免误释放 supervisor-only/内核拥有的物理页。
 * execve 复用根页表时使用。 */
void pagetable_clear_user(uint64_t root_phys);

/* 彻底销毁 root：释放用户叶子、用户区全部表页与根页表自身。 */
void pagetable_destroy_root(uint64_t root_phys);

/* ---- M11.4：swap 支持 ---- */

/* 读指定根页表下 virt 的原始叶子表项（未映射返回 0；swap 项原样返回）。 */
uint64_t pagetable_read_pte_in(uint64_t root_phys, uint64_t virt);

/* 覆写指定根页表下 virt 的叶子表项为任意原始值（含 present=0 的 swap
 * 项；叶子表必须已存在——由映射/换出路径保证）。写后 invlpg。 */
bool pagetable_write_pte_in(uint64_t root_phys, uint64_t virt, uint64_t pte);

/* 遍历 root 的用户区（PML4 1..255）全部 4 KiB 叶子项，逐项回调
 * fn(ctx, va, &pte)：fn 可就地修改 *pte（修改会被写回并 invlpg）。
 * fn 返回 false 时提前终止遍历。表项物理地址非法的子树跳过（同
 * free_user_tree 的防御口径）。返回是否完整走完。 */
bool pagetable_walk_user_in(uint64_t root_phys, void* ctx,
                            bool (*fn)(void* ctx, uint64_t va, uint64_t* pte));

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_MM_PAGETABLE_H */

