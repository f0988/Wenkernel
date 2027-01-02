/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/cpu/msr.h"
#include "kernel/mm/memmap.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/pgref.h"
#include "kernel/mm/rmap.h"
#include "kernel/mm/userfaultfd.h"
#include "kernel/lib/memory.h"
#include "config/serial.h"

/* M11.2: DRM dumb-buffer ownership hooks (drivers/drm/drm.cpp). */
extern "C" int wenkernel_drm_mapped_page(unsigned long long vaddr);
extern "C" void wenkernel_drm_munmap_range(unsigned long long vaddr,
                                       unsigned long long len);

/* M11.4swap y@	C�Pkernel/mm/swap.cpp	 */
extern "C" int wenkernel_swap_fork_page(unsigned long long root, unsigned long long va);
extern "C" void wenkernel_swap_release_entry(unsigned long long pte);

/* M15.1：PTE_SHARED 叶子被解除映射时的通知钩子（kernel/fs/pagecache.cpp）。
 * SysV shm 页不经过它（段对象持有页；页缓存只处理自己分配的页）。 */
extern "C" void wenkernel_user_shared_unmap(unsigned long long phys,
                                        unsigned long long va);
/* 该物理页是否由页缓存持有（决定 fork 别名时要不要 pgref_inc）。 */
extern "C" int wenkernel_pagecache_owns(unsigned long long phys);

/* M17: huge-page block registry (kernel/mm/huge.cpp). A 2 MiB transparent huge
 * page is one order-9 buddy allocation; once it is split into 512 4 KiB
 * mappings the children must NOT be returned to the buddy allocator one by
 * one. The registry tracks how many children are still live and frees the
 * whole block when the last one goes away. */
extern "C" int wenkernel_huge_block_register(unsigned long long base);
extern "C" void wenkernel_huge_block_live(unsigned long long base, unsigned live);
extern "C" void wenkernel_huge_block_drop(unsigned long long base);

namespace wenkernel::arch {

namespace {

/* 页表物理地址的访问偏移：初始化期间恒等映射（0）；完成后切到直接映射基址�?*/
uint64_t s_dm = 0;
uint64_t s_mmio_next = MMIO_BASE;

inline uint64_t read_cr3() {
    uint64_t v;
    __asm__ volatile("mov %%cr3, %0" : "=r"(v));
    return v;
}

inline uint64_t* pt_at(uint64_t phys) {
    return reinterpret_cast<uint64_t*>(phys + s_dm);
}

/* 中间/叶子表项的物理地址必须落在 PMM 管理范围内且页对齐；销毁路径用�? * 防御脏表项（bad entry 直接打日志跳过，绝不 panic——M10.11 实测曾出�? * 表项指向 0x6ad93000（超界物理）导致 free_user_tree �?pt_at 读未映射
 * 地址而内�?panic）�?*/
inline bool valid_table_phys(uint64_t phys) {
    if (phys == 0 || (phys & (PAGE_SIZE - 1)) != 0 ||
        phys >= wenkernel::mm::pmm_total_bytes()) {
        return false;
    }
    /* 只认 memmap �?Usable 区：M10.11 实测出现脏表项指�?0xffdd000
     * �? pmm_total_bytes 但落�?ACPI 保留区，direct_map 未建），destroy
     * 清零该「表页」时 write fault panic。PMM 只管�?usable，非 usable
     * 一律不可能是真表页�?*/
    for (unsigned i = 0; i < wenkernel::mm::memmap_count(); i++) {
        const wenkernel::mm::MemRegion* r = wenkernel::mm::memmap_region(i);
        if (r->type == wenkernel::mm::MemType::Usable &&
            phys >= r->base && phys + PAGE_SIZE <= r->base + r->size) {
            return true;
        }
    }
    return false;
}

/* Do not let non-canonical VAs alias a valid PML4 slot through truncated indices. */
inline bool canonical_address(uint64_t virt) {
    const uint64_t upper = virt >> 48;
    return ((virt >> 47) & 1ULL) ? upper == 0xFFFFULL : upper == 0;
}

inline bool valid_root_phys(uint64_t root_phys) {
    return root_phys == 0 ||
           ((root_phys & (PAGE_SIZE - 1)) == 0 && (root_phys & ~PTE_ADDR_MASK) == 0);
}

/* M15.1：用户映射的反向映射记账。只在物理地址或存在性变化时增删；
 * 权限位（WRITE/NX/ACCESSED/DIRTY）改变与 rmap 无关。
 * 只登记可能被多方共享的页（PTE_SHARED / PTE_COW）：独占私有页没有反向
 * 映射需求，全量登记会迅速塞满固定表项池。表满/登记失败不影响正确性，
 * 只影响 KSM 与惰性回收的收益面。 */
void rmap_sync(uint64_t root_phys, uint64_t virt, uint64_t old_pte, uint64_t new_pte) {
    const bool old_user =
        (old_pte & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER);
    const bool new_user =
        (new_pte & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER);
    const uint64_t old_pa = old_user ? (old_pte & PTE_ADDR_MASK) : 0;
    const uint64_t new_pa = new_user ? (new_pte & PTE_ADDR_MASK) : 0;
    if (old_pa == new_pa) {
        return;
    }
    const uint64_t root =
        root_phys != 0 ? root_phys : (read_cr3() & PTE_ADDR_MASK);
    if (old_pa != 0) {
        wenkernel::mm::rmap_remove(old_pa, root, virt);
    }
    if (new_pa != 0 && (new_pte & (PTE_SHARED | PTE_COW)) != 0) {
        (void)wenkernel::mm::rmap_add(new_pa, root, virt);
    }
}

/* ---- 表页账本（M10.11 双重分配诊断�?---
 * 记录所有「正在充当页表页」的物理页。分配用户数据页时核对该账本�? * 命中说明 pmm 把活动表页又分配了一次（双重分配现场）�? * 诊断设施：账本满时静默忽略新页（只影响诊断灵敏度，不影响正确性）�?*/
constexpr unsigned kTableLedgerMax = 1024;
uint64_t s_table_ledger[kTableLedgerMax];
unsigned s_table_ledger_used = 0;

void ledger_add(uint64_t phys) {
    if (phys == 0) {
        return;
    }
    for (unsigned i = 0; i < s_table_ledger_used; i++) {
        if (s_table_ledger[i] == phys) {
            /* 同一页再次记账：本身即异常，直接报�?*/
            serial_write_str("[pg] ledger: table page 0x");
            serial_write_hex(phys);
            serial_puts_line(" re-registered");
            return;
        }
    }
    if (s_table_ledger_used < kTableLedgerMax) {
        s_table_ledger[s_table_ledger_used++] = phys;
    }
}

void ledger_remove(uint64_t phys) {
    for (unsigned i = 0; i < s_table_ledger_used; i++) {
        if (s_table_ledger[i] == phys) {
            s_table_ledger[i] = s_table_ledger[--s_table_ledger_used];
            return;
        }
    }
}

inline uint64_t* alloc_table() {
    uint64_t phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pg:table");
    if (phys == 0) {
        return nullptr;
    }
    ledger_add(phys);
    uint64_t* p = pt_at(phys);
    memset(p, 0, 4096);
    return p;
}

/* 取得 table[idx] 指向的下一级页表，缺失则分配�? * extra：需要在中间层页表项上叠加的权限位（�?PTE_USER）�? * 用户地址要求每一级页表项都带 U/S=1，否�?ring3 访问会触发保护异常�?*/
uint64_t* next_table(uint64_t* table, unsigned idx, uint64_t extra) {
    uint64_t entry = table[idx];
    if (!(entry & PTE_PRESENT)) {
        uint64_t phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pg:next-table");
        if (phys == 0) {
            return nullptr;
        }
        ledger_add(phys);
        uint64_t* p = pt_at(phys);
        memset(p, 0, 4096);
        table[idx] = phys | PTE_PRESENT | PTE_WRITE | extra;
        return p;
    }
    /* A huge-page leaf is not a pointer to a lower-level table. Treating it
     * as one would let a later map operation overwrite arbitrary physical memory. */
    if (entry & PTE_HUGE) {
        return nullptr;
    }
    if (extra && (entry & extra) != extra) {
        table[idx] = entry | extra;
    }
    return pt_at(entry & PTE_ADDR_MASK);
}

} // namespace

bool pagetable_is_table_page(uint64_t phys) {
    for (unsigned i = 0; i < s_table_ledger_used; i++) {
        if (s_table_ledger[i] == phys) {
            return true;
        }
    }
    return false;
}

void pagetable_init(uint64_t phys_limit) {
    /* 启用 EFER.NXE（bit11）：否则 PTE �?NX 位（bit63）会被视为保留位�?     * 访问�?NX 的页会触�?reserved-bit #PF（用户态数据页需�?NX）�?*/
    constexpr uint32_t IA32_EFER = 0xC0000080;
    uint64_t efer = read_msr(IA32_EFER);
    if (!(efer & (1ULL << 11))) {
        write_msr(IA32_EFER, efer | (1ULL << 11));
    }

    s_dm = 0; /* 初始化期间使用恒等映射访问页�?*/

    uint64_t* p4 = pt_at(read_cr3());

    const unsigned pml4_idx = static_cast<unsigned>((DIRECT_MAP_BASE >> 39) & 0x1FF);
    uint64_t* dm_pdpt = alloc_table();
    p4[pml4_idx] = reinterpret_cast<uint64_t>(dm_pdpt) | PTE_PRESENT | PTE_WRITE;

    /* �?1 GiB 区域，用 2 MiB 大页线性映射物理内存�?*/
    uint64_t chunks = (phys_limit + 0x40000000ULL - 1) / 0x40000000ULL;
    for (uint64_t c = 0; c < chunks && c < 512; c++) {
        uint64_t* pd = alloc_table();
        if (pd == nullptr) {
            break;
        }
        dm_pdpt[c] = reinterpret_cast<uint64_t>(pd) | PTE_PRESENT | PTE_WRITE;
        for (unsigned j = 0; j < 512; j++) {
            uint64_t phys = c * 0x40000000ULL + static_cast<uint64_t>(j) * PAGE_SIZE_2M;
            if (phys >= phys_limit) {
                break;
            }
            pd[j] = phys | PTE_PRESENT | PTE_WRITE | PTE_HUGE;
        }
    }

    s_dm = DIRECT_MAP_BASE; /* 之后通过直接映射访问页表 */
}
uint64_t direct_map(uint64_t phys) {
    return DIRECT_MAP_BASE + phys;
}


/* M9.1：可重指向的 MMIO 窗口登记表。窗口大小必须在 point 时校验容量，
 * �?s_mmio_next 只增不减、后�?mmio_map/窗口会把上界推高，因此每个窗口的
 * 自身长度必须显式记下来�?*/
constexpr unsigned kMaxMmioWindows = 4;
struct MmioWindow {
    uint64_t base;
    uint64_t bytes;
};
MmioWindow s_mmio_windows[kMaxMmioWindows] = {};
unsigned s_mmio_window_count = 0;

const MmioWindow* find_window_slot(uint64_t window) {
    for (unsigned i = 0; i < s_mmio_window_count; i++) {
        if (s_mmio_windows[i].base == window) {
            return &s_mmio_windows[i];
        }
    }
    return nullptr;
}

uint64_t mmio_window(uint64_t size, uint64_t flags) {
    if (size == 0 || size > (2ULL << 20) || s_mmio_window_count >= kMaxMmioWindows) {
        return 0;
    }
    /* 窗口内字节会被重新指向任意物理页，必须页对齐起点：把 s_mmio_next
     * 抬到页边界，�?base = s_mmio_next 恒为页对齐（同时保留前面
     * mmio_map 分配的页内偏移语义）�?*/
    s_mmio_next = (s_mmio_next + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    const uint64_t pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    const uint64_t bytes = pages * PAGE_SIZE;
    const uint64_t base = s_mmio_next;
    const uint64_t end = base + bytes;
    if (end < base) {
        return 0;
    }
    /* 先指向物�?0 建立页表结构（含中间表页分配）；随后�?     * mmio_window_point 重指向。预分配表页�?point 不再�?bump 分配器�?*/
    for (uint64_t i = 0; i < pages; i++) {
        if (!pagetable_map(base + i * PAGE_SIZE, i * PAGE_SIZE, flags)) {
            return 0;
        }
    }
    s_mmio_next = end;
    s_mmio_windows[s_mmio_window_count].base = base;
    s_mmio_windows[s_mmio_window_count].bytes = bytes;
    s_mmio_window_count++;
    return base;
}

bool mmio_window_point(uint64_t window, uint64_t phys_page, uint64_t size,
                       uint64_t flags) {
    if ((window & (PAGE_SIZE - 1)) != 0 || (phys_page & (PAGE_SIZE - 1)) != 0 ||
        (phys_page & ~PTE_ADDR_MASK) != 0 || size == 0 ||
        size > (2ULL << 20)) {
        return false;
    }
    const MmioWindow* w = find_window_slot(window);
    if (w == nullptr) {
        return false;
    }
    const uint64_t pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    if (pages * PAGE_SIZE > w->bytes) {
        return false; /* 超出登记容量：拒绝半截映射，避免踩别的窗�?*/
    }
    for (uint64_t i = 0; i < pages; i++) {
        if (!pagetable_map(window + i * PAGE_SIZE, phys_page + i * PAGE_SIZE,
                           flags)) {
            return false;
        }
    }
    return true;
}

uint64_t mmio_window_size(uint64_t window) {
    const MmioWindow* w = find_window_slot(window);
    return w != nullptr ? w->bytes : 0;
}

uint64_t mmio_map(uint64_t phys, uint64_t size, uint64_t flags) {
    if (size == 0) {
        return 0;
    }
    const uint64_t off = phys & (PAGE_SIZE - 1);
    const uint64_t map_size = off + size;
    if (map_size < off || map_size > (2ULL << 20)) {
        return 0;
    }
    const uint64_t pages = (map_size + PAGE_SIZE - 1) / PAGE_SIZE;
    const uint64_t base = s_mmio_next;
    const uint64_t end = base + pages * PAGE_SIZE;
    if (end < base) {
        return 0;
    }
    const uint64_t phys_base = phys & ~(PAGE_SIZE - 1);
    for (uint64_t i = 0; i < pages; i++) {
        if (!pagetable_map(base + i * PAGE_SIZE, phys_base + i * PAGE_SIZE, flags)) {
            return 0;
        }
    }
    s_mmio_next = end;
    return base + off;
}

bool pagetable_map_in(uint64_t root_phys, uint64_t virt, uint64_t phys, uint64_t flags) {
    if (!valid_root_phys(root_phys) || !canonical_address(virt) ||
        (virt & (PAGE_SIZE - 1)) != 0 || (phys & (PAGE_SIZE - 1)) != 0 ||
        (phys & ~PTE_ADDR_MASK) != 0) {
        return false;
    }
    uint64_t extra = (flags & PTE_USER); /* 用户映射需逐级下放 U/S �?*/
    uint64_t* p4 = pt_at(root_phys != 0 ? root_phys : read_cr3());
    uint64_t* pdpt = next_table(p4, static_cast<unsigned>((virt >> 39) & 0x1FF), extra);
    if (pdpt == nullptr) {
        return false;
    }
    uint64_t* pd = next_table(pdpt, static_cast<unsigned>((virt >> 30) & 0x1FF), extra);
    if (pd == nullptr) {
        return false;
    }
    uint64_t* pt = next_table(pd, static_cast<unsigned>((virt >> 21) & 0x1FF), extra);
    if (pt == nullptr) {
        return false;
    }
    uint64_t* slot = &pt[(virt >> 12) & 0x1FF];
    const uint64_t old_pte = *slot;
    *slot = (phys & PTE_ADDR_MASK) | (flags & ~PTE_ADDR_MASK) | PTE_PRESENT;
    __asm__ volatile("invlpg (%0)" ::"r"(virt) : "memory");
    rmap_sync(root_phys, virt, old_pte, *slot);
    return true;
}

bool pagetable_map(uint64_t virt, uint64_t phys, uint64_t flags) {
    return pagetable_map_in(0, virt, phys, flags);
}

/* 定位指定根页表下 virt 的叶子页表项；present 但为 2MiB 大页或不存在时返�?nullptr�?*/
static uint64_t* leaf_entry_in(uint64_t root_phys, uint64_t virt) {
    if (!valid_root_phys(root_phys) || !canonical_address(virt)) {
        return nullptr;
    }
    uint64_t* p4 = pt_at(root_phys != 0 ? root_phys : read_cr3());
    uint64_t e4 = p4[(virt >> 39) & 0x1FF];
    if (!(e4 & PTE_PRESENT) || !valid_table_phys(e4 & PTE_ADDR_MASK)) return nullptr;
    uint64_t* pdpt = pt_at(e4 & PTE_ADDR_MASK);
    uint64_t e3 = pdpt[(virt >> 30) & 0x1FF];
    if (!(e3 & PTE_PRESENT) || (e3 & PTE_HUGE) || !valid_table_phys(e3 & PTE_ADDR_MASK)) {
        return nullptr;
    }
    uint64_t* pd = pt_at(e3 & PTE_ADDR_MASK);
    uint64_t e2 = pd[(virt >> 21) & 0x1FF];
    if (!(e2 & PTE_PRESENT) || (e2 & PTE_HUGE) || !valid_table_phys(e2 & PTE_ADDR_MASK)) {
        return nullptr;
    }
    uint64_t* pt = pt_at(e2 & PTE_ADDR_MASK);
    return &pt[(virt >> 12) & 0x1FF];
}

/* ---- M17: transparent huge pages (2 MiB PMD leaves) ---- */

static unsigned long long s_huge_pages = 0;

/* Locate the page directory covering virt and its PD index. Returns nullptr
 * when the PML4E/PDPTE is missing, or when the PDPTE is itself a 1 GiB huge
 * leaf: user THP only ever uses the 2 MiB level. */
static uint64_t* pd_entry_in(uint64_t root_phys, uint64_t virt, unsigned* out_idx) {
    if (!valid_root_phys(root_phys) || !canonical_address(virt)) {
        return nullptr;
    }
    uint64_t* p4 = pt_at(root_phys != 0 ? root_phys : read_cr3());
    const uint64_t e4 = p4[(virt >> 39) & 0x1FF];
    if (!(e4 & PTE_PRESENT) || !valid_table_phys(e4 & PTE_ADDR_MASK)) return nullptr;
    uint64_t* pdpt = pt_at(e4 & PTE_ADDR_MASK);
    const uint64_t e3 = pdpt[(virt >> 30) & 0x1FF];
    if (!(e3 & PTE_PRESENT) || (e3 & PTE_HUGE) || !valid_table_phys(e3 & PTE_ADDR_MASK)) {
        return nullptr;
    }
    if (out_idx != nullptr) {
        *out_idx = static_cast<unsigned>((virt >> 21) & 0x1FF);
    }
    return pt_at(e3 & PTE_ADDR_MASK);
}

/* Split the 2 MiB huge page covering virt into 512 4 KiB leaves, in place.
 * Returns true when virt is no longer backed by a huge page (either it was
 * split now, or it never was one). */
static bool split_huge_covering(uint64_t root_phys, uint64_t virt) {
    unsigned idx = 0;
    uint64_t* pd = pd_entry_in(root_phys, virt, &idx);
    if (pd == nullptr) {
        return true; /* no page directory or a 1 GiB leaf: nothing to split */
    }
    const uint64_t e2 = pd[idx];
    if (!(e2 & PTE_PRESENT) || !(e2 & PTE_HUGE)) {
        return true;
    }
    const uint64_t base = e2 & PTE_ADDR_MASK;
    if (!valid_table_phys(base)) {
        serial_write_str("[pg] split: bad huge base 0x");
        serial_write_hex(base);
        serial_puts_line(" (refused)");
        return false;
    }
    uint64_t* pt = alloc_table();
    if (pt == nullptr) {
        return false;
    }
    const uint64_t pt_phys = reinterpret_cast<uint64_t>(pt) - s_dm;
    const uint64_t va2m = virt & ~(PAGE_SIZE_2M - 1);
    /* Leaf flags carry over verbatim apart from the address/HUGE bits:
     * WRITE/USER/NX/ACCESSED/DIRTY stay, so each child keeps the permissions
     * the huge page had. rmap only records PTE_SHARED/PTE_COW leaves and a THP
     * never carries either, so nothing has to be re-registered here. */
    const uint64_t leaf_flags = e2 & ~(PTE_ADDR_MASK | PTE_HUGE);
    /* The reverse map must agree with the new state: while the address was a
     * huge page none of the 512 children had an rmap entry, but earlier owners
     * (shm/pagecache/ksm) may have registered them. Drop any leftover record so
     * a later rmap_remove is harmless and KSM's rmap_foreach-based write
     * protection never targets pages that are really covered by this THP. */
    const uint64_t root = root_phys != 0 ? root_phys : (read_cr3() & PTE_ADDR_MASK);
    for (unsigned i = 0; i < 512; ++i) {
        wenkernel::mm::rmap_remove(base + static_cast<uint64_t>(i) * PAGE_SIZE, root,
                                   va2m + static_cast<uint64_t>(i) * PAGE_SIZE);
    }
    for (unsigned i = 0; i < 512; ++i) {
        pt[i] = (base + static_cast<uint64_t>(i) * PAGE_SIZE) | leaf_flags;
    }
    pd[idx] = pt_phys | PTE_PRESENT | PTE_WRITE | (e2 & PTE_USER);
    /* The 2 MiB block stays a single order-9 allocation: tell the registry how
     * many children are now individually owned. */
    wenkernel_huge_block_live(base, 512);
    __asm__ volatile("invlpg (%0)" ::"r"(va2m) : "memory");
    __asm__ volatile("invlpg (%0)" ::"r"(virt) : "memory");
    if (s_huge_pages > 0) --s_huge_pages;
    return true;
}

bool pagetable_map_huge_in(uint64_t root_phys, uint64_t virt, uint64_t phys,
                           uint64_t flags) {
    if (!valid_root_phys(root_phys) || !canonical_address(virt) ||
        (virt & (PAGE_SIZE_2M - 1)) != 0 || (phys & (PAGE_SIZE_2M - 1)) != 0 ||
        (phys & ~PTE_ADDR_MASK) != 0 || phys == 0) {
        return false;
    }
    /* Register ownership first: if the registry is full we must refuse the
     * huge mapping rather than create a block nobody can free safely. */
    if (!wenkernel_huge_block_register(phys)) {
        return false;
    }
    const uint64_t extra = flags & PTE_USER;
    uint64_t* p4 = pt_at(root_phys != 0 ? root_phys : read_cr3());
    uint64_t* pdpt = next_table(p4, static_cast<unsigned>((virt >> 39) & 0x1FF), extra);
    if (pdpt == nullptr) {
        wenkernel_huge_block_drop(phys);
        return false;
    }
    uint64_t* pd = next_table(pdpt, static_cast<unsigned>((virt >> 30) & 0x1FF), extra);
    if (pd == nullptr) {
        wenkernel_huge_block_drop(phys);
        return false;
    }
    uint64_t* slot = &pd[(virt >> 21) & 0x1FF];
    if (*slot & PTE_PRESENT) {
        wenkernel_huge_block_drop(phys);
        return false; /* already mapped: caller has to unmap/split first */
    }
    *slot = (phys & PTE_ADDR_MASK) | (flags & ~PTE_ADDR_MASK) | PTE_PRESENT | PTE_HUGE;
    __asm__ volatile("invlpg (%0)" ::"r"(virt) : "memory");
    ++s_huge_pages;
    return true;
}

bool pagetable_huge_query_in(uint64_t root_phys, uint64_t virt,
                             uint64_t* out_phys, uint64_t* out_flags) {
    unsigned idx = 0;
    uint64_t* pd = pd_entry_in(root_phys, virt, &idx);
    if (pd == nullptr) {
        return false;
    }
    const uint64_t e2 = pd[idx];
    if (!(e2 & PTE_PRESENT) || !(e2 & PTE_HUGE)) {
        return false;
    }
    if (out_phys != nullptr) *out_phys = e2 & PTE_ADDR_MASK;
    if (out_flags != nullptr) *out_flags = e2 & ~PTE_ADDR_MASK;
    return true;
}

bool pagetable_split_huge_in(uint64_t root_phys, uint64_t virt) {
    return split_huge_covering(root_phys, virt);
}

bool pagetable_promote_4k_in(uint64_t root_phys, uint64_t virt) {
    const uint64_t va2m = virt & ~(PAGE_SIZE_2M - 1);
    unsigned idx = 0;
    uint64_t* pd = pd_entry_in(root_phys, va2m, &idx);
    if (pd == nullptr) {
        return false;
    }
    const uint64_t e2 = pd[idx];
    if (!(e2 & PTE_PRESENT) || (e2 & PTE_HUGE)) {
        return false; /* needs an existing 4 KiB table */
    }
    const uint64_t pt_phys = e2 & PTE_ADDR_MASK;
    if (!valid_table_phys(pt_phys)) {
        return false;
    }
    uint64_t* pt = pt_at(pt_phys);
    const uint64_t first = pt[0];
    if (!(first & PTE_PRESENT) || !(first & PTE_USER)) {
        return false;
    }
    if ((first & (PTE_COW | PTE_SHARED | PTE_SWAPPED | PTE_LOCKED)) != 0) {
        return false;
    }
    const uint64_t base = first & PTE_ADDR_MASK;
    if (base == 0 || (base & (PAGE_SIZE_2M - 1)) != 0 || !valid_table_phys(base)) {
        return false;
    }
    if (wenkernel_pagecache_owns(base) != 0) {
        return false; /* file-backed pages are not THP candidates */
    }
    const uint64_t leaf_flags = first & ~PTE_ADDR_MASK;
    for (unsigned i = 1; i < 512; ++i) {
        const uint64_t leaf = pt[i];
        if (!(leaf & PTE_PRESENT) || !(leaf & PTE_USER)) {
            return false;
        }
        if ((leaf & (PTE_COW | PTE_SHARED | PTE_SWAPPED | PTE_LOCKED)) != 0) {
            return false;
        }
        if ((leaf & PTE_ADDR_MASK) != base + static_cast<uint64_t>(i) * PAGE_SIZE) {
            return false; /* not physically contiguous */
        }
        if ((leaf & ~PTE_ADDR_MASK) != leaf_flags) {
            return false; /* permissions differ */
        }
    }
    /* Replace the whole table with one 2 MiB leaf and hand the (now unused)
     * page-table page back to the PMM. The block registry returns to the
     * "whole block" state (live == 0). */
    pd[idx] = base | leaf_flags | PTE_HUGE;
    wenkernel_huge_block_live(base, 0);
    wenkernel::mm::pmm_release_pages_tag(pt_phys, 0, "pg:free-pt-promote");
    ledger_remove(pt_phys);
    for (unsigned i = 0; i < 512; ++i) {
        const uint64_t va = va2m + static_cast<uint64_t>(i) * PAGE_SIZE;
        __asm__ volatile("invlpg (%0)" ::"r"(va) : "memory");
    }
    ++s_huge_pages;
    return true;
}

unsigned long long pagetable_huge_count(void) {
    return s_huge_pages;
}

bool pagetable_get_in(uint64_t root_phys, uint64_t virt, uint64_t* out_phys, uint64_t* out_flags) {
    uint64_t* e = leaf_entry_in(root_phys, virt);
    if (e == nullptr || !(*e & PTE_PRESENT)) {
        /* M17: a 2 MiB huge page answers with the 4 KiB view of the requested
         * address, so munmap/mprotect/COW/msync keep working unchanged. */
        uint64_t hp = 0;
        uint64_t hf = 0;
        if (!pagetable_huge_query_in(root_phys, virt, &hp, &hf)) {
            return false;
        }
        if (out_phys) *out_phys = hp + (virt & (PAGE_SIZE_2M - 1));
        if (out_flags) *out_flags = hf & ~PTE_HUGE;
        return true;
    }
    if (out_phys) *out_phys = *e & PTE_ADDR_MASK;
    if (out_flags) *out_flags = *e & ~PTE_ADDR_MASK;
    return true;
}

bool pagetable_get(uint64_t virt, uint64_t* out_phys, uint64_t* out_flags) {
    return pagetable_get_in(0, virt, out_phys, out_flags);
}

/* M10.17：大页感知的存在性检查。直接映射由 2 MiB 大页建立�? * pagetable_get 在该区域永远返回 false，驱动据此误�?DMA 缓冲被踩�?*/
static bool pagetable_is_mapped_in(uint64_t root_phys, uint64_t virt) {
    if (!valid_root_phys(root_phys) || !canonical_address(virt)) {
        return false;
    }
    uint64_t* p4 = pt_at(root_phys != 0 ? root_phys : read_cr3());
    uint64_t e4 = p4[(virt >> 39) & 0x1FF];
    if (!(e4 & PTE_PRESENT)) return false;
    uint64_t* pdpt = pt_at(e4 & PTE_ADDR_MASK);
    uint64_t e3 = pdpt[(virt >> 30) & 0x1FF];
    if (!(e3 & PTE_PRESENT)) return false;
    if (e3 & PTE_HUGE) return true; /* 1 GiB 大页 */
    uint64_t* pd = pt_at(e3 & PTE_ADDR_MASK);
    uint64_t e2 = pd[(virt >> 21) & 0x1FF];
    if (!(e2 & PTE_PRESENT)) return false;
    if (e2 & PTE_HUGE) return true; /* 2 MiB 大页 */
    uint64_t* pt = pt_at(e2 & PTE_ADDR_MASK);
    return (pt[(virt >> 12) & 0x1FF] & PTE_PRESENT) != 0;
}

bool pagetable_is_mapped(uint64_t virt) {
    return pagetable_is_mapped_in(0, virt);
}

bool pagetable_set_flags_in(uint64_t root_phys, uint64_t virt, uint64_t flags) {
    uint64_t* e = leaf_entry_in(root_phys, virt);
    if (e == nullptr) {
        /* M17: 2 MiB page - split it so this single 4 KiB leaf can differ. */
        if (!split_huge_covering(root_phys, virt)) {
            return false;
        }
        e = leaf_entry_in(root_phys, virt);
    }
    if (e == nullptr || !(*e & PTE_PRESENT)) {
        return false;
    }
    /* flags �?PTE_PRESENT 语义，改写权限时必须保留存在�?*/
    *e = (*e & PTE_ADDR_MASK) | (flags & ~PTE_ADDR_MASK) | PTE_PRESENT;
    __asm__ volatile("invlpg (%0)" ::"r"(virt) : "memory");
    return true;
}

bool pagetable_set_flags(uint64_t virt, uint64_t flags) {
    return pagetable_set_flags_in(0, virt, flags);
}

bool pagetable_unmap_in(uint64_t root_phys, uint64_t virt) {
    uint64_t* e = leaf_entry_in(root_phys, virt);
    if (e == nullptr) {
        /* M17: split the covering 2 MiB page, then unmap the 4 KiB leaf. */
        if (!split_huge_covering(root_phys, virt)) {
            return false;
        }
        e = leaf_entry_in(root_phys, virt);
    }
    if (e == nullptr) {
        return false;
    }
    if (*e & PTE_SWAPPED) {
        /* M11.4�d swap y �6 slot��\�	^iu */
        wenkernel_swap_release_entry(*e);
        *e = 0;
        __asm__ volatile("invlpg (%0)" ::"r"(virt) : "memory");
        return true;
    }
    if (!(*e & PTE_PRESENT)) {
        return false;
    }
    const uint64_t old_pte = *e;
    *e = 0;
    __asm__ volatile("invlpg (%0)" ::"r"(virt) : "memory");
    rmap_sync(root_phys, virt, old_pte, 0);
    return true;
}

bool pagetable_unmap(uint64_t virt) {
    return pagetable_unmap_in(0, virt);
}

bool pagetable_selftest(void) {
    bool ok = true;

    /* Allocation failure must not turn the direct-map test into a write to physical page 0. */
    uint64_t phys = wenkernel::mm::pmm_alloc_pages(0);
    if (phys == 0) {
        serial_write_str("[pg] selftest: alloc=FAIL\r\n");
        return false;
    }
    /* 1) 直接映射读写往返：拿一页物理内存，经直接映射写入并读回�?*/
    volatile uint64_t* dm = reinterpret_cast<volatile uint64_t*>(direct_map(phys));
    dm[0] = 0x1122334455667788ULL;
    dm[511] = 0x99AABBCCDDEEFF00ULL;
    ok = ok && (dm[0] == 0x1122334455667788ULL) && (dm[511] == 0x99AABBCCDDEEFF00ULL);

    /* 2) 高半区动�?4 KiB 映射往返�?*/
    constexpr uint64_t TEST_VADDR = 0xFFFFC00000000000ULL;
    bool mapped = pagetable_map(TEST_VADDR, phys, PTE_WRITE);
    ok = ok && mapped;
    if (mapped) {
        volatile uint64_t* tv = reinterpret_cast<volatile uint64_t*>(TEST_VADDR);
        tv[0] = 0xDEADBEEFCAFEBABEULL;
        ok = ok && (tv[0] == 0xDEADBEEFCAFEBABEULL) && (dm[0] == 0xDEADBEEFCAFEBABEULL);

        /* Non-canonical VAs must not alias a valid PML4 slot in lookup helpers. */
        uint64_t ignored_phys = 0;
        ok = ok && !pagetable_get(0x0001000000000000ULL, &ignored_phys, nullptr);

        /* Never return a still-mapped physical page to the allocator. */
        if (!pagetable_unmap(TEST_VADDR)) {
            ok = false;
        }
    }

    wenkernel::mm::pmm_release_pages(phys, 0);

    serial_write_str("[pg] selftest: direct_map=");
    serial_write_hex(direct_map(phys));
    serial_write_str(" vmap=");
    serial_write_hex(mapped ? TEST_VADDR : 0);
    serial_write_str(" -> ");
    serial_write_str(ok ? "PASS" : "FAIL");
    serial_write_str("\r\n");
    return ok;
}

/* ---- M8.6：每进程页表 ---- */

uint64_t pagetable_current_root(void) {
    return read_cr3();
}

void pagetable_switch(uint64_t root_phys) {
    /* Fail closed: continuing with the previous CR3 would run the next task
     * in the wrong address space and violate process isolation. */
    if (root_phys == 0 || (root_phys & (PAGE_SIZE - 1)) != 0 ||
        (root_phys & ~PTE_ADDR_MASK) != 0) {
        serial_write_str("[pg] invalid CR3 root; halting\r\n");
        __asm__ volatile("cli" ::: "memory");
        for (;;) {
            __asm__ volatile("hlt");
        }
    }
    __asm__ volatile("mov %0, %%cr3" ::"r"(root_phys) : "memory");
}

uint64_t pagetable_create_root(void) {
    uint64_t root_phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pg:create-root");
    if (root_phys == 0) {
        return 0;
    }
    ledger_add(root_phys);
    uint64_t* new_p4 = pt_at(root_phys);
    memset(new_p4, 0, 4096);
    /* 复制内核条目：低 1 GiB 恒等映射（引导区）与高半区全部内核映�?     * （直接映射、LAPIC 寄存器页 P4[416]、以及其它引导期建立的内核映射）�?     * 用户区（PML4 1..255）留空，由程序映�?�?堆映射填充�?*/
    uint64_t* boot_p4 = pt_at(read_cr3());
    new_p4[0] = boot_p4[0];
    memcpy(new_p4 + 256, boot_p4 + 256, 256 * sizeof(uint64_t));
    return root_phys;
}

/* 自写 4 KiB 拷贝（内核无 libc）�?*/

/* Privatize PML4[0] (low 1GiB identity map) so ET_EXEC low-address mappings
 * do not mutate the shared boot/kernel page tables. Copies PDPT and its PD
 * pages; PD leaves (2MiB huge) are kept as-is. Idempotent-ish: if PDPT is
 * already in our ledger, assume it was privatized. */
bool pagetable_privatize_low_user(uint64_t root_phys) {
    if (!valid_root_phys(root_phys)) return false;
    uint64_t* p4 = pt_at(root_phys);
    const uint64_t e0 = p4[0];
    if (!(e0 & PTE_PRESENT) || (e0 & PTE_HUGE)) return false;
    const uint64_t old_pdpt_phys = e0 & PTE_ADDR_MASK;
    if (!valid_table_phys(old_pdpt_phys)) return false;
    if (pagetable_is_table_page(old_pdpt_phys)) {
        /* Already a privately allocated table page (or at least ledger-tracked). */
        return true;
    }
    uint64_t new_pdpt_phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pg:priv-low-pdpt");
    if (new_pdpt_phys == 0) return false;
    ledger_add(new_pdpt_phys);
    uint64_t* old_pdpt = pt_at(old_pdpt_phys);
    uint64_t* new_pdpt = pt_at(new_pdpt_phys);
    memcpy(new_pdpt, old_pdpt, 4096);
    for (unsigned i = 0; i < 512; i++) {
        const uint64_t e1 = new_pdpt[i];
        if (!(e1 & PTE_PRESENT) || (e1 & PTE_HUGE)) continue;
        const uint64_t old_pd_phys = e1 & PTE_ADDR_MASK;
        if (!valid_table_phys(old_pd_phys)) continue;
        if (pagetable_is_table_page(old_pd_phys)) continue;
        uint64_t new_pd_phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pg:priv-low-pd");
        if (new_pd_phys == 0) return false;
        ledger_add(new_pd_phys);
        memcpy(pt_at(new_pd_phys), pt_at(old_pd_phys), 4096);
        new_pdpt[i] = (new_pd_phys & PTE_ADDR_MASK) | (e1 & ~PTE_ADDR_MASK);
    }
    p4[0] = (new_pdpt_phys & PTE_ADDR_MASK) | (e0 & ~PTE_ADDR_MASK);
    __asm__ volatile("mov %%cr3, %%rax; mov %%rax, %%cr3" ::: "rax", "memory");
    return true;
}
static void copy_page(uint64_t* dst, const uint64_t* src) {
    memcpy(dst, src, 4096);
}

bool pagetable_clone_user(uint64_t dst_root, uint64_t src_root) {
    if (dst_root == 0 || src_root == 0 || dst_root == src_root ||
        !valid_root_phys(dst_root) || !valid_root_phys(src_root)) {
        return false;
    }
    uint64_t* sp4 = pt_at(src_root);
    /* PML4 0 �?256+ 是内核共享区；用户区位于 1..255�?     * 每一级都要求 U/S=1，防止把用户窗口内的 supervisor-only 映射
     * 当成进程私有页复制，或把它们的物理页错误地归属给子进程�?*/
    for (unsigned i1 = 1; i1 < 256; i1++) {
        uint64_t e1 = sp4[i1];
        if (!(e1 & PTE_PRESENT) || !(e1 & PTE_USER) || (e1 & PTE_HUGE)) continue;
        uint64_t* spdpt = pt_at(e1 & PTE_ADDR_MASK);
        for (unsigned i2 = 0; i2 < 512; i2++) {
            uint64_t e2 = spdpt[i2];
            if (!(e2 & PTE_PRESENT) || !(e2 & PTE_USER) || (e2 & PTE_HUGE)) continue;
            uint64_t* spd = pt_at(e2 & PTE_ADDR_MASK);
            for (unsigned i3 = 0; i3 < 512; i3++) {
                uint64_t e3 = spd[i3];
                if (!(e3 & PTE_PRESENT) || !(e3 & PTE_USER)) continue;
                if (e3 & PTE_HUGE) {
                    /* M17: fork has to give both sides private 4 KiB pages, so
                     * split the parent's 2 MiB page first, then take the normal
                     * COW path below. */
                    const uint64_t va2m = (static_cast<uint64_t>(i1) << 39) |
                                          (static_cast<uint64_t>(i2) << 30) |
                                          (static_cast<uint64_t>(i3) << 21);
                    if (!split_huge_covering(src_root, va2m)) {
                        return false;
                    }
                    e3 = spd[i3];
                    if (!(e3 & PTE_PRESENT) || !(e3 & PTE_USER) || (e3 & PTE_HUGE)) {
                        continue;
                    }
                }
                uint64_t* spt = pt_at(e3 & PTE_ADDR_MASK);
                for (unsigned i4 = 0; i4 < 512; i4++) {
                    uint64_t leaf = spt[i4];
                    if (leaf & PTE_SWAPPED) {
                        /* M11.46��u�b�H(�9uh��bޅX
                         * �pc8��b�1%OOM I	������P
                         * I��:uP� SIGSEGV����>pn	 */
                        const uint64_t vaddr = (static_cast<uint64_t>(i1) << 39) |
                                               (static_cast<uint64_t>(i2) << 30) |
                                               (static_cast<uint64_t>(i3) << 21) |
                                               (static_cast<uint64_t>(i4) << 12);
                        if (wenkernel_swap_fork_page(src_root, vaddr) == 0) {
                            continue;
                        }
                        leaf = spt[i4];
                    }
                    if (!(leaf & PTE_PRESENT) || !(leaf & PTE_USER)) continue;
                    /* M14: SysV shm page - alias the same physical page instead
                     * of copying it; the segment owns the page until it goes away. */
                    if (leaf & PTE_SHARED) {
                        const uint64_t svaddr = (static_cast<uint64_t>(i1) << 39) |
                                                (static_cast<uint64_t>(i2) << 30) |
                                                (static_cast<uint64_t>(i3) << 21) |
                                                (static_cast<uint64_t>(i4) << 12);
                        const uint64_t spa = leaf & PTE_ADDR_MASK;
                        /* 页缓存页由 pgref 记账：子进程别名要再加一次引用，
                         * 否则父进程退出时会把仍在用的页还给 PMM。
                         * SysV shm 页由段对象持有，不走 pgref。 */
                        const bool counted = spa != 0 && wenkernel_pagecache_owns(spa) != 0;
                        if (counted && !wenkernel::mm::pgref_inc(spa)) {
                            return false;
                        }
                        if (!pagetable_map_in(dst_root, svaddr, spa,
                                              (leaf & ~PTE_ADDR_MASK) & ~PTE_LOCKED)) {
                            if (counted) {
                                wenkernel::mm::pgref_release(spa, "pg:clone-undo");
                            }
                            return false;
                        }
                        continue;
                    }
                    const uint64_t vaddr = (static_cast<uint64_t>(i1) << 39) |
                                           (static_cast<uint64_t>(i2) << 30) |
                                           (static_cast<uint64_t>(i3) << 21) |
                                           (static_cast<uint64_t>(i4) << 12);
                    const uint64_t pa = leaf & PTE_ADDR_MASK;
                    /* DRM dumb-buffer 页归 DRM 层（DMA 内存，不在 PMM 里）：
                     * 既不能共享也不能 pgref，保持原来的深拷贝行为。 */
                    if (pa != 0 && wenkernel_drm_mapped_page(vaddr) == 1) {
                        const uint64_t dphys =
                            wenkernel::mm::pmm_alloc_pages_tag(0, "pg:clone-leaf");
                        if (dphys == 0) {
                            return false;
                        }
                        if (pagetable_is_table_page(dphys)) {
                            serial_write_str("[pg] OVERLAP: fork data page 0x");
                            serial_write_hex(dphys);
                            serial_puts_line(" is an active table page");
                        }
                        copy_page(pt_at(dphys), pt_at(pa));
                        if (!pagetable_map_in(dst_root, vaddr, dphys,
                                              (leaf & ~PTE_ADDR_MASK) & ~PTE_LOCKED)) {
                            wenkernel::mm::pmm_release_pages_tag(dphys, 0, "pg:clone-undo");
                            return false;
                        }
                        continue;
                    }
                    /* M15.1 写时复制：父子共享同一物理页，双方叶子项去掉
                     * PTE_WRITE 并置 PTE_COW。pgref 计数溢出（同一页被超过
                     * 64K 个地址空间共享）时退化为深拷贝，保证 fork 不因
                     * 记账失败而失败。 */
                    if (pa != 0 && wenkernel::mm::pgref_inc(pa)) {
                        const uint64_t cow_leaf = (leaf & ~PTE_WRITE) | PTE_COW;
                        spt[i4] = cow_leaf;
                        __asm__ volatile("invlpg (%0)" ::"r"(vaddr) : "memory");
                        if (!pagetable_map_in(dst_root, vaddr, pa,
                                              (cow_leaf & ~PTE_ADDR_MASK) & ~PTE_LOCKED)) {
                            /* 回滚父进程一侧：恢复原表项并退还刚加的引用。 */
                            spt[i4] = leaf;
                            __asm__ volatile("invlpg (%0)" ::"r"(vaddr) : "memory");
                            wenkernel::mm::pgref_release(pa, "pg:clone-undo");
                            return false;
                        }
                        /* 父进程一侧也要登记反向映射（子进程那侧由
                         * pagetable_map_in 的 rmap 钩子登记）。 */
                        (void)wenkernel::mm::rmap_add(pa, src_root, vaddr);
                        continue;
                    }
                    const uint64_t new_phys = wenkernel::mm::pmm_alloc_pages_tag(0, "pg:clone-leaf");
                    if (new_phys == 0) {
                        return false;
                    }
                    if (pagetable_is_table_page(new_phys)) {
                        serial_write_str("[pg] OVERLAP: fork data page 0x");
                        serial_write_hex(new_phys);
                        serial_puts_line(" is an active table page");
                    }
                    copy_page(pt_at(new_phys), pt_at(pa));
                    if (!pagetable_map_in(dst_root, vaddr, new_phys,
                                          (leaf & ~PTE_ADDR_MASK) & ~PTE_LOCKED)) {
                        wenkernel::mm::pmm_release_pages_tag(new_phys, 0, "pg:clone-undo");
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

/* 遍历 root 的用户部分：释放叶子物理页；free_tables 时释放中间表页，free_root 时连根释放�?*/
static void free_user_tree(uint64_t root_phys, bool free_tables, bool free_root) {
    /* A bad root must never be interpreted as physical page zero or arbitrary memory. */
    if (root_phys == 0 || !valid_root_phys(root_phys)) {
        return;
    }
    /* 整个地址空间即将拆除：先摘掉该根下的全部反向映射表项。否则
     * PTE_SHARED 叶子（经 wenkernel_user_shared_unmap）不摘 rmap，根页
     * 释放并被复用为数据页后，kflushd 的 harvest 仍会按旧 root 调
     * leaf_entry_in，读到垃圾表项触发内核 page fault（实测 0x7f5400000008）。 */
    wenkernel::mm::rmap_remove_root(root_phys);
    uint64_t* p4 = pt_at(root_phys);
    for (unsigned i1 = 1; i1 < 256; i1++) {
        uint64_t e1 = p4[i1];
        if (!(e1 & PTE_PRESENT) || !(e1 & PTE_USER) || (e1 & PTE_HUGE)) continue;
        if (!valid_table_phys(e1 & PTE_ADDR_MASK)) {
            serial_write_str("[pg] destroy: bad L1 entry i1=");
            serial_write_dec(i1);
            serial_write_str(" e=");
            serial_write_hex(e1);
            serial_puts_line(" (skipped)");
            p4[i1] = 0;
            continue;
        }
        uint64_t* pdpt = pt_at(e1 & PTE_ADDR_MASK);
        for (unsigned i2 = 0; i2 < 512; i2++) {
            uint64_t e2 = pdpt[i2];
            if (!(e2 & PTE_PRESENT)) continue;
            if (!(e2 & PTE_USER) || (e2 & PTE_HUGE)) {
                /* Do not release a supervisor-only subtree as if it were ours. */
                pdpt[i2] = 0;
                continue;
            }
            if (!valid_table_phys(e2 & PTE_ADDR_MASK)) {
                serial_write_str("[pg] destroy: bad L2 entry i2=");
                serial_write_dec(i2);
                serial_write_str(" e=");
                serial_write_hex(e2);
                serial_puts_line(" (skipped)");
                pdpt[i2] = 0;
                continue;
            }
            uint64_t* pd = pt_at(e2 & PTE_ADDR_MASK);
            for (unsigned i3 = 0; i3 < 512; i3++) {
                uint64_t e3 = pd[i3];
                if (!(e3 & PTE_PRESENT)) continue;
                if (e3 & PTE_HUGE) {
                    /* M17: a 2 MiB leaf is one order-9 allocation; free it as a
                     * whole block (never as 512 order-0 pages). */
                    if ((e3 & PTE_USER) && !(e3 & PTE_SHARED)) {
                        const uint64_t base = e3 & PTE_ADDR_MASK;
                        if (valid_table_phys(base)) {
                            wenkernel_huge_block_drop(base);
                            wenkernel::mm::pmm_release_pages_tag(base, 9, "pg:free-huge");
                            if (s_huge_pages > 0) --s_huge_pages;
                        } else {
                            serial_write_str("[pg] destroy: bad huge entry i3=");
                            serial_write_dec(i3);
                            serial_write_str(" e=");
                            serial_write_hex(e3);
                            serial_puts_line(" (skipped)");
                        }
                    }
                    pd[i3] = 0;
                    continue;
                }
                if (!(e3 & PTE_USER)) {
                    pd[i3] = 0;
                    continue;
                }
                if (!valid_table_phys(e3 & PTE_ADDR_MASK)) {
                    serial_write_str("[pg] destroy: bad L3 entry i3=");
                    serial_write_dec(i3);
                    serial_write_str(" e=");
                    serial_write_hex(e3);
                    serial_puts_line(" (skipped)");
                    pd[i3] = 0;
                    continue;
                }
                uint64_t* pt = pt_at(e3 & PTE_ADDR_MASK);
                for (unsigned i4 = 0; i4 < 512; i4++) {
                    uint64_t leaf = pt[i4];
                    if (leaf & PTE_SWAPPED) {
                        /* M11.4swap y�	iu��>��6 slot */
                        wenkernel_swap_release_entry(leaf);
                        pt[i4] = 0;
                        continue;
                    }
                    if (!(leaf & PTE_PRESENT)) continue;
                    /* A present supervisor leaf may alias kernel-owned memory. */
                    if (leaf & PTE_USER) {
                        if (valid_table_phys(leaf & PTE_ADDR_MASK)) {
                            if (leaf & PTE_SHARED) {
                                /* M14: shared segment page - the SysV shm segment
                                 * owns it; never hand it back to the PMM.
                                 * M15.1: 页缓存页也走这里，钩子负责收割脏位并
                                 * 退还一次映射引用。 */
                                const uint64_t sva =
                                    (static_cast<uint64_t>(i1) << 39) |
                                    (static_cast<uint64_t>(i2) << 30) |
                                    (static_cast<uint64_t>(i3) << 21) |
                                    (static_cast<uint64_t>(i4) << 12);
                                wenkernel_user_shared_unmap(leaf & PTE_ADDR_MASK, sva);
                                pt[i4] = 0;
                                continue;
                            }
                            /* M11.2: DRM dumb-buffer pages are owned by the DRM
                             * layer (DMA, not PMM) - never release them here;
                             * instead drop the DRM mapping bookkeeping. */
                            const uint64_t va =
                                (static_cast<uint64_t>(i1) << 39) |
                                (static_cast<uint64_t>(i2) << 30) |
                                (static_cast<uint64_t>(i3) << 21) |
                                (static_cast<uint64_t>(i4) << 12);
                            if (wenkernel_drm_mapped_page(va) == 1) {
                                wenkernel_drm_munmap_range(va, 4096);
                            } else {
                                /* M15.1：COW 共享页要先摘反向映射；引用计数
                                 * 归零时才真正把页还给 PMM。 */
                                const uint64_t fp = leaf & PTE_ADDR_MASK;
                                wenkernel::mm::rmap_remove(fp, root_phys, va);
                                wenkernel::mm::pgref_release(fp, "pg:free-leaf");
                            }
                        } else {
                            serial_write_str("[pg] destroy: bad leaf i4=");
                            serial_write_dec(i4);
                            serial_write_str(" e=");
                            serial_write_hex(leaf);
                            serial_puts_line(" (skipped)");
                        }
                    }
                    pt[i4] = 0;
                }
                if (free_tables) {
                    wenkernel::mm::pmm_release_pages_tag(e3 & PTE_ADDR_MASK, 0, "pg:free-e3");
                    ledger_remove(e3 & PTE_ADDR_MASK);
                    pd[i3] = 0;
                }
            }
            if (free_tables) {
                wenkernel::mm::pmm_release_pages_tag(e2 & PTE_ADDR_MASK, 0, "pg:free-e2");
                ledger_remove(e2 & PTE_ADDR_MASK);
                pdpt[i2] = 0;
            }
        }
        if (free_tables) {
            wenkernel::mm::pmm_release_pages_tag(e1 & PTE_ADDR_MASK, 0, "pg:free-e1");
            ledger_remove(e1 & PTE_ADDR_MASK);
            p4[i1] = 0;
        }
    }
    if (free_root) {
        wenkernel::mm::pmm_release_pages_tag(root_phys, 0, "pg:free-root");
        ledger_remove(root_phys);
    }
}

void pagetable_clear_user(uint64_t root_phys) {
    /* M18: drop any userfaultfd registrations for this address space first -
     * the ranges must not survive into a reused page-table root. */
    wenkernel::mm::userfaultfd_release_root(root_phys);
    free_user_tree(root_phys, true, false);
}

void pagetable_destroy_root(uint64_t root_phys) {
    wenkernel::mm::userfaultfd_release_root(root_phys);
    free_user_tree(root_phys, true, true);
}

/* ---- M11.4swap /���hy��(7:M� ---- */

uint64_t pagetable_read_pte_in(uint64_t root_phys, uint64_t virt) {
    const uint64_t* e = leaf_entry_in(root_phys, virt);
    return (e == nullptr) ? 0 : *e;
}

bool pagetable_write_pte_in(uint64_t root_phys, uint64_t virt, uint64_t pte) {
    uint64_t* e = leaf_entry_in(root_phys, virt);
    if (e == nullptr) {
        /* M17: no 4 KiB leaf to overwrite - split the covering 2 MiB page. */
        if (!split_huge_covering(root_phys, virt)) {
            return false;
        }
        e = leaf_entry_in(root_phys, virt);
    }
    if (e == nullptr) {
        return false;
    }
    const uint64_t old_pte = *e;
    *e = pte;
    __asm__ volatile("invlpg (%0)" ::"r"(virt) : "memory");
    rmap_sync(root_phys, virt, old_pte, pte);
    return true;
}

bool pagetable_walk_user_in(uint64_t root_phys, void* ctx,
                            bool (*fn)(void* ctx, uint64_t va, uint64_t* pte)) {
    if (!valid_root_phys(root_phys) || fn == nullptr) {
        return false;
    }
    uint64_t* p4 = pt_at(root_phys != 0 ? root_phys : read_cr3());
    for (unsigned i1 = 1; i1 < 256; i1++) {
        uint64_t e1 = p4[i1];
        if (!(e1 & PTE_PRESENT) || !(e1 & PTE_USER) || (e1 & PTE_HUGE)) continue;
        if (!valid_table_phys(e1 & PTE_ADDR_MASK)) continue;
        uint64_t* pdpt = pt_at(e1 & PTE_ADDR_MASK);
        for (unsigned i2 = 0; i2 < 512; i2++) {
            uint64_t e2 = pdpt[i2];
            if (!(e2 & PTE_PRESENT) || !(e2 & PTE_USER) || (e2 & PTE_HUGE)) continue;
            if (!valid_table_phys(e2 & PTE_ADDR_MASK)) continue;
            uint64_t* pd = pt_at(e2 & PTE_ADDR_MASK);
            for (unsigned i3 = 0; i3 < 512; i3++) {
                uint64_t e3 = pd[i3];
                if (!(e3 & PTE_PRESENT) || !(e3 & PTE_USER) || (e3 & PTE_HUGE)) continue;
                if (!valid_table_phys(e3 & PTE_ADDR_MASK)) continue;
                uint64_t* pt = pt_at(e3 & PTE_ADDR_MASK);
                for (unsigned i4 = 0; i4 < 512; i4++) {
                    uint64_t leaf = pt[i4];
                    const uint64_t va = (static_cast<uint64_t>(i1) << 39) |
                                        (static_cast<uint64_t>(i2) << 30) |
                                        (static_cast<uint64_t>(i3) << 21) |
                                        (static_cast<uint64_t>(i4) << 12);
                    uint64_t pte = leaf;
                    if (!fn(ctx, va, &pte)) {
                        return false;
                    }
                    if (pte != leaf) {
                        pt[i4] = pte;
                        __asm__ volatile("invlpg (%0)" ::"r"(va) : "memory");
                        rmap_sync(root_phys, va, leaf, pte);
                    }
                }
            }
        }
    }
    return true;
}

} // namespace wenkernel::arch


