/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M17：透明大页（2 MiB PMD）实现。设计与偏差见 kernel/mm/huge.h。
 *
 * 两个不变量贯穿本文件：
 *  1) 一个 2 MiB 大页 = 一次 order-9 buddy 分配。拆分后 512 个 4 KiB 子页
 *     仍然属于同一块，绝不能逐个 pmm_release_pages(...,0)；
 *  2) 只有「整段 512 页都未映射」才建立大页，因此建立路径不需要和既有的
 *     4 KiB 映射/COW/共享页协商。
 */

#include "config/build.h"
#include "kernel/mm/huge.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/mm/uspace.h"
#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/mmrange.h"
#include "kernel/mm/pgref.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/swap.h"
#include "kernel/sched/sched.h"
#include "kernel/time/timer.h"

namespace wenkernel::mm {

/* 本文件里 pagetable_* 、PTE_* 、USER_BASE 都来自 arch；匿名命名空间内的 using
 * 只作用于该命名空间，公开函数（huge_selftest 等）需要这条更外层的声明。 */
using namespace wenkernel::arch;

/* 页缓存页不参与折叠（见 collapse_copy）。 */
extern "C" int wenkernel_pagecache_owns(unsigned long long phys);

namespace {

constexpr uint64_t kHugeSize = PAGE_SIZE_2M;
constexpr unsigned kMaxBlocks = 256;        /* 最多 512 MiB 的大页块登记 */
constexpr uint64_t kKhugepagedPeriodMs = 1000;
constexpr int kCollapseBudget = 32;         /* khugepaged 单轮折叠上限 */

/* 2 MiB 块的归属：live==0 表示仍是整块大页；live>0 表示已拆分，还有多少个
 * 4 KiB 子页没被释放。 */
struct Block {
    uint64_t base;
    unsigned live;
    bool used;
};

Block s_blocks[kMaxBlocks];
unsigned s_block_count = 0;

HugePolicy s_policy = HugePolicy::Madvise;
bool s_khugepaged_started = false;

unsigned long long s_collapsed = 0;
unsigned long long s_skipped = 0;
unsigned long long s_fallbacks = 0;

Block* find_block(uint64_t base) {
    for (unsigned i = 0; i < kMaxBlocks; ++i) {
        if (s_blocks[i].used && s_blocks[i].base == base) {
            return &s_blocks[i];
        }
    }
    return nullptr;
}

Block* find_block_of(uint64_t phys) {
    if (s_block_count == 0) {
        return nullptr;
    }
    return find_block(phys & ~(kHugeSize - 1));
}

bool block_register(uint64_t base) {
    if (find_block(base) != nullptr) {
        return false;
    }
    for (unsigned i = 0; i < kMaxBlocks; ++i) {
        if (!s_blocks[i].used) {
            s_blocks[i].used = true;
            s_blocks[i].base = base;
            s_blocks[i].live = 0;
            ++s_block_count;
            return true;
        }
    }
    return false;
}

void block_live(uint64_t base, unsigned live) {
    Block* b = find_block(base);
    if (b == nullptr) {
        if (!block_register(base)) {
            serial_puts_line("[huge] block registry full; split accounting lost");
            return;
        }
        b = find_block(base);
        if (b == nullptr) {
            return;
        }
    }
    b->live = live;
}

void block_drop(uint64_t base) {
    Block* b = find_block(base);
    if (b == nullptr) {
        return;
    }
    b->used = false;
    b->base = 0;
    b->live = 0;
    if (s_block_count > 0) {
        --s_block_count;
    }
}

/* 4 KiB 子页的最后一个所有者放弃该页时由 pgref 调用。
 * 返回 1 = 已记账（不要再单独释放）；0 = 不属于大页块。 */
int subpage_release(uint64_t phys) {
    Block* b = find_block_of(phys);
    if (b == nullptr) {
        return 0;
    }
    if (b->live == 0) {
        /* 整块仍以 2 MiB 大页映射，却有人要释放其中一个子页：拆分的记账没
         * 发生。此时宁可留住整块（大页销毁路径会回收），也不能把子页还给
         * buddy 把 order-9 块拆散。 */
        serial_write_str("[huge] subpage release on whole block 0x");
        serial_write_hex(b->base);
        serial_puts_line(" (kept)");
        return 1;
    }
    if (b->live > 0) {
        --b->live;
    }
    if (b->live == 0) {
        const uint64_t base = b->base;
        block_drop(base);
        pmm_release_pages_tag(base, 9, "huge:free-block");
    }
    return 1;
}

/* 尝试在 va 建立 2 MiB 大页。失败时返回 false（调用方退回 4 KiB）。 */
bool try_map(uint64_t root, uint64_t va, uint64_t flags4k) {
    if ((va & (kHugeSize - 1)) != 0) {
        return false;
    }
    if (!huge_range_allowed(root, va)) {
        return false;
    }
    /* 整段必须完全空闲：只要有一个 4 KiB 叶存在就不做大页。 */
    for (unsigned i = 0; i < 512; ++i) {
        if (pagetable_get_in(root, va + static_cast<uint64_t>(i) * PAGE_SIZE,
                             nullptr, nullptr)) {
            return false;
        }
    }
    uint64_t phys = pmm_alloc_pages_tag(9, "huge:map");
    if (phys == 0) {
        /* 与 4 KiB 路径一致：先尝试换出冷页再重试一次。 */
        swap_reclaim(32);
        phys = pmm_alloc_pages_tag(9, "huge:map");
    }
    if (phys == 0 || (phys & (kHugeSize - 1)) != 0) {
        if (phys != 0) {
            pmm_release_pages_tag(phys, 9, "huge:bad-align");
        }
        ++s_fallbacks;
        return false;
    }
    uint64_t* p = reinterpret_cast<uint64_t*>(direct_map(phys));
    for (unsigned i = 0; i < 512u * 512u; ++i) {
        p[i] = 0;
    }
    if (!pagetable_map_huge_in(root, va, phys, flags4k | PTE_DIRTY)) {
        pmm_release_pages_tag(phys, 9, "huge:undo");
        ++s_fallbacks;
        return false;
    }
    return true;
}

/* 拷贝式折叠：新分配一个 2 MiB 块，把 512 个已有 4 KiB 页的内容拷进去，
 * 重指向叶子后再折叠成一个大页。
 *
 * 为什么必须有这条路：WenKernel 的匿名映射是**立即分配**的（map_pages 在 mmap
 * 时就建好 4 KiB 页），所以应用调 MADV_HUGEPAGE 时页面早就存在，而且逐个
 * 来自 buddy，几乎不可能物理连续 —— 只靠 promote_4k 的「原地折叠」在真实
 * 工作负载里几乎永不成功。Linux 的 khugepaged 也是靠拷贝来实现折叠的。 */
bool collapse_copy(uint64_t root, uint64_t va) {
    const uint64_t va2m = va & ~(kHugeSize - 1);
    uint64_t first_phys = 0;
    uint64_t first_flags = 0;
    if (!pagetable_get_in(root, va2m, &first_phys, &first_flags)) {
        return false;
    }
    if (!(first_flags & PTE_USER)) {
        return false;
    }
    if ((first_flags & (PTE_COW | PTE_SHARED | PTE_SWAPPED | PTE_LOCKED)) != 0) {
        return false;
    }
    if (wenkernel_pagecache_owns(first_phys) != 0) {
        return false;
    }
    const uint64_t want_flags = first_flags & ~PTE_ADDR_MASK;
    for (unsigned i = 0; i < 512; ++i) {
        uint64_t phys = 0;
        uint64_t flags = 0;
        const uint64_t a = va2m + static_cast<uint64_t>(i) * PAGE_SIZE;
        if (!pagetable_get_in(root, a, &phys, &flags)) {
            return false; /* 空洞：不折叠（Linux 也要求整段有页） */
        }
        if (!(flags & PTE_USER) ||
            (flags & (PTE_COW | PTE_SHARED | PTE_SWAPPED | PTE_LOCKED)) != 0) {
            return false;
        }
        if ((flags & ~PTE_ADDR_MASK) != want_flags) {
            return false; /* 权限不一致 */
        }
        if (wenkernel_pagecache_owns(phys) != 0) {
            return false; /* 文件页不折叠 */
        }
    }

    uint64_t base = pmm_alloc_pages_tag(9, "huge:collapse");
    if (base == 0) {
        swap_reclaim(32);
        base = pmm_alloc_pages_tag(9, "huge:collapse");
    }
    if (base == 0 || (base & (kHugeSize - 1)) != 0) {
        if (base != 0) {
            pmm_release_pages_tag(base, 9, "huge:collapse-bad");
        }
        return false;
    }
    /* 先登记归属：PTE 一旦指进这个块，销毁路径就必须知道它属于谁。 */
    if (!wenkernel_huge_block_register(base)) {
        pmm_release_pages_tag(base, 9, "huge:collapse-undo");
        return false;
    }

    uint64_t* dst = reinterpret_cast<uint64_t*>(direct_map(base));
    uint64_t olds[512];
    for (unsigned i = 0; i < 512; ++i) {
        uint64_t phys = 0;
        const uint64_t a = va2m + static_cast<uint64_t>(i) * PAGE_SIZE;
        if (!pagetable_get_in(root, a, &phys, nullptr)) {
            /* 校验与拷贝之间页被换出/释放：放弃，回滚已改的叶子。 */
            for (unsigned j = 0; j < i; ++j) {
                const uint64_t aj = va2m + static_cast<uint64_t>(j) * PAGE_SIZE;
                (void)pagetable_write_pte_in(root, aj,
                                             (olds[j] & PTE_ADDR_MASK) | want_flags);
            }
            wenkernel_huge_block_drop(base);
            pmm_release_pages_tag(base, 9, "huge:collapse-undo");
            return false;
        }
        olds[i] = phys;
        memcpy(reinterpret_cast<void*>(reinterpret_cast<uint8_t*>(dst) + static_cast<uint64_t>(i) * PAGE_SIZE),
               reinterpret_cast<const void*>(direct_map(phys)), PAGE_SIZE);
    }

    for (unsigned i = 0; i < 512; ++i) {
        const uint64_t a = va2m + static_cast<uint64_t>(i) * PAGE_SIZE;
        const uint64_t npte = (base + static_cast<uint64_t>(i) * PAGE_SIZE) | want_flags;
        if (!pagetable_write_pte_in(root, a, npte)) {
            /* 理论上不会失败（叶子刚校验过存在）；保守起见把已改的还原。 */
            for (unsigned j = 0; j < i; ++j) {
                const uint64_t aj = va2m + static_cast<uint64_t>(j) * PAGE_SIZE;
                (void)pagetable_write_pte_in(root, aj,
                                             (olds[j] & PTE_ADDR_MASK) | want_flags);
            }
            wenkernel_huge_block_drop(base);
            pmm_release_pages_tag(base, 9, "huge:collapse-undo");
            return false;
        }
    }
    /* 旧页已不再被这段地址引用，逐个退掉引用（可能是普通 4 KiB 页，也可能是
     * 某个已拆分大页的子页——pgref 会自己找 huge 记账）。 */
    for (unsigned i = 0; i < 512; ++i) {
        wenkernel::mm::pgref_release(olds[i], "huge:collapse-old");
    }

    if (!pagetable_promote_4k_in(root, va2m)) {
        /* 折叠失败不影响正确性：现在是 512 个物理连续的 4 KiB 页。把它们
         * 交回块记账，销毁时按子页逐个回收。 */
        wenkernel_huge_block_live(base, 512);
        return false;
    }
    return true;
}

/* khugepaged：周期扫描各 mm 的 MR_HUGEPAGE 区间，尝试把连续的 4 KiB 页折叠。 */
struct CollapseCtx {
    uint64_t root;
    int budget;
};

bool collapse_range_cb(void* raw, uint64_t start, uint64_t end, uint32_t bits) {
    CollapseCtx* ctx = static_cast<CollapseCtx*>(raw);
    if (ctx->budget <= 0) {
        return false;
    }
    if ((bits & MR_NOHUGEPAGE) != 0) {
        return true;
    }
    const unsigned n = huge_collapse_range(ctx->root, start, end - start);
    ctx->budget -= static_cast<int>(n);
    return ctx->budget > 0;
}

void mm_scan_cb(sched::u64 root, void* raw) {
    if (s_policy == HugePolicy::Never) {
        return;
    }
    CollapseCtx* ctx = static_cast<CollapseCtx*>(raw);
    ctx->root = static_cast<uint64_t>(root);
    (void)mmrange_foreach(ctx->root, MR_HUGEPAGE, collapse_range_cb, ctx);
}

void khugepaged_entry(void* /*arg*/) {
    const unsigned long long hz = wenkernel::time::timer_frequency();
    unsigned long long period = (hz * kKhugepagedPeriodMs) / 1000;
    if (period == 0) {
        period = 1;
    }
    unsigned long long next = wenkernel::time::timer_ticks() + period;
    for (;;) {
        if (s_policy != HugePolicy::Never) {
            CollapseCtx ctx{0, kCollapseBudget};
            sched::task_mm_foreach(mm_scan_cb, &ctx);
        }
        /* 同 kksmd：hlt 忙等会饿死 kmain 的 idle 上下文，必须定时睡眠。 */
        const unsigned long long now2 = wenkernel::time::timer_ticks();
        if (now2 < next) {
            sched::task_sleep_ticks(next - now2);
        }
        next += period;
        if (next <= wenkernel::time::timer_ticks()) {
            next = wenkernel::time::timer_ticks() + period;
        }
    }
}

void start_khugepaged() {
    if (s_khugepaged_started) {
        return;
    }
    s_khugepaged_started = true;
    sched::task_create_kernel(khugepaged_entry, nullptr, "khugepaged", 0);
}

} // namespace

/* ---- 记账钩子的公开入口（pagetable/pgref 经 C 桥调用） ---- */

bool huge_block_register(uint64_t base) { return block_register(base); }

void huge_block_live(uint64_t base, unsigned live) { block_live(base, live); }

void huge_block_drop(uint64_t base) { block_drop(base); }

int huge_subpage_release(uint64_t phys) { return subpage_release(phys); }

void huge_init() {
    for (unsigned i = 0; i < kMaxBlocks; ++i) {
        s_blocks[i].used = false;
        s_blocks[i].base = 0;
        s_blocks[i].live = 0;
    }
    s_block_count = 0;
    s_policy = HugePolicy::Madvise;
    s_khugepaged_started = false;
    s_collapsed = 0;
    s_skipped = 0;
    s_fallbacks = 0;
}

HugePolicy huge_policy() { return s_policy; }

bool huge_policy_set(HugePolicy policy) {
    switch (policy) {
    case HugePolicy::Never:
    case HugePolicy::Madvise:
    case HugePolicy::Always:
        s_policy = policy;
        return true;
    default:
        return false;
    }
}

const char* huge_policy_name(HugePolicy policy) {
    switch (policy) {
    case HugePolicy::Never:
        return "never";
    case HugePolicy::Always:
        return "always";
    case HugePolicy::Madvise:
    default:
        return "madvise";
    }
}

const char* huge_policy_name() { return huge_policy_name(s_policy); }

bool huge_range_allowed(uint64_t root, uint64_t va) {
    if (s_policy == HugePolicy::Never) {
        return false;
    }
    const uint32_t bits = mmrange_query(root, va);
    if ((bits & MR_NOHUGEPAGE) != 0) {
        return false;
    }
    if (s_policy == HugePolicy::Always) {
        return true;
    }
    return (bits & MR_HUGEPAGE) != 0;
}

bool huge_try_map(uint64_t root, uint64_t va, uint64_t flags4k) {
    return try_map(root, va, flags4k);
}

uint64_t huge_map_range(uint64_t root, uint64_t va, uint64_t len, uint64_t flags4k) {
    if (len > UINT64_MAX - va) {
        return 0;
    }
    const uint64_t end = va + len;
    uint64_t a = va;
    uint64_t mapped = 0;
    while (a < end) {
        const uint64_t seg_end = (a & ~(kHugeSize - 1)) + kHugeSize;
        if ((a & (kHugeSize - 1)) != 0 || seg_end > end) {
            break;
        }
        if (!try_map(root, a, flags4k)) {
            break;
        }
        a += kHugeSize;
        mapped += kHugeSize;
    }
    return mapped;
}

unsigned huge_collapse_range(uint64_t root, uint64_t va, uint64_t len) {
    if (len > UINT64_MAX - va) {
        return 0;
    }
    const uint64_t end = va + len;
    uint64_t a = (va + kHugeSize - 1) & ~(kHugeSize - 1);
    unsigned n = 0;
    while (a + kHugeSize <= end) {
        if (!huge_range_allowed(root, a)) {
            ++s_skipped;
        } else if (pagetable_promote_4k_in(root, a) || collapse_copy(root, a)) {
            /* 先试原地折叠（物理连续时零拷贝），失败再走拷贝折叠。 */
            ++n;
            ++s_collapsed;
        } else {
            ++s_skipped;
        }
        a += kHugeSize;
    }
    return n;
}

unsigned huge_apply_madvise(uint64_t root, uint64_t va, uint64_t len) {
    const unsigned n = huge_collapse_range(root, va, len);
    if (s_policy != HugePolicy::Never) {
        start_khugepaged();
    }
    return n;
}

void huge_stats(HugeStats* out) {
    if (out == nullptr) {
        return;
    }
    out->live_pages = pagetable_huge_count();
    out->live_bytes = out->live_pages * kHugeSize;
    out->collapsed = s_collapsed;
    out->skipped = s_skipped;
    out->fallbacks = s_fallbacks;
}

#if WENKERNEL_SELFTEST
bool huge_selftest() {
    huge_init();
    const uint64_t root = pagetable_create_root();
    if (root == 0) {
        serial_puts_line("[huge] self-test: root alloc failed");
        return false;
    }
    const uint64_t va = USER_BASE + 0x30000000ULL; /* 2 MiB 对齐 */
    const unsigned long long before = pagetable_huge_count();
    bool ok = true;

    /* 1) 默认 madvise 策略：没有 MR_HUGEPAGE 的区间必须拒绝大页。 */
    if (huge_try_map(root, va, PTE_WRITE | PTE_USER)) {
        ok = false;
    }
    if (!huge_policy_set(HugePolicy::Always) || !huge_range_allowed(root, va)) {
        ok = false;
    }
    /* 2) 未对齐地址必须拒绝。 */
    if (huge_try_map(root, va + PAGE_SIZE, PTE_WRITE | PTE_USER)) {
        ok = false;
    }
    /* 3) 建立大页。 */
    if (!huge_try_map(root, va, PTE_WRITE | PTE_USER)) {
        serial_puts_line("[huge] self-test: huge map failed");
        huge_policy_set(HugePolicy::Madvise);
        pagetable_destroy_root(root);
        return false;
    }

    uint64_t base = 0;
    uint64_t hflags = 0;
    if (!pagetable_huge_query_in(root, va, &base, &hflags)) {
        ok = false;
    } else {
        if ((hflags & PTE_HUGE) == 0 || (base & (kHugeSize - 1)) != 0) {
            ok = false;
        }
        /* 4) 4 KiB 视图：任意偏移的地址都应查到 base + offset。 */
        uint64_t p = 0;
        uint64_t f = 0;
        if (!pagetable_get_in(root, va + 0x123000, &p, &f)) {
            ok = false;
        } else if (p != base + 0x123000 || (f & PTE_HUGE) != 0 ||
                   (f & (PTE_WRITE | PTE_USER)) != (PTE_WRITE | PTE_USER)) {
            ok = false;
        }
        /* 5) 数据往返（经直接映射）。 */
        volatile uint64_t* dm = reinterpret_cast<volatile uint64_t*>(direct_map(base));
        dm[0] = 0x4855474550414745ULL;               /* "HUGEPAGE" */
        dm[512u * 512u - 1] = 0x454C504D495358ULL;   /* 末尾 */
        if (dm[0] != 0x4855474550414745ULL ||
            dm[512u * 512u - 1] != 0x454C504D495358ULL) {
            ok = false;
        }
    }
    /* 6) 大页槽位上普通 map 必须失败（不能把 PD 大页当表指针）。 */
    const uint64_t extra = pmm_alloc_pages_tag(0, "huge:test-4k");
    if (extra != 0) {
        if (pagetable_map_in(root, va + PAGE_SIZE, extra, PTE_WRITE | PTE_USER)) {
            ok = false;
        }
        pmm_release_pages_tag(extra, 0, "huge:test-4k");
    }

    /* 7) 拆分：应得到 512 个 4 KiB 项，且大页查询不再命中。 */
    if (!pagetable_split_huge_in(root, va + 0x100000)) {
        ok = false;
    }
    if (pagetable_huge_query_in(root, va, nullptr, nullptr)) {
        ok = false;
    }
    uint64_t lp = 0;
    uint64_t lf = 0;
    if (!pagetable_get_in(root, va, &lp, &lf) || (lf & PTE_HUGE) != 0) {
        ok = false;
    }
    if (!pagetable_get_in(root, va + kHugeSize - PAGE_SIZE, nullptr, nullptr)) {
        ok = false;
    }
    if (pagetable_huge_count() != before) {
        ok = false;
    }

    /* 8) 拆分后改单页权限，再还原成一致权限，折叠回大页。 */
    if (!pagetable_set_flags_in(root, va + PAGE_SIZE,
                                PTE_WRITE | PTE_USER | PTE_NX)) {
        ok = false;
    }
    for (unsigned i = 0; i < 512; ++i) {
        if (!pagetable_set_flags_in(root, va + static_cast<uint64_t>(i) * PAGE_SIZE,
                                    PTE_WRITE | PTE_USER)) {
            ok = false;
            break;
        }
    }
    if (!pagetable_promote_4k_in(root, va)) {
        ok = false;
    } else if (!pagetable_huge_query_in(root, va, nullptr, nullptr)) {
        ok = false;
    }
    if (pagetable_huge_count() != before + 1) {
        ok = false;
    }

    /* 9) unmap 自动拆分；释放一个子页；销毁时其余 511 页释放，整块回收。 */
    uint64_t up = 0;
    uint64_t uf = 0;
    if (!pagetable_get_in(root, va, &up, &uf)) {
        ok = false;
    } else {
        if (!pagetable_unmap_in(root, va)) {
            ok = false;
        }
        wenkernel::mm::pgref_release(up, "huge:test-unmap");
    }
    if (pagetable_huge_query_in(root, va, nullptr, nullptr)) {
        ok = false;
    }

    /* 10) 拷贝式折叠：512 个独立分配的 4 KiB 页（通常物理不连续）也必须能
     * 折成一个 2 MiB 大页，且内容不丢。 */
    const uint64_t va2 = va + 0x40000000ULL;
    for (unsigned i = 0; i < 512; ++i) {
        const uint64_t pa = pmm_alloc_pages_tag(0, "huge:test-4k-page");
        if (pa == 0) {
            ok = false;
            break;
        }
        *reinterpret_cast<uint64_t*>(direct_map(pa)) = static_cast<uint64_t>(i) + 1;
        if (!pagetable_map_in(root, va2 + static_cast<uint64_t>(i) * PAGE_SIZE, pa,
                              PTE_WRITE | PTE_USER)) {
            pmm_release_pages_tag(pa, 0, "huge:test-4k-page");
            ok = false;
            break;
        }
    }
    if (ok) {
        if (huge_collapse_range(root, va2, kHugeSize) != 1 ||
            !pagetable_huge_query_in(root, va2, nullptr, nullptr)) {
            ok = false;
        } else {
            uint64_t cp = 0;
            if (!pagetable_get_in(root, va2 + 123 * PAGE_SIZE, &cp, nullptr) ||
                cp == 0 ||
                *reinterpret_cast<volatile uint64_t*>(direct_map(cp)) != 124) {
                ok = false; /* 拷贝折叠后第 123 页的内容必须是它原来的值 */
            }
        }
    }

    pagetable_destroy_root(root);
    if (pagetable_huge_count() != before) {
        ok = false;
    }

    huge_policy_set(HugePolicy::Madvise);
    serial_write_str("[huge] selftest: policy=");
    serial_write_str(huge_policy_name());
    serial_write_str(" live=");
    serial_write_dec(static_cast<uint64_t>(pagetable_huge_count()));
    serial_write_str(" -> ");
    serial_puts_line(ok ? "PASS" : "FAIL");
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::mm

extern "C" int wenkernel_huge_policy(void) {
    return static_cast<int>(wenkernel::mm::huge_policy());
}

extern "C" int wenkernel_huge_policy_set(int policy) {
    return wenkernel::mm::huge_policy_set(
               static_cast<wenkernel::mm::HugePolicy>(policy))
               ? 0
               : -1;
}

extern "C" const char* wenkernel_huge_policy_name(void) {
    return wenkernel::mm::huge_policy_name();
}

extern "C" void wenkernel_huge_stats(unsigned long long* live_pages,
                                     unsigned long long* live_bytes,
                                     unsigned long long* collapsed,
                                     unsigned long long* skipped) {
    wenkernel::mm::HugeStats st = {};
    wenkernel::mm::huge_stats(&st);
    if (live_pages) *live_pages = st.live_pages;
    if (live_bytes) *live_bytes = st.live_bytes;
    if (collapsed) *collapsed = st.collapsed;
    if (skipped) *skipped = st.skipped;
}

extern "C" int wenkernel_huge_block_register(unsigned long long base) {
    return wenkernel::mm::huge_block_register(base) ? 1 : 0;
}

extern "C" void wenkernel_huge_block_live(unsigned long long base, unsigned live) {
    wenkernel::mm::huge_block_live(base, live);
}

extern "C" void wenkernel_huge_block_drop(unsigned long long base) {
    wenkernel::mm::huge_block_drop(base);
}

extern "C" int wenkernel_huge_subpage_release(unsigned long long phys) {
    return wenkernel::mm::huge_subpage_release(phys);
}
