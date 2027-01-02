/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M16.1 KSM 扫描器实现（见 ksm.h 的设计与偏差说明）。 */

#include "config/build.h"
#include "kernel/mm/ksm.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/mm/uspace.h"
#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/mmrange.h"
#include "kernel/mm/pgref.h"
#include "kernel/mm/pmm.h"
#include "kernel/mm/rmap.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/task.h"
#include "kernel/time/timer.h"

extern "C" int wenkernel_pagecache_owns(unsigned long long phys);

namespace wenkernel::mm {
namespace {

using namespace wenkernel::arch;

constexpr int kKsmTable = 256;          /* 候选页表项上限（满了停止合并） */
constexpr uint64_t kKsmPeriodMs = 1000; /* kksmd 扫描周期 */
constexpr int kKsmBudget = 512;         /* 单轮最多合并次数 */

struct Candidate {
    uint64_t phys;
    uint64_t hash;
    /* 首次看到这个候选页时的映射位置。合并时必须把它改成「只读 + PTE_COW」，
     * 否则 survivor 原映射仍可写、写它不触发 COW，另一侧会静默看到改动。
     * 不能靠 rmap 反查：pagetable 只把带 PTE_SHARED/PTE_COW 的叶子登记进
     * rmap（arch/x86_64/mm/pagetable.cpp:95），而候选页在合并前恰好两者都
     * 没有。pgref_count==1 的闸门保证此刻它只有这一个映射。 */
    uint64_t root;
    uint64_t va;
    bool used;
};

Candidate s_table[kKsmTable];

bool s_run = false;
bool s_started = false;
uint64_t s_scanned = 0;
uint64_t s_merged = 0;
uint64_t s_sharing = 0;
uint64_t s_saved = 0;

uint64_t hash_page(const uint64_t* p) {
    /* FNV-1a 64，逐 8 字节；页内数据量固定 4 KiB。 */
    uint64_t h = 0xCBF29CE484222325ULL;
    for (int i = 0; i < 512; ++i) {
        h ^= p[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

bool same_page(const uint64_t* a, const uint64_t* b) {
    for (int i = 0; i < 512; ++i) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

Candidate* find_candidate(uint64_t hash) {
    for (int i = 0; i < kKsmTable; ++i) {
        if (s_table[i].used && s_table[i].hash == hash) {
            return &s_table[i];
        }
    }
    return nullptr;
}

void insert_candidate(uint64_t phys, uint64_t hash, uint64_t root, uint64_t va) {
    for (int i = 0; i < kKsmTable; ++i) {
        if (!s_table[i].used) {
            s_table[i].used = true;
            s_table[i].phys = phys;
            s_table[i].hash = hash;
            s_table[i].root = root;
            s_table[i].va = va;
            return;
        }
    }
}

void reset_table() {
    for (int i = 0; i < kKsmTable; ++i) {
        s_table[i].used = false;
        s_table[i].phys = 0;
        s_table[i].hash = 0;
        s_table[i].root = 0;
        s_table[i].va = 0;
    }
}

struct ScanCtx {
    uint64_t root;
    int merges;
};

/* 把 (root, va) 这一条叶子改成「只读 + PTE_COW」，物理基址与 PTE_PRESENT
 * 不变（pagetable_set_flags_in 的语义），并 invlpg。 */
bool protect_leaf(uint64_t root, uint64_t va, uint64_t expect_phys) {
    uint64_t phys = 0;
    uint64_t flags = 0;
    if (!pagetable_get_in(root, va, &phys, &flags)) {
        return false;
    }
    if (phys != expect_phys) {
        return false;
    }
    return pagetable_set_flags_in(root, va, (flags & ~PTE_WRITE) | PTE_COW);
}

/* 合并前把 survivor 页**所有已知映射**改成「只读 + PTE_COW」的补充通道。
 * 主通道是 protect_leaf(hit->root, hit->va)：pagetable 只把带
 * PTE_SHARED/PTE_COW 的叶子登记进 rmap（arch/x86_64/mm/pagetable.cpp:95），
 * 候选页在合并前两者都没有，反查不到。rmap 里若还有残留登记项（历史共享过），
 * 这里一并收掉。 */
struct ProtectCtx {
    uint64_t phys;
    int touched;
};

bool protect_cb(void* raw, uint64_t root, uint64_t va) {
    ProtectCtx* ctx = static_cast<ProtectCtx*>(raw);
    if (protect_leaf(root, va, ctx->phys)) {
        ++ctx->touched;
    }
    return true;
}

/* 逐个 USER 叶子尝试合并；返回 false 结束本次遍历。 */
bool merge_cb(void* raw, uint64_t va, uint64_t* ptep) {
    ScanCtx* ctx = static_cast<ScanCtx*>(raw);
    if (ctx->merges >= kKsmBudget) {
        return false;
    }
    const uint64_t pte = *ptep;
    if ((pte & PTE_PRESENT) == 0 || (pte & PTE_USER) == 0) {
        return true;
    }
    if ((pte & (PTE_COW | PTE_SHARED | PTE_LOCKED | PTE_SWAPPED)) != 0) {
        return true; /* 已经共享 / 锁定 / 换出：不参与 */
    }
    if ((mmrange_query(ctx->root, va) & MR_MERGEABLE) == 0) {
        return true;
    }
    const uint64_t phys = pte & PTE_ADDR_MASK;
    if (phys == 0 || phys >= pmm_total_bytes() || pagetable_is_table_page(phys)) {
        return true;
    }
    if (wenkernel_pagecache_owns(phys) != 0) {
        return true; /* 页缓存页归 pagecache 管，不合并 */
    }
    if (pgref_count(phys) != 1) {
        return true;
    }

    uint64_t* data = reinterpret_cast<uint64_t*>(direct_map(phys));
    const uint64_t h = hash_page(data);
    ++s_scanned;

    Candidate* hit = find_candidate(h);
    if (!hit) {
        insert_candidate(phys, h, ctx->root, va);
        return true;
    }
    if (hit->phys == phys || hit->phys >= pmm_total_bytes()) {
        return true;
    }
    if (pagetable_is_table_page(hit->phys) || wenkernel_pagecache_owns(hit->phys) != 0) {
        return true;
    }
    /* 候选页可能在登记后被解除映射/释放（扫描过程不持锁）：合并前确认
     * survivor 的映射仍然指向同一物理页，否则丢弃该候选、改登记本页。 */
    uint64_t hit_phys_now = 0;
    if (!pagetable_get_in(hit->root, hit->va, &hit_phys_now, nullptr) ||
        hit_phys_now != hit->phys || pgref_count(hit->phys) == 0) {
        hit->used = false;
        insert_candidate(phys, h, ctx->root, va);
        return true;
    }
    if (!same_page(data, reinterpret_cast<const uint64_t*>(direct_map(hit->phys)))) {
        return true;
    }
    /* 合并：本页 PTE 改指向 survivor，只读 + COW；释放本页物理页。 */
    if (!pgref_inc(hit->phys)) {
        return true;
    }
    /* survivor 那一侧必须先改成只读 + COW，再改本侧 PTE。只改被合并的
     * 这一个 PTE 是不够的：survivor 原有映射仍是可写的，写它不会触发 COW，
     * 另一侧就会静默看到本不该共享的改动——自测里 `(pa1 的 flags &
     * PTE_WRITE) == 0` 这条断言失败正是这么来的。 */
    (void)protect_leaf(hit->root, hit->va, hit->phys);
    ProtectCtx prot{hit->phys, 0};
    rmap_foreach(hit->phys, protect_cb, &prot);
    *ptep = (hit->phys & PTE_ADDR_MASK) | ((pte & ~PTE_ADDR_MASK) & ~PTE_WRITE) | PTE_COW;
    /* walk 会在回调返回后写回并 invlpg。 */
    pgref_release(phys, "ksm:merge");
    ++s_merged;
    ++s_sharing;
    s_saved += 4096;
    ++ctx->merges;
    return true;
}

void scan_root(uint64_t root) {
    ScanCtx ctx{root, 0};
    pagetable_walk_user_in(root, &ctx, merge_cb);
}

/* task_mm_foreach 的回调类型是 `void (*)(sched::u64, void*)`，而本文件其余
 * 地方一律用 <stdint.h> 的 uint64_t（== unsigned long）；两个 64 位整数
 * 类型在 x86_64-none 上不是同一个类型，函数指针因此无法隐式转换。回调本身
 * 是匿名命名空间的内部函数，直接把形参拼成 u64 最省事（值仍按 64 位传递）。 */
void scan_cb(sched::u64 root, void* /*raw*/) {
    if (!s_run) {
        return;
    }
    scan_root(root);
}

/* kksmd：任务上下文，周期扫描所有 mm；只做内存拷贝与页表改写，不阻塞。 */
void kksmd_entry(void* /*arg*/) {
    const unsigned long long hz = wenkernel::time::timer_frequency();
    unsigned long long period = (hz * kKsmPeriodMs) / 1000;
    if (period == 0) {
        period = 1;
    }
    unsigned long long next = wenkernel::time::timer_ticks() + period;
    for (;;) {
        if (s_run) {
            reset_table();
            sched::task_mm_foreach(scan_cb, nullptr);
        }
        /* 同 kflushd/kswapd：hlt 忙等会让 kksmd 长驻 Ready，把 BSP 的
         * idle（kmain 启动上下文）永久饿死，必须用定时睡眠。 */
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

} // namespace

void ksm_init() {
    reset_table();
    s_run = false;
    s_scanned = 0;
    s_merged = 0;
    s_sharing = 0;
    s_saved = 0;
}

bool ksm_set_run(bool run) {
    s_run = run;
    if (run && !s_started) {
        s_started = true;
        sched::task_create_kernel(kksmd_entry, nullptr, "kksmd", 0);
    }
    return true;
}

bool ksm_running() { return s_run; }

void ksm_stats(KsmStats* out) {
    if (!out) {
        return;
    }
    out->scanned = s_scanned;
    out->merged = s_merged;
    out->sharing = s_sharing;
    out->saved_bytes = s_saved;
}

#if WENKERNEL_SELFTEST
bool ksm_selftest() {
    /* 建一个临时根，映射两页同内容页，直接调扫描器验证合并。 */
    ksm_init();
    const uint64_t root = pagetable_create_root();
    if (root == 0) {
        return false;
    }
    const uint64_t va1 = USER_BASE + 0x40000000ULL;
    const uint64_t va2 = va1 + 4096;
    uint64_t pa1 = pmm_alloc_pages_tag(0, "ksm:test-1");
    uint64_t pa2 = pmm_alloc_pages_tag(0, "ksm:test-2");
    if (pa1 == 0 || pa2 == 0) {
        if (pa1 != 0) {
            pmm_release_pages_tag(pa1, 0, "ksm:test-undo");
        }
        if (pa2 != 0) {
            pmm_release_pages_tag(pa2, 0, "ksm:test-undo");
        }
        pagetable_destroy_root(root);
        return false;
    }
    uint64_t* d1 = reinterpret_cast<uint64_t*>(direct_map(pa1));
    uint64_t* d2 = reinterpret_cast<uint64_t*>(direct_map(pa2));
    for (int i = 0; i < 512; ++i) {
        d1[i] = 0x4B534D0000000000ULL + static_cast<uint64_t>(i);
        d2[i] = d1[i];
    }
    if (!pagetable_map_in(root, va1, pa1, PTE_WRITE | PTE_USER) ||
        !pagetable_map_in(root, va2, pa2, PTE_WRITE | PTE_USER)) {
        mmrange_remove_root(root);
        pagetable_destroy_root(root);
        return false;
    }
    mmrange_apply(root, va1, va1 + 8192, MR_MERGEABLE, true);

    s_run = true;
    scan_root(root);

    uint64_t f1 = 0;
    uint64_t f2 = 0;
    bool ok = false;
    if (pagetable_get_in(root, va1, &pa1, &f1) && pagetable_get_in(root, va2, &pa2, &f2)) {
        ok = (pa1 == pa2) && ((f1 & PTE_COW) != 0) && ((f2 & PTE_COW) != 0) &&
             ((f1 & PTE_WRITE) == 0) && (s_merged == 1) && (pgref_count(pa1) == 2);
    }
    mmrange_remove_root(root);
    pagetable_destroy_root(root);
    reset_table();
    s_run = false;
    s_merged = 0;
    s_sharing = 0;
    s_saved = 0;
    s_scanned = 0;
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::mm

/* C 桥：/proc/meminfo 与调试用。开启 KSM 默认需要显式调用（sysfs 尚未把
 * /sys/kernel/mm/ksm/run 接上，偏差见 docs/memory.md）。 */
extern "C" int wenkernel_ksm_run(int enable) {
    return wenkernel::mm::ksm_set_run(enable != 0) ? 0 : -1;
}

extern "C" int wenkernel_ksm_running(void) {
    return wenkernel::mm::ksm_running() ? 1 : 0;
}

extern "C" void wenkernel_ksm_stats(unsigned long long* scanned, unsigned long long* merged,
                                unsigned long long* sharing, unsigned long long* saved) {
    wenkernel::mm::KsmStats st = {};
    wenkernel::mm::ksm_stats(&st);
    if (scanned) *scanned = st.scanned;
    if (merged) *merged = st.merged;
    if (sharing) *sharing = st.sharing;
    if (saved) *saved = st.saved_bytes;
}


