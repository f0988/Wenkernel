/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/mm/swap.h"

#include "kernel/mm/pmm.h"
#include "kernel/blk/blkdev.h"
#include "arch/x86_64/mm/pagetable.h"
#include "kernel/sched/task.h"
#include "kernel/sched/sched.h"
#include "kernel/mm/pgref.h"
#include "kernel/time/timer.h"
#include "config/serial.h"

/* DRM dumb-buffer 所有权检查（drivers/drm/drm.cpp；无 DRM 时恒 0）。 */
extern "C" int wenkernel_drm_mapped_page(unsigned long long vaddr);
/* 页缓存所有权检查（kernel/fs/pagecache.cpp；未 attach 的文件系统恒 0）。 */
extern "C" int wenkernel_pagecache_owns(unsigned long long phys);

namespace wenkernel::mm {

using wenkernel::arch::PTE_PRESENT;
using wenkernel::arch::PTE_WRITE;
using wenkernel::arch::PTE_USER;
using wenkernel::arch::PTE_NX;
using wenkernel::arch::PTE_ACCESSED;
using wenkernel::arch::PTE_DIRTY;
using wenkernel::arch::PTE_SWAPPED;
using wenkernel::arch::PTE_SHARED;
using wenkernel::arch::PTE_LOCKED;
using wenkernel::arch::PTE_COW;
using wenkernel::arch::PTE_ADDR_MASK;

namespace {

/* 1M slot（4 GiB swap 上限）；位图 128 KiB 驻 .bss。 */
constexpr unsigned kSwapMaxSlots = 1u << 20;
constexpr uint64_t kSwapMagic = 0x3150575353454E57ULL; /* "WENOSWP1" 小端 */

unsigned s_blk = 0;
bool s_active = false;
uint64_t s_slots = 0; /* 可用 slot 数（slot 0 头部不计） */
unsigned char s_slot_map[kSwapMaxSlots / 8];
bool s_in_reclaim = false; /* 重入护栏（换回失败 → reclaim → 换出，无环） */

inline bool bit_test(unsigned i) {
    return (s_slot_map[i >> 3] & (1u << (i & 7))) != 0;
}
inline void bit_set(unsigned i) {
    s_slot_map[i >> 3] |= static_cast<unsigned char>(1u << (i & 7));
}
inline void bit_clear(unsigned i) {
    s_slot_map[i >> 3] &= static_cast<unsigned char>(~(1u << (i & 7)));
}

/* slot 线性分配：swap 非热路径，O(n) 扫描可接受（每次 reclaim 只换出
 * 少量页，扫描成本远低于一次 4 KiB 停等块写）。 */
long slot_alloc() {
    for (unsigned i = 0; i < s_slots; i++) {
        if (!bit_test(i)) {
            bit_set(i);
            return i;
        }
    }
    return -1;
}

void slot_free(unsigned i) {
    if (i < s_slots) {
        bit_clear(i);
    }
}

void slot_free_pte(uint64_t pte) {
    if (pte & PTE_SWAPPED) {
        const uint64_t slot = (pte >> 12) & 0xFFFFFFFFFULL;
        if (slot < s_slots) {
            bit_clear(static_cast<unsigned>(slot));
        }
    }
}

/* slot i 的字节偏移：slot 0 是头部，数据 slot 从 4096 起。 */
inline uint64_t slot_off(uint64_t slot) {
    return (slot + 1) * 4096;
}

inline uint64_t rd64le(const unsigned char* p) {
    return static_cast<uint64_t>(p[0]) | (static_cast<uint64_t>(p[1]) << 8) |
           (static_cast<uint64_t>(p[2]) << 16) | (static_cast<uint64_t>(p[3]) << 24) |
           (static_cast<uint64_t>(p[4]) << 32) | (static_cast<uint64_t>(p[5]) << 40) |
           (static_cast<uint64_t>(p[6]) << 48) | (static_cast<uint64_t>(p[7]) << 56);
}

inline void wr64le(unsigned char* p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = static_cast<unsigned char>((v >> (8 * i)) & 0xFF);
    }
}

/* 换出候选判定：present + 用户页 + 物理页在 RAM（PMM 范围）内 +
 * 非活动页表页 + 非 DRM MMIO 映射 + 非共享段页（M15：SysV shm 页被多个
 * 进程别名映射，换出只改一个页表项会让别的进程读到旧页或丢数据）。 */
bool evictable(uint64_t pte, uint64_t va) {
    if (!(pte & PTE_PRESENT) || !(pte & PTE_USER) || (pte & PTE_SWAPPED)) {
        return false;
    }
    if (pte & PTE_SHARED) {
        return false;
    }
    if (pte & PTE_LOCKED) {
        return false; /* M15：mlock 锁定的页不许换出 */
    }
    if (pte & PTE_COW) {
        /* COW 页被父子两个页表别名引用：只换出触发方会让另一侧指向被回收的
         * 物理页。换出需先做一次「COW 私有化」，未实现，故整体跳过（偏差）。 */
        return false;
    }
    const uint64_t phys = pte & PTE_ADDR_MASK;
    if (phys == 0 || phys >= pmm_total_bytes()) {
        return false;
    }
    if (wenkernel::arch::pagetable_is_table_page(phys)) {
        return false;
    }
    if (wenkernel_pagecache_owns(phys) != 0) {
        /* 页缓存页：物理页由 pagecache 持有（自身 1 引用），换出会让缓存
         * 指向已回收页；缓存的收缩由 pagecache_shrink 自己按 LRU 做。 */
        return false;
    }
    if (pgref_count(phys) > 1) {
        /* 仍被多于一个页表别名引用（RMAP 可见的共享页）：同 COW 的理由跳过。 */
        return false;
    }
    if (wenkernel_drm_mapped_page(va) != 0) {
        return false;
    }
    return true;
}

/* 换出一页：清脏位 → 写盘 → 复核 PTE → 改 swap 项 → 释放物理页。
 *
 * 旧实现直接写盘，写盘期间（blk_write 会睡眠等中断）同一 mm 的另一个
 * 线程仍可写该页，最后那次写会随物理页回收而丢失。现在先把 PTE 的
 * DIRTY 清掉并 invlpg：换出期间的任何写都会由硬件重新置 DIRTY，写盘
 * 结束后复核 PTE；只要有任何变化就放弃本次换出（页仍映射、数据完好）。
 * 最后的 PTE 替换仍在 cli 窗口内完成，窗口从「整次磁盘 I/O」缩到几条
 * 指令。 */
bool swap_out(uint64_t root, uint64_t va, uint64_t pte) {
    const uint64_t phys = pte & PTE_ADDR_MASK;
    const long slot = slot_alloc();
    if (slot < 0) {
        return false; /* swap 满：淘汰预算耗尽，属正常态 */
    }
    const uint64_t clean = pte & ~PTE_DIRTY;
    if (!wenkernel::arch::pagetable_write_pte_in(root, va, clean)) {
        slot_free(static_cast<unsigned>(slot));
        return false;
    }
    if (blk::blk_write(s_blk, slot_off(static_cast<uint64_t>(slot)),
                       reinterpret_cast<const void*>(wenkernel::arch::direct_map(phys)),
                       4096) != 4096) {
        /* 写盘失败：恢复原 PTE（含 DIRTY），避免把脏页误标成干净。 */
        (void)wenkernel::arch::pagetable_write_pte_in(root, va, pte);
        slot_free(static_cast<unsigned>(slot));
        return false;
    }
    if (wenkernel::arch::pagetable_read_pte_in(root, va) != clean) {
        /* 写盘期间页被写过/改过映射：本次换出作废，页保持原样。 */
        slot_free(static_cast<unsigned>(slot));
        return false;
    }
    const uint64_t swapped =
        (static_cast<uint64_t>(slot) << 12) | PTE_SWAPPED |
        (pte & (PTE_WRITE | PTE_USER | PTE_NX));
    unsigned long long iflags = 0;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(iflags):: "memory");
    const bool ok =
        wenkernel::arch::pagetable_read_pte_in(root, va) == clean &&
        wenkernel::arch::pagetable_write_pte_in(root, va, swapped);
    if (ok) {
        pgref_release(phys, "sw:evict");
    }
    if ((iflags & 0x200ULL) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
    if (!ok) {
        slot_free(static_cast<unsigned>(slot));
    }
    return ok;
}

/* ---- 两段时钟回调 ---- */

struct ScanCtx {
    uint64_t root;
    int budget;
    int evicted;
};

bool clear_access_cb(void* /*ctx*/, uint64_t va, uint64_t* pte) {
    if (evictable(*pte, va) && (*pte & PTE_ACCESSED)) {
        *pte &= ~PTE_ACCESSED;
    }
    return true;
}

bool evict_cb(void* ctx, uint64_t va, uint64_t* pte) {
    ScanCtx* c = static_cast<ScanCtx*>(ctx);
    if (c->evicted >= c->budget) {
        return false; /* 预算用尽，提前终止遍历 */
    }
    if (evictable(*pte, va) && !(*pte & PTE_ACCESSED)) {
        if (swap_out(c->root, va, *pte)) {
            c->evicted++;
        }
    }
    return true;
}

void scan_root_clear(unsigned long long root, void* /*ctx*/) {
    if (root == 0) {
        return;
    }
    wenkernel::arch::pagetable_walk_user_in(static_cast<uint64_t>(root), nullptr,
                                        clear_access_cb);
}

int scan_root_evict(uint64_t root, int budget) {
    if (root == 0 || budget <= 0) {
        return 0;
    }
    ScanCtx c = {root, budget, 0};
    wenkernel::arch::pagetable_walk_user_in(root, &c, evict_cb);
    return c.evicted;
}

struct EvictBudget {
    int remaining;
};

void evict_root_fn(unsigned long long root, void* ctx) {
    EvictBudget* b = static_cast<EvictBudget*>(ctx);
    if (b->remaining <= 0) {
        return;
    }
    const int chunk = (b->remaining > 64) ? 64 : b->remaining;
    b->remaining -= scan_root_evict(static_cast<uint64_t>(root), chunk);
}

} // namespace

bool swap_page_in_root(uint64_t root, uint64_t va) {
    if (!s_active) {
        return false;
    }
    const uint64_t pte = wenkernel::arch::pagetable_read_pte_in(root, va);
    if (!(pte & PTE_SWAPPED)) {
        return false;
    }
    const uint64_t slot = (pte >> 12) & 0xFFFFFFFFFULL;
    if (slot >= s_slots || !bit_test(static_cast<unsigned>(slot))) {
        return false; /* 头部区/未分配 slot：损坏项，不换回 */
    }
    uint64_t phys = pmm_alloc_pages_tag(0, "sw:page-in");
    if (phys == 0) {
        /* 换回自身也要一页：换出几页凑内存（reclaim 内部有重入护栏）。 */
        swap_reclaim(16);
        phys = pmm_alloc_pages_tag(0, "sw:page-in");
        if (phys == 0) {
            return false; /* OOM：#PF 路径按 SIGSEGV 处理 */
        }
    }
    if (blk::blk_read(s_blk, slot_off(slot),
                      reinterpret_cast<void*>(wenkernel::arch::direct_map(phys)),
                      4096) != 4096) {
        pmm_release_pages_tag(phys, 0, "sw:page-in-undo");
        return false;
    }
    const uint64_t flags = pte & (PTE_WRITE | PTE_USER | PTE_NX);
    if (!wenkernel::arch::pagetable_map_in(root, va, phys, flags)) {
        pmm_release_pages_tag(phys, 0, "sw:page-in-undo");
        return false;
    }
    slot_free(static_cast<unsigned>(slot));
    return true;
}

bool swap_init(unsigned blk_index) {
    s_active = false;
    s_blk = blk_index;
    s_slots = 0;

    const uint64_t cap = blk::blk_capacity_bytes(blk_index);
    if (cap < 2 * 4096) {
        serial_write_str("[swap] device too small (");
        serial_write_dec(cap);
        serial_puts_line(" bytes) -> FAIL");
        return false;
    }
    uint64_t avail = (cap - 4096) / 4096;
    if (avail > kSwapMaxSlots) {
        avail = kSwapMaxSlots;
    }

    unsigned char hdr[512];
    if (blk::blk_read(blk_index, 0, hdr, sizeof(hdr)) != static_cast<long>(sizeof(hdr))) {
        serial_puts_line("[swap] header read -> FAIL");
        return false;
    }

    uint64_t nslots = 0;
    bool formatted = false;
    if (rd64le(hdr) == kSwapMagic) {
        nslots = rd64le(hdr + 8);
        if (nslots == 0 || nslots > avail) {
            nslots = 0; /* 头部 slot 数超界：视为损坏，重新格式化 */
        }
    }
    if (nslots == 0) {
        for (unsigned i = 0; i < sizeof(hdr); i++) {
            hdr[i] = 0;
        }
        wr64le(hdr, kSwapMagic);
        wr64le(hdr + 8, avail);
        if (blk::blk_write(blk_index, 0, hdr, sizeof(hdr)) !=
            static_cast<long>(sizeof(hdr))) {
            serial_puts_line("[swap] header write (format) -> FAIL");
            return false;
        }
        nslots = avail;
        formatted = true;
    }

    s_slots = nslots;
    for (unsigned i = 0; i < kSwapMaxSlots / 8; i++) {
        s_slot_map[i] = 0;
    }
    s_active = true;

    serial_write_str("[swap] enabled on blk slot ");
    serial_write_dec(static_cast<unsigned long long>(blk_index));
    serial_write_str(": ");
    serial_write_dec(nslots);
    serial_write_str(" slots (");
    serial_write_dec(nslots / 256);
    serial_puts_line(" MiB)");
    if (formatted) {
        serial_puts_line("[swap] header absent; formatted on first mount");
    }
    return true;
}

bool swap_active() {
    return s_active;
}

int swap_reclaim(int max_pages) {
    if (!s_active || max_pages <= 0 || s_in_reclaim) {
        return 0;
    }
    s_in_reclaim = true;

    /* pass 1：清访问位（全部进程根页表 + idle 根的 bootstrap 用户页）。 */
    wenkernel::sched::task_mm_foreach(scan_root_clear, nullptr);
    scan_root_clear(wenkernel::sched::sched_idle_root(), nullptr);

    /* pass 2：换出 A==0 的页，按预算截断。 */
    EvictBudget b = {max_pages};
    wenkernel::sched::task_mm_foreach(evict_root_fn, &b);
    if (b.remaining > 0) {
        b.remaining -= scan_root_evict(wenkernel::sched::sched_idle_root(), b.remaining);
    }

    s_in_reclaim = false;
    return max_pages - b.remaining;
}

bool swap_try_page_in(uint64_t va) {
    return swap_page_in_root(0, va);
}

bool swap_low_memory() {
    if (!s_active) {
        return false;
    }
    const uint64_t total = pmm_total_bytes();
    return total != 0 && pmm_free_bytes() * 20 < total; /* 空闲 < 5% */
}

/* ---- M11.8：后台回收线程 + swapon/swapoff ---- */

namespace {

constexpr int kErrIo = 5;
constexpr int kErrBusy = 16;
constexpr int kErrNoDev = 19;
constexpr int kErrInval = 22;
/* kswapd 唤醒周期（毫秒）与水位数（空闲 < 5%）下的单次回收上限。
 * 每页一次停等 4 KiB 块 IO，单轮上限刻意压低，避免长时间占用 CPU。 */
constexpr unsigned long long kKswapdPeriodMs = 200;
constexpr int kKswapdBatch = 64;

bool s_kswapd_started = false;
/* 当前启用的 swap 设备名（BlockDevice::name），swapoff 校验用。 */
char s_active_dev[24] = {0};

/* 名字匹配：允许 "/dev/vda" 与裸 "vda"。 */
bool dev_name_matches(const char* want, const char* have) {
    if (want[0] == '/' && want[1] == 'd' && want[2] == 'e' && want[3] == 'v' &&
        want[4] == '/') {
        want += 5;
    }
    unsigned i = 0;
    while (want[i] != 0 && have[i] != 0) {
        if (want[i] != have[i]) {
            return false;
        }
        i++;
    }
    return want[i] == 0 && have[i] == 0;
}

/* 把所有 swap 项换回内存的遍历回调。pagetable_walk_user_in 允许原位改
 * PTE（回写 + invlpg），swap_page_in_root 走 pagetable_map_in 落新页。 */
struct SwapInCtx {
    uint64_t root;
    int failed;
    int pages;
};

bool swapin_cb(void* ctx, uint64_t va, uint64_t* pte) {
    SwapInCtx* c = static_cast<SwapInCtx*>(ctx);
    if ((*pte & PTE_SWAPPED) == 0) {
        return true;
    }
    if (swap_page_in_root(c->root, va)) {
        c->pages++;
    } else {
        c->failed++;
    }
    return true;
}

void swapin_root_fn(unsigned long long root, void* ctx) {
    int* failed = static_cast<int*>(ctx);
    if (root == 0) {
        return;
    }
    SwapInCtx c = {static_cast<uint64_t>(root), 0, 0};
    wenkernel::arch::pagetable_walk_user_in(static_cast<uint64_t>(root), &c, swapin_cb);
    *failed += c.failed;
}

/* kswapd：水位以下批量换出，然后 hlt 睡眠到下一个周期。任务上下文，
 * 允许停等块 IO（中断/tick 上下文绝对不做）。 */
void kswapd_entry(void* /*arg*/) {
    const unsigned long long hz = wenkernel::time::timer_frequency();
    unsigned long long period = (hz * kKswapdPeriodMs) / 1000;
    if (period == 0) {
        period = 1;
    }
    unsigned long long next = wenkernel::time::timer_ticks() + period;
    unsigned long long total_evicted = 0;
    for (;;) {
        if (s_active && swap_low_memory()) {
            const int n = swap_reclaim(kKswapdBatch);
            if (n > 0) {
                total_evicted += static_cast<unsigned long long>(n);
                serial_write_str("[swap] kswapd evicted ");
                serial_write_dec(static_cast<unsigned long long>(n));
                serial_write_str(" pages (free ");
                serial_write_dec(pmm_free_bytes() / 1024);
                serial_puts_line(" KiB)");
            }
        }
        /* 同 kflushd：hlt 忙等会让 kswapd 长驻 Ready，把 BSP 的 idle
         * （kmain 启动上下文）永久饿死，必须用定时睡眠。 */
        const unsigned long long now2 = wenkernel::time::timer_ticks();
        if (now2 < next) {
            wenkernel::sched::task_sleep_ticks(next - now2);
        }
        next += period;
        if (next <= wenkernel::time::timer_ticks()) {
            next = wenkernel::time::timer_ticks() + period;
        }
    }
}

} // namespace

bool swap_start_background() {
    if (s_kswapd_started) {
        return true;
    }
    if (wenkernel::sched::task_create_kernel(kswapd_entry, nullptr, "kswapd", 0) == nullptr) {
        serial_puts_line("[swap] kswapd spawn -> FAIL");
        return false;
    }
    s_kswapd_started = true;
    serial_puts_line("[swap] kswapd started");
    return true;
}

int swap_enable(const char* dev_name) {
    if (s_active) {
        return -kErrBusy;
    }
    if (dev_name == nullptr || dev_name[0] == 0) {
        return -kErrInval;
    }
    const unsigned n = blk::blk_count();
    int slot = -1;
    for (unsigned i = 0; i < n; i++) {
        const blk::BlockDevice* dev = blk::blk_at(i);
        if (dev == nullptr || !dev->used) {
            continue;
        }
        if (dev_name_matches(dev_name, dev->name)) {
            slot = static_cast<int>(i);
            break;
        }
    }
    if (slot < 0) {
        serial_write_str("[swap] swapon: no block device named ");
        serial_puts_line(dev_name);
        return -kErrNoDev;
    }
    if (!swap_init(static_cast<unsigned>(slot))) {
        return -kErrIo;
    }
    /* 记下设备名供 swapoff 校验（dev_name_matches 也接受 /dev/ 前缀）。 */
    const blk::BlockDevice* dev = blk::blk_at(static_cast<unsigned>(slot));
    for (unsigned i = 0; i < sizeof(s_active_dev); i++) {
        s_active_dev[i] = 0;
    }
    if (dev != nullptr) {
        for (unsigned i = 0; i < sizeof(s_active_dev) - 1 && dev->name[i] != 0; i++) {
            s_active_dev[i] = dev->name[i];
        }
    }
    swap_start_background();
    return 0;
}

int swap_disable() {
    if (!s_active) {
        return -kErrInval;
    }
    /* 关掉换出侧（swap_reclaim 在护栏内直接返回），再全量换回。这样扫描
     * 结束后不可能再出现新的 swap 项。 */
    s_in_reclaim = true;
    int failed = 0;
    wenkernel::sched::task_mm_foreach(swapin_root_fn, &failed);
    {
        SwapInCtx c = {static_cast<uint64_t>(wenkernel::sched::sched_idle_root()), 0, 0};
        if (c.root != 0) {
            wenkernel::arch::pagetable_walk_user_in(c.root, &c, swapin_cb);
            failed += c.failed;
        }
    }
    s_in_reclaim = false;
    if (failed != 0) {
        serial_write_str("[swap] swapoff: ");
        serial_write_dec(static_cast<unsigned long long>(failed));
        serial_puts_line(" page(s) could not be swapped in -> keeping swap active");
        return -kErrIo;
    }
    s_active = false;
    s_slots = 0;
    for (unsigned i = 0; i < kSwapMaxSlots / 8; i++) {
        s_slot_map[i] = 0;
    }
    for (unsigned i = 0; i < sizeof(s_active_dev); i++) {
        s_active_dev[i] = 0;
    }
    serial_puts_line("[swap] disabled");
    return 0;
}

/* ---- pagetable.cpp 钩子（C 链接；驻 mm 域内以便直调匿名空间函数） ---- */

extern "C" int wenkernel_swap_fork_page(unsigned long long root, unsigned long long va) {
    if (!wenkernel::mm::swap_active()) {
        return 1; /* 无 swap：caller 的 present 检查自然分流 */
    }
    const uint64_t pte = wenkernel::arch::pagetable_read_pte_in(root, va);
    if (!(pte & wenkernel::arch::PTE_SWAPPED)) {
        return 1; /* 本来不是 swap 项（caller 重读后正常拷贝） */
    }
    return wenkernel::mm::swap_page_in_root(root, va) ? 1 : 0;
}

extern "C" void wenkernel_swap_release_entry(unsigned long long pte) {
    slot_free_pte(static_cast<uint64_t>(pte));
}

/* ---- M11.8：Rust syscall 侧桥（swapon/swapoff/查询） ---- */

extern "C" int wenkernel_swap_on(const char* dev_name) {
    return swap_enable(dev_name);
}

extern "C" int wenkernel_swap_off(const char* dev_name) {
    /* 允许 NULL 表示"关掉当前设备"；给了名字就必须与活动设备一致。 */
    if (dev_name != nullptr && dev_name[0] != 0 && !dev_name_matches(dev_name, s_active_dev)) {
        return -kErrInval;
    }
    return swap_disable();
}

extern "C" int wenkernel_swap_active() {
    return s_active ? 1 : 0;
}

} // namespace wenkernel::mm

