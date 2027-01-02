/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/mm/pgref.h"

#include "kernel/mm/pmm.h"
#include "config/serial.h"

/* M17: a split 2 MiB transparent huge page still owns its 4 KiB children as
 * one order-9 allocation, so the last reference to a child must not hand that
 * page to the buddy allocator on its own. */
extern "C" int wenkernel_huge_subpage_release(unsigned long long phys);

/* 物理页引用计数表（M16.1）。
 *
 * 表项是 uint16_t：1M 项 = 2 MiB 常驻 .bss。WenKernel 的 pmm 管理上限本身就是
 * 1M 页（4 GiB），因此这里按 phys>>12 直接定址，不需要哈希。SMP 下页表本身
 * 没有锁（见 docs/refactor_plan.md 的已知风险段），但 inc/dec 是「读-改-写
 * 单字」，用 __atomic 的比较交换保证不丢更新——引用计数漂移会导致提前释放，
 * 那是真正的内存破坏，值得这一层保护。 */

namespace wenkernel::mm {

namespace {

constexpr unsigned kMaxTrackedPages = 1u << 20; /* 与 pmm 的 MAX_PAGES 一致 */
constexpr uint16_t kPinnedCount = 0xFFFF;

uint16_t s_ref[kMaxTrackedPages];
unsigned long long s_overflow = 0;

inline uint16_t* slot_of(uint64_t phys) {
    if ((phys & (WENKERNEL_PAGE_SIZE - 1)) != 0) {
        return nullptr;
    }
    const uint64_t idx = phys >> WENKERNEL_PAGE_SHIFT;
    if (idx >= kMaxTrackedPages) {
        return nullptr;
    }
    if (phys >= pmm_total_bytes()) {
        return nullptr;
    }
    return &s_ref[idx];
}

} // namespace

void pgref_init(void) {
    for (unsigned i = 0; i < kMaxTrackedPages; i++) {
        s_ref[i] = 0;
    }
    s_overflow = 0;
}

uint32_t pgref_count(uint64_t phys) {
    uint16_t* s = slot_of(phys);
    if (s == nullptr) {
        return 1;
    }
    const uint16_t v = __atomic_load_n(s, __ATOMIC_ACQUIRE);
    return v == 0 ? 1u : static_cast<uint32_t>(v);
}

bool pgref_inc(uint64_t phys) {
    uint16_t* s = slot_of(phys);
    if (s == nullptr) {
        return false;
    }
    for (;;) {
        uint16_t expected = __atomic_load_n(s, __ATOMIC_ACQUIRE);
        if (expected >= kPinnedCount) {
            __atomic_add_fetch(&s_overflow, 1, __ATOMIC_RELAXED);
            return false;
        }
        const uint16_t next = expected == 0 ? 2 : static_cast<uint16_t>(expected + 1);
        if (__atomic_compare_exchange_n(s, &expected, next, false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE)) {
            return true;
        }
    }
}

uint32_t pgref_dec(uint64_t phys) {
    uint16_t* s = slot_of(phys);
    if (s == nullptr) {
        return 0;
    }
    for (;;) {
        uint16_t expected = __atomic_load_n(s, __ATOMIC_ACQUIRE);
        if (expected == 0) {
            return 0; /* 从未登记：唯一所有者放弃，调用方负责释放物理页 */
        }
        /* 2 → 0：回到「恰好 1 个所有者」的隐含态，减完**还剩 1 个所有者**
         * （另一个映射者），所以返回值必须是 1 而不是 0。
         *
         * 返回 0 会被 pgref_release 当成「我是最后一个所有者」立刻
         * pmm_release_pages_tag，把别人还映射着的页还给 buddy——页缓存
         * pc:unmap 退映射引用后再 pc:invalid 退缓存引用就是这么打成
         * `[pmm] DOUBLE RELEASE` 的；COW 破共享（us:cow-old）和 fork 子进程
         * 退出重收叶子（pg:free-leaf）也一样会提前释放父进程仍在用的页。
         *
         * 返回值语义：减完后的剩余所有者数，只有 0 表示「一个都不剩」。 */
        const uint16_t next = expected == 2 ? 0 : static_cast<uint16_t>(expected - 1);
        if (__atomic_compare_exchange_n(s, &expected, next, false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE)) {
            return next == 0 ? 1u : static_cast<uint32_t>(next);
        }
    }
}

void pgref_release(uint64_t phys, const char* tag) {
    if (phys == 0) {
        return;
    }
    if (pgref_dec(phys) == 0) {
        /* M17：拆分后的 THP 子页归 2 MiB 块所有，由 huge 记帐决定整块回收时机。 */
        if (wenkernel_huge_subpage_release(phys) != 0) {
            return;
        }
        pmm_release_pages_tag(phys, 0, tag);
    }
}

unsigned long long pgref_shared_pages(void) {
    unsigned long long n = 0;
    const uint64_t pages = pmm_total_bytes() >> WENKERNEL_PAGE_SHIFT;
    for (uint64_t i = 0; i < pages && i < kMaxTrackedPages; i++) {
        const uint16_t v = __atomic_load_n(&s_ref[i], __ATOMIC_RELAXED);
        if (v >= 2) {
            n++;
        }
    }
    return n;
}

unsigned long long pgref_overflow_count(void) {
    return __atomic_load_n(&s_overflow, __ATOMIC_RELAXED);
}

/* 仅供自检：直接写计数槽，验证钉住 / 边界。 */
void pgref_debug_set(uint64_t phys, uint32_t count);

void pgref_debug_set(uint64_t phys, uint32_t count) {
    uint16_t* s = slot_of(phys);
    if (s != nullptr) {
        __atomic_store_n(s, static_cast<uint16_t>(count), __ATOMIC_RELEASE);
    }
}

#if WENKERNEL_SELFTEST
bool pgref_selftest(void) {
    serial_puts_line("[pgref] self-test");

    const uint64_t phys = pmm_alloc_pages_tag(0, "pgref:test");
    if (phys == 0) {
        serial_puts_line("[pgref] self-test -> SKIP (alloc failed)");
        return true;
    }

    bool ok = true;
    if (pgref_count(phys) != 1) {
        serial_puts_line("[pgref] FAIL: fresh page refcount != 1");
        ok = false;
    }
    if (!pgref_inc(phys) || pgref_count(phys) != 2) {
        serial_puts_line("[pgref] FAIL: inc 1 -> 2 broken");
        ok = false;
    }
    if (!pgref_inc(phys) || pgref_count(phys) != 3) {
        serial_puts_line("[pgref] FAIL: inc 2 -> 3 broken");
        ok = false;
    }
    /* dec 的返回值是减完后的所有者数：3 → 2 → 1（2 减完回到隐含态 S==0，
     * 但仍有 1 个所有者，必须返回 1，否则调用方会提前释放物理页）。 */
    if (pgref_dec(phys) != 2 || pgref_dec(phys) != 1) {
        serial_puts_line("[pgref] FAIL: dec 3 -> 2 -> 1 broken");
        ok = false;
    }
    if (pgref_dec(phys) != 0) {
        serial_puts_line("[pgref] FAIL: dec last owner != 0");
        ok = false;
    }

    /* 钉住保护：写满计数再 inc，必须失败且不回绕。 */
    pgref_debug_set(phys, kPinnedCount);
    if (pgref_inc(phys)) {
        serial_puts_line("[pgref] FAIL: pinned page accepted inc");
        ok = false;
    }
    pgref_debug_set(phys, 0);

    pmm_release_pages_tag(phys, 0, "pgref:test-rel");

    if (ok) {
        serial_puts_line("[pgref] self-test -> PASS");
    } else {
        serial_puts_line("[pgref] self-test -> FAIL");
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::mm

extern "C" void wenkernel_page_release(unsigned long long phys, const char* tag) {
    wenkernel::mm::pgref_release(phys, tag != nullptr ? tag : "page:rel");
}

extern "C" unsigned wenkernel_page_refcount(unsigned long long phys) {
    return wenkernel::mm::pgref_count(phys);
}

extern "C" int wenkernel_page_ref_inc(unsigned long long phys) {
    return wenkernel::mm::pgref_inc(phys) ? 1 : 0;
}

extern "C" unsigned long long wenkernel_page_shared_pages(void) {
    return wenkernel::mm::pgref_shared_pages();
}

extern "C" unsigned long long wenkernel_page_ref_overflow(void) {
    return wenkernel::mm::pgref_overflow_count();
}


