/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/irq/bh.h"

#include <stdint.h>

#include "config/serial.h"

namespace wenkernel::irq {

namespace {

inline uint64_t irq_save_disable() {
    uint64_t flags;
    __asm__ volatile("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

inline void irq_restore(uint64_t flags) {
    __asm__ volatile("push %0; popfq" :: "r"(flags) : "memory");
}

constexpr unsigned kRingCap = 64;

struct BhEntry {
    BhFunc fn;
    void* ctx;
};

BhEntry g_ring[kRingCap];
unsigned g_head;
unsigned g_tail;
bool g_running;
unsigned g_overflow;
unsigned g_run_total;

} /* namespace */

bool bh_init() {
    const uint64_t flags = irq_save_disable();
    g_head = 0;
    g_tail = 0;
    g_running = false;
    g_overflow = 0;
    g_run_total = 0;
    irq_restore(flags);
    return true;
}

bool bh_schedule(BhFunc fn, void* ctx) {
    if (fn == nullptr) {
        return false;
    }
    const uint64_t flags = irq_save_disable();
    if (g_tail - g_head >= kRingCap) {
        ++g_overflow;
        irq_restore(flags);
        return false;
    }
    g_ring[g_tail % kRingCap] = BhEntry{fn, ctx};
    ++g_tail;
    irq_restore(flags);
    return true;
}

unsigned bh_run_pending() {
    if (__atomic_load_n(&g_running, __ATOMIC_RELAXED)) {
        return 0;
    }
    __atomic_store_n(&g_running, true, __ATOMIC_RELAXED);
    unsigned ran = 0;
    for (;;) {
        const uint64_t flags = irq_save_disable();
        if (g_head == g_tail) {
            irq_restore(flags);
            break;
        }
        const BhEntry e = g_ring[g_head % kRingCap];
        ++g_head;
        irq_restore(flags);
        e.fn(e.ctx);
        ++ran;
    }
    __atomic_store_n(&g_running, false, __ATOMIC_RELAXED);
    g_run_total += ran;
    return ran;
}

bool bh_pending() {
    const uint64_t flags = irq_save_disable();
    const bool pending = g_head != g_tail;
    irq_restore(flags);
    return pending;
}

unsigned bh_overflow_count() {
    return g_overflow;
}

unsigned bh_run_total() {
    return g_run_total;
}

namespace {

int g_selftest_counter;
int g_selftest_nested_counter;

#if WENKERNEL_SELFTEST
void selftest_cb(void* ctx) {
    ++g_selftest_counter;
    if (ctx != nullptr) {
        /* 回调内再入队：本次排空循环内会被执行（运行标记只挡
         * 重入 bh_run_pending，不挡排队）。 */
        bh_schedule(selftest_cb, nullptr);
        ++g_selftest_nested_counter;
    }
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
void selftest_counter_cb(void* ctx) {
    ++*static_cast<int*>(ctx);
}
#endif /* WENKERNEL_SELFTEST */

} /* namespace */

#if WENKERNEL_SELFTEST
bool bh_selftest() {
    g_selftest_counter = 0;
    g_selftest_nested_counter = 0;

    if (bh_pending()) {
        return false;
    }
    if (!bh_schedule(selftest_cb, nullptr)) {
        return false;
    }
    if (!bh_pending()) {
        return false;
    }
    if (bh_run_pending() != 1 || g_selftest_counter != 1 ||
        bh_pending()) {
        return false;
    }

    /* 嵌套：回调内入队，同一次排空应执行两跳。 */
    bh_schedule(selftest_cb, reinterpret_cast<void*>(1));
    if (bh_run_pending() != 2 || g_selftest_counter != 3 ||
        g_selftest_nested_counter != 1) {
        return false;
    }

    /* 溢出：灌满 ring（容量 64），第 65 个失败并计 overflow。 */
    int counter = 0;
    const unsigned before_overflow = bh_overflow_count();
    for (unsigned i = 0; i < 70; ++i) {
        (void)bh_schedule(selftest_counter_cb, &counter);
    }
    if (bh_overflow_count() != before_overflow + 6) {
        return false;
    }
    bh_run_pending();
    if (counter != 64) {
        return false;
    }
    return !bh_pending();
}
#endif /* WENKERNEL_SELFTEST */

} /* namespace wenkernel::irq */

