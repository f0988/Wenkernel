/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/irq/irqwait.h"

#include <stdint.h>

#include "kernel/irq/bh.h"
#include "kernel/sched/sched.h"
#include "kernel/time/timer.h"

namespace wenkernel::irq {

namespace {

/* M36：等待设备完成期间禁止调度抢占（见 sched_preempt_disabled 注释）。
 * 调用方可能持有 blkdev io_lock / ext2 日志锁，若在 sti;hlt 窗口被换出，
 * 同 CPU 的另一个任务会在关中断下自旋等这把锁 → 静默死锁。 */
struct PreemptDisableGuard {
    PreemptDisableGuard() { wenkernel::sched::sched_preempt_disable(); }
    ~PreemptDisableGuard() { wenkernel::sched::sched_preempt_enable(); }
};

inline uint64_t irq_save_disable() {
    uint64_t flags;
    __asm__ volatile("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

inline void irq_restore(uint64_t flags) {
    __asm__ volatile("push %0; popfq" :: "r"(flags) : "memory");
}

unsigned long long g_signals;
constexpr unsigned long long kMaxSpins = 50000000;

} /* namespace */

void irqwait_init(IrqWait* w) {
    w->seq = 0;
    w->seen = 0;
}

void irqwait_signal(IrqWait* w) {
    __atomic_fetch_add(&w->seq, 1, __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&g_signals, 1, __ATOMIC_RELAXED);
}

bool irqwait_poll(IrqWait* w) {
    const unsigned long long seq =
        __atomic_load_n(&w->seq, __ATOMIC_ACQUIRE);
    if (seq != w->seen) {
        w->seen = seq;
        return true;
    }
    return false;
}

bool irqwait_wait(IrqWait* w, unsigned long long timeout_ticks) {
    PreemptDisableGuard preempt_guard;
    const unsigned long long t0 = wenkernel::time::timer_ticks();
    unsigned long long spins = 0;
    for (;;) {
        if (irqwait_poll(w)) {
            return true;
        }
        if (timeout_ticks != 0 &&
            wenkernel::time::timer_ticks() - t0 >= timeout_ticks) {
            return false;
        }
        if (++spins >= kMaxSpins) {
            /* 兜底：定时器异常（IF 全程为 0 且设备静默）时不死等。 */
            return false;
        }
        bh_run_pending();

        /* 窄事件窗口：开中断睡眠。syscall 入口整体 cli，所以这里必须
         * 自己开 IF；sti 的生效延迟到 hlt 之后，hlt 必以 IF=1 睡眠。
         * 设备中断或下一次 tick 唤醒后恢复调用方的 RFLAGS。 */
        uint64_t flags;
        __asm__ volatile("pushfq; pop %0" : "=r"(flags) :: "memory");
        __asm__ volatile("sti; hlt" ::: "memory");
        __asm__ volatile("push %0; popfq" :: "r"(flags) : "memory");
    }
}

unsigned long long irqwait_signals() {
    return __atomic_load_n(&g_signals, __ATOMIC_RELAXED);
}

#if WENKERNEL_SELFTEST
bool irqwait_selftest() {
    IrqWait w;
    irqwait_init(&w);
    if (irqwait_poll(&w)) {
        return false;
    }
    const unsigned long long before = irqwait_signals();
    irqwait_signal(&w);
    if (irqwait_signals() != before + 1) {
        return false;
    }
    if (!irqwait_poll(&w) || irqwait_poll(&w)) {
        return false;
    }
    /* 预置 signal 后 wait 立即返回 true（不做真实睡眠依赖）。 */
    irqwait_signal(&w);
    return irqwait_wait(&w, 1);
}
#endif /* WENKERNEL_SELFTEST */

} /* namespace wenkernel::irq */


