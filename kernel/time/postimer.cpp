/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15 第六批：POSIX per-process 定时器（timer_create 族）。
 *
 * 结构与 kernel/ipc/sysvipc.cpp 的全局表风格一致：固定槽位 + cli/sti 保护的
 * 全局锁，不自旋等待（不可能有长临界区）。到期判定由 posix_timer_tick() 在
 * 系统滴答里推进，投递走 wenkernel_signal_kill（与 itimer 的 SIGALRM 同一条路）。 */

#include "config/build.h"
#include "kernel/time/postimer.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/sched/task.h"
#include "kernel/sched/signal.h"
#include "kernel/time/timer.h"

/* RTC 启动时刻（epoch 秒），由 rust/wenkernel-sys/src/time.rs 提供，
 * 与 vfs.cpp 里 timerfd 用的是同一个来源。 */
extern "C" long long wenkernel_rtc_boot_epoch(void);

namespace wenkernel::time {
namespace {

/* 纳秒换算与 timerfd 侧保持一致（vfs.cpp 的 NS_PER_SEC）。 */
constexpr unsigned long long kNsPerSec = 1000000000ULL;
/* 一次 tick 里最多补发多少轮；防止长时间关中断后假设定值把 CPU 卡死在循环里。 */
constexpr unsigned long long kMaxCatchUp = 1024;

constexpr long long kClockRealtime = 0;
constexpr long long kClockMonotonic = 1;

constexpr long long kSigevSignal = 0;
constexpr long long kSigevNone = 1;

constexpr long long kTimerAbstime = 1;

struct PosixTimer {
    bool used;
    /* id = (gen << 8) | (slot + 1)，gen 每次分配自增，用来识别过期的 id。 */
    unsigned long long gen;
    unsigned long long owner; /* 线程组 leader 的 pid */
    long long clockid;
    long long notify;
    long long signo;
    bool armed;
    unsigned long long next_ns;
    unsigned long long interval_ns;
    unsigned long long overrun;
};

PosixTimer g_timers[kMaxPosixTimers];
unsigned long long g_gen = 1;

inline unsigned long long irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

struct IrqGuard {
    unsigned long long flags;
    IrqGuard() : flags(irq_save()) {}
    ~IrqGuard() { irq_restore(flags); }
};

unsigned long long monotonic_ns() {
    const unsigned long long freq = timer_frequency();
    if (freq == 0) {
        return 0;
    }
    return timer_ticks() * kNsPerSec / freq;
}

unsigned long long clock_now_ns(long long clockid) {
    const unsigned long long up = monotonic_ns();
    if (clockid == kClockRealtime) {
        const long long epoch = wenkernel_rtc_boot_epoch();
        if (epoch <= 0) {
            return up;
        }
        return (unsigned long long)epoch * kNsPerSec + up;
    }
    return up;
}

/* 由 id 反查槽位：低 8 位是 slot+1，高位必须与槽位当前的 gen 相符。 */
PosixTimer* timer_by_id(long long id, int* out_slot) {
    if (id <= 0) {
        return nullptr;
    }
    const unsigned long long raw = (unsigned long long)id;
    const long long slot = (long long)(raw & 0xFFULL) - 1;
    if (slot < 0 || slot >= kMaxPosixTimers) {
        return nullptr;
    }
    PosixTimer* t = &g_timers[slot];
    if (!t->used) {
        return nullptr;
    }
    if ((raw >> 8) != t->gen) {
        return nullptr;
    }
    if (out_slot != nullptr) {
        *out_slot = (int)slot;
    }
    return t;
}

bool entry_owned(const PosixTimer* t) {
    /* pid 0 = 当前 CPU 的 idle（BSP 上就是 kmain 启动上下文）。它按设计不进任务池
     * （sched.cpp:164 的 init_idle_task 注释），所以 task_find_tgid(0) 恒为 nullptr；
     * 若照字面判「属主已消失」，启动链自测建的定时器会在第一个 tick 里被直接丢弃，
     * 之后 gettime 一律 -EINVAL（[ptimer] 自测的失败点）。idle 与内核同寿，恒有效。 */
    if (t->owner == 0) {
        return true;
    }
    return sched::task_find_tgid(t->owner) != nullptr;
}

/* 到期处理：推进下一次到期时刻并投递信号（或只记溢出）。
 * 返回 true 表示投递了信号（调用方据此重调度）。 */
bool fire(PosixTimer* t, unsigned long long now) {
    if (t->interval_ns == 0) {
        t->armed = false;
        t->next_ns = 0;
    } else {
        unsigned long long n = 1;
        if (now > t->next_ns) {
            n += (now - t->next_ns) / t->interval_ns;
        }
        if (n > kMaxCatchUp) {
            n = kMaxCatchUp;
        }
        t->next_ns += n * t->interval_ns;
        if (t->next_ns <= now) {
            /* 乘爆或间隔过小：从当前时刻重新起算，避免忙等。 */
            t->next_ns = now + t->interval_ns;
        }
    }
    if (t->notify == kSigevNone) {
        t->overrun = 0;
        return false;
    }
    sched::Task* leader = sched::task_find_tgid(t->owner);
    if (leader == nullptr) {
        return false;
    }
    if (t->signo <= 0 || t->signo > 64) {
        return false;
    }
    const unsigned long long bit = 1ULL << (unsigned long long)(t->signo - 1);
    if ((leader->sig_pending & bit) != 0) {
        /* 上一次的信号还没被取走，这一次只算溢出。 */
        t->overrun++;
        return false;
    }
    t->overrun = 0;
    /* si_code = SI_TIMER(-2)，来源 pid 记 0（Linux 对内核定时器也是这样）。 */
    if (wenkernel::sched::wenkernel_signal_kill((long long)t->owner, t->signo) < 0) {
        return false;
    }
    return true;
}

} // namespace

bool posix_timer_tick() {
    const unsigned long long now_mono = monotonic_ns();
    bool woke = false;
    IrqGuard guard;
    for (int i = 0; i < kMaxPosixTimers; i++) {
        PosixTimer* t = &g_timers[i];
        if (!t->used || !t->armed) {
            continue;
        }
        if (!entry_owned(t)) {
            /* 属主已经消失（正常情况下 task_exit 会清掉，这里是兜底）。 */
            t->used = false;
            t->armed = false;
            continue;
        }
        const unsigned long long now = clock_now_ns(t->clockid);
        if (now < t->next_ns) {
            continue;
        }
        if (fire(t, now)) {
            woke = true;
        }
    }
    return woke;
}

} // namespace wenkernel::time

extern "C" long long wenkernel_ptimer_create(long long clockid, long long notify,
                                         long long signo, long long* out_id) {
    using namespace wenkernel::time;
    if (out_id == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (clockid != kClockRealtime && clockid != kClockMonotonic) {
        return -WENKERNEL_EINVAL;
    }
    if (notify != kSigevSignal && notify != kSigevNone) {
        return -WENKERNEL_EINVAL;
    }
    if (notify == kSigevSignal && (signo <= 0 || signo > 64)) {
        return -WENKERNEL_EINVAL;
    }
    wenkernel::sched::Task* self = wenkernel::sched::current();
    if (self == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    for (int i = 0; i < kMaxPosixTimers; i++) {
        if (g_timers[i].used) {
            continue;
        }
        PosixTimer* t = &g_timers[i];
        t->used = true;
        /* id 的位布局是 (gen << 8) | (slot + 1)，而内核 ABI 的 timer_t 是
         * int，所以 gen 必须留在 23 位以内，否则 id 会变成负数。 */
        if (g_gen > 0x7FFFFFULL) {
            g_gen = 1;
        }
        t->gen = g_gen++;
        const wenkernel::sched::Task* leader = self->is_thread ? self->tg_leader : self;
        t->owner = leader != nullptr ? leader->pid : self->pid;
        t->clockid = clockid;
        t->notify = notify;
        t->signo = notify == kSigevSignal ? signo : 0;
        t->armed = false;
        t->next_ns = 0;
        t->interval_ns = 0;
        t->overrun = 0;
        *out_id = (long long)((t->gen << 8) | (unsigned long long)(i + 1));
        return 0;
    }
    return -WENKERNEL_EAGAIN;
}

extern "C" long long wenkernel_ptimer_settime(long long id, long long flags,
                                          unsigned long long value_ns,
                                          unsigned long long interval_ns,
                                          unsigned long long* out_value_ns,
                                          unsigned long long* out_interval_ns) {
    using namespace wenkernel::time;
    if ((flags & ~kTimerAbstime) != 0) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    PosixTimer* t = timer_by_id(id, nullptr);
    if (t == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned long long now = clock_now_ns(t->clockid);
    if (out_value_ns != nullptr) {
        *out_value_ns = (t->armed && t->next_ns > now) ? (t->next_ns - now) : 0;
    }
    if (out_interval_ns != nullptr) {
        *out_interval_ns = t->interval_ns;
    }
    t->overrun = 0;
    t->interval_ns = interval_ns;
    if (value_ns == 0) {
        t->armed = false;
        t->next_ns = 0;
        return 0;
    }
    t->armed = true;
    if ((flags & kTimerAbstime) != 0) {
        t->next_ns = value_ns;
    } else {
        t->next_ns = now + value_ns;
        if (t->next_ns < now) {
            t->next_ns = ~0ULL; /* 溢出：等价于「永不」，避免立刻触发 */
        }
    }
    return 0;
}

extern "C" long long wenkernel_ptimer_gettime(long long id,
                                          unsigned long long* value_ns,
                                          unsigned long long* interval_ns) {
    using namespace wenkernel::time;
    IrqGuard guard;
    PosixTimer* t = timer_by_id(id, nullptr);
    if (t == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned long long now = clock_now_ns(t->clockid);
    if (value_ns != nullptr) {
        *value_ns = (t->armed && t->next_ns > now) ? (t->next_ns - now) : 0;
    }
    if (interval_ns != nullptr) {
        *interval_ns = t->interval_ns;
    }
    return 0;
}

extern "C" long long wenkernel_ptimer_getoverrun(long long id,
                                             long long* out_overrun) {
    using namespace wenkernel::time;
    if (out_overrun == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    PosixTimer* t = timer_by_id(id, nullptr);
    if (t == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    *out_overrun = (long long)t->overrun;
    return 0;
}

extern "C" long long wenkernel_ptimer_delete(long long id) {
    using namespace wenkernel::time;
    IrqGuard guard;
    PosixTimer* t = timer_by_id(id, nullptr);
    if (t == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    t->used = false;
    t->armed = false;
    return 0;
}

extern "C" void wenkernel_ptimer_task_exit(long long tgid) {
    using namespace wenkernel::time;
    IrqGuard guard;
    for (int i = 0; i < kMaxPosixTimers; i++) {
        PosixTimer* t = &g_timers[i];
        if (t->used && t->owner == (unsigned long long)tgid) {
            t->used = false;
            t->armed = false;
        }
    }
}

namespace wenkernel::time {
namespace {

/* 自测诊断（M16 补丁三）：每个断言带步号，失败时打印步号与观测值。
 * 之前这里只有一个 PASS/FAIL，无法分辨是「一次性到期没解除武装」还是
 * 「间隔重武装失败」——2026-11-21 那次 FAIL 因此无从定位。
 * 返回值：0 = 通过，>0 = 失败步号。 */
#if WENKERNEL_SELFTEST
int selftest_arm_and_fire() {
    long long id = 0;
    if (wenkernel_ptimer_create(kClockMonotonic, kSigevNone, 0, &id) != 0 ||
        id <= 0) {
        KERR("ptimer", "selftest: create -> id=%lld", id);
        return 1;
    }
    /* SIGEV_NONE：只记到期，不投递信号。先用 5 s 初值验证「武装后可读」：
     * tick=10ms（100 Hz），旧的 1ms 可能在 settime 的 sti 与紧随其后的
     * gettime 之间就被 tick 消费，gettime 读到 0 被误判为「未武装」；
     * 5 s 不可能在一个 tick 内到期。 */
    if (wenkernel_ptimer_settime(id, 0, 5000000000ULL, 0, nullptr, nullptr) != 0) {
        wenkernel_ptimer_delete(id);
        return 2;
    }
    unsigned long long value = 1;
    unsigned long long interval = 1;
    if (wenkernel_ptimer_gettime(id, &value, &interval) != 0 || value == 0) {
        KERR("ptimer", "selftest: arm readback value=%llu interval=%llu",
             value, interval);
        wenkernel_ptimer_delete(id);
        return 3;
    }
    /* 再改成 50 ms，真正验证一次性到期（最多 5 个 tick）。 */
    if (wenkernel_ptimer_settime(id, 0, 50000000ULL, 0, nullptr, nullptr) != 0) {
        wenkernel_ptimer_delete(id);
        return 2;
    }
    /* 自测等待：必须让 timer interrupt 能跑，显式 sti;hlt 让出 CPU。
     * 500 ms 足够覆盖 50 ms 的初值（100 Hz 下最多 5 个 tick）。 */
    const unsigned long long start = monotonic_ns();
    bool fired = false;
    for (unsigned iter = 0; iter < 200000; ++iter) {
        unsigned long long now = monotonic_ns();
        if (now - start >= 500000000ULL) {
            break;
        }
        if (posix_timer_tick()) {
            fired = true;
        }
        unsigned long long left = 1;
        if (wenkernel_ptimer_gettime(id, &left, nullptr) == 0 && left == 0) {
            fired = true;
            break;
        }
        __asm__ volatile("sti; hlt" ::: "memory");
    }
    unsigned long long left = 1;
    const long long gt = wenkernel_ptimer_gettime(id, &left, nullptr);
    if (gt != 0 || left != 0) {
        KERR("ptimer",
             "selftest: one-shot not disarmed gettime=%lld left=%llu fired=%d now_ns=%llu hz=%llu",
             gt, left, (int)fired, monotonic_ns(),
             (unsigned long long)timer_frequency());
        wenkernel_ptimer_delete(id);
        return 4;
    }
    long long overrun = -1;
    if (wenkernel_ptimer_getoverrun(id, &overrun) != 0 || overrun != 0) {
        KERR("ptimer", "selftest: overrun=%lld", overrun);
        wenkernel_ptimer_delete(id);
        return 5;
    }
    if (wenkernel_ptimer_delete(id) != 0) {
        return 6;
    }
    /* 删除后旧 id 必须失效。 */
    if (wenkernel_ptimer_gettime(id, &left, nullptr) >= 0) {
        KERR("ptimer", "selftest: deleted id still readable left=%llu", left);
        return 7;
    }
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
int selftest_interval() { /* 0 = 通过，10.. = 失败步号 */
    long long id = 0;
    if (wenkernel_ptimer_create(kClockMonotonic, kSigevNone, 0, &id) != 0) {
        return 10;
    }
    if (wenkernel_ptimer_settime(id, 0, 1000000ULL, 5000000ULL, nullptr, nullptr) !=
        0) {
        wenkernel_ptimer_delete(id);
        return 11;
    }
    unsigned long long interval = 0;
    if (wenkernel_ptimer_gettime(id, nullptr, &interval) != 0 ||
        interval != 5000000ULL) {
        KERR("ptimer", "selftest: interval readback=%llu", interval);
        wenkernel_ptimer_delete(id);
        return 12;
    }
    /* 重新武装时返回旧间隔，并要求 value 归零后解除武装。 */
    unsigned long long old_value = 1;
    unsigned long long old_interval = 0;
    if (wenkernel_ptimer_settime(id, 0, 0, 0, &old_value, &old_interval) != 0 ||
        old_interval != 5000000ULL) {
        KERR("ptimer", "selftest: disarm old_value=%llu old_interval=%llu",
             old_value, old_interval);
        wenkernel_ptimer_delete(id);
        return 13;
    }
    unsigned long long left = 1;
    if (wenkernel_ptimer_gettime(id, &left, nullptr) != 0 || left != 0) {
        KERR("ptimer", "selftest: after disarm left=%llu", left);
        wenkernel_ptimer_delete(id);
        return 14;
    }
    if (wenkernel_ptimer_delete(id) != 0) {
        return 15;
    }
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

#if WENKERNEL_SELFTEST
int selftest_rejects() { /* 0 = 通过，20.. = 失败步号 */
    long long id = 0;
    if (wenkernel_ptimer_create(2 /* CLOCK_PROCESS_CPUTIME_ID */, kSigevNone, 0,
                            &id) >= 0) {
        return 20;
    }
    if (wenkernel_ptimer_create(kClockMonotonic, 2 /* SIGEV_THREAD */, 10, &id) >=
        0) {
        return 21;
    }
    if (wenkernel_ptimer_create(kClockMonotonic, kSigevSignal, 0, &id) >= 0) {
        return 22; /* 信号号非法 */
    }
    if (wenkernel_ptimer_create(kClockMonotonic, kSigevNone, 0, &id) != 0) {
        return 23;
    }
    if (wenkernel_ptimer_settime(id, 2, 1000, 0, nullptr, nullptr) >= 0) {
        wenkernel_ptimer_delete(id);
        return 24;
    }
    if (wenkernel_ptimer_delete(id) != 0) {
        return 25;
    }
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

#if WENKERNEL_SELFTEST
bool posix_timer_selftest() {
    int step = selftest_rejects();
    if (step != 0) {
        KERR("ptimer", "selftest failed at step %d (rejects)", step);
        return false;
    }
    step = selftest_arm_and_fire();
    if (step != 0) {
        KERR("ptimer", "selftest failed at step %d (arm_and_fire)", step);
        return false;
    }
    step = selftest_interval();
    if (step != 0) {
        KERR("ptimer", "selftest failed at step %d (interval)", step);
        return false;
    }
    return true;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::time


