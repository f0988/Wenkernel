/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * 时间/调度桥（M29 阶段 B）：msleep / usleep_range / schedule / cond_resched。
 *
 * 语义取舍（docs/modules.md 同记）：
 *  - msleep/usleep_range 用「按滴答取整的睡眠」实现，粒度是定时器 tick
 *    （QEMU 默认 100Hz，也就是最少 10ms），不会像 Linux 那样做高精度
 *    定时；对模块初始化阶段的延时足够，对驱动时序请用 timer_list。
 *  - schedule() 直接落到内核调度器；它保证返回时中断已开。
 */

#include "kernel/linux/linux_internal.h"

/* 这里是全局作用域（extern "C"），调度器在 wenkernel::sched 命名空间里，
 * 不能像 linux_internal.h 里的 inline 那样直接写 sched::。 */
extern "C" void schedule(void) {
    wenkernel::sched::schedule();
}

extern "C" void cond_resched(void) {
    if (wenkernel::sched::sched_need_resched()) {
        wenkernel::sched::schedule();
    }
}

extern "C" void yield(void) {
    wenkernel::sched::schedule();
}

extern "C" void msleep(unsigned int msecs) {
    using namespace wenkernel::linuxabi;
    sleep_ns(static_cast<unsigned long long>(msecs) * 1000000ull);
}

extern "C" unsigned long msleep_interruptible(unsigned int msecs) {
    using namespace wenkernel::linuxabi;
    const unsigned long long start = now_ns();
    const unsigned long long total =
        static_cast<unsigned long long>(msecs) * 1000000ull;
    while (true) {
        const unsigned long long elapsed = now_ns() - start;
        if (elapsed >= total) {
            return 0;
        }
        if (signal_pending()) {
            const unsigned long long left = total - elapsed;
            return static_cast<unsigned long>(left / 1000000ull);
        }
        sleep_ns(total - elapsed);
    }
}

extern "C" void ssleep(unsigned int seconds) {
    using namespace wenkernel::linuxabi;
    unsigned long long ms = static_cast<unsigned long long>(seconds);
    if (ms > 3600000ull) {
        ms = 3600000ull; /* 上限 1 小时，避免溢出与意外长睡 */
    }
    sleep_ms(ms * 1000ull);
}

extern "C" void usleep_range(unsigned long min, unsigned long max) {
    using namespace wenkernel::linuxabi;
    if (max < min) {
        max = min;
    }
    /* 取区间中点，避免每次都在最短时延上制造 tick 抖动。 */
    const unsigned long long usec =
        static_cast<unsigned long long>(min) +
        (static_cast<unsigned long long>(max - min) / 2ull);
    sleep_ns(usec * 1000ull);
}
