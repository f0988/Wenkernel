/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_TIME_POSTIMER_H
#define WENKERNEL_KERNEL_TIME_POSTIMER_H

namespace wenkernel::time {

/* M15 第六批：POSIX per-process 定时器（timer_create 族 222-226）。
 *
 * 与 M10.26 的 ITIMER_REAL 一样，这类定时器没有独立的硬件通道，到期判定
 * 挂在系统滴答上（posix_timer_tick 与 itimer_tick 同处调用）。
 *
 * 设计边界（记入 docs/m10_compat.md）：
 *  - 只认 CLOCK_REALTIME(0) 与 CLOCK_MONOTONIC(1)；CPU 时钟、
 *    CLOCK_TAI/BOOTTIME/ALARM 一族返回 -EINVAL。
 *  - sigev_notify 支持 SIGEV_SIGNAL(0) 与 SIGEV_NONE(1)；SIGEV_THREAD(2)/
 *    SIGEV_THREAD_ID(4) 需要用户态回调线程，本内核不开线程，返 -EINVAL。
 *  - siginfo 里没有 si_value/si_timerid 通路（现有 signal_send 只能带
 *    si_code 与来源 pid），所以 sigev_value 被忽略——这会让 sigwaitinfo
 *    拿到 si_code=SI_TIMER 但 value 为 0。
 *  - timer_getoverrun 只在「信号还挂在 pending 位图里」时累加，
 *    与 Linux「上一次投递以来溢出次数」语义接近但不完全等价。 */

/* 每个进程最多 32 个定时器。 */
constexpr int kMaxPosixTimers = 32;

bool posix_timer_tick();
bool posix_timer_selftest();

} // namespace wenkernel::time

extern "C" {

/* 返回 timer id（正数），失败返回负 errno。 */
long long wenkernel_ptimer_create(long long clockid, long long notify, long long signo,
                              long long* out_id);
/* flags 只认 TIMER_ABSTIME(1)；返回旧值/旧间隔（可为 nullptr）。 */
long long wenkernel_ptimer_settime(long long id, long long flags,
                               unsigned long long value_ns,
                               unsigned long long interval_ns,
                               unsigned long long* out_value_ns,
                               unsigned long long* out_interval_ns);
long long wenkernel_ptimer_gettime(long long id, unsigned long long* value_ns,
                               unsigned long long* interval_ns);
long long wenkernel_ptimer_getoverrun(long long id, long long* out_overrun);
long long wenkernel_ptimer_delete(long long id);
/* 线组退出时释放该进程的全部定时器。 */
void wenkernel_ptimer_task_exit(long long tgid);

} // extern "C"

#endif /* WENKERNEL_KERNEL_TIME_POSTIMER_H */

