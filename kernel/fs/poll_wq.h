/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_POLL_WQ_H
#define WENKERNEL_KERNEL_FS_POLL_WQ_H

/*
 * M23：epoll 的阻塞唤醒桥。
 *
 * 背景：epoll 的就绪判断表（EPOLLS）在 Rust 侧，而 fd 状态变化的唤醒点
 * 散落在 C++ 的 pipe/eventfd/tty/pty/socket 等路径。这里用一个「全局等待
 * 队列 + 单调递增世代号」把两侧连起来：
 *
 *   - 任意 fd 状态变化 -> wenkernel_poll_signal()：关中断，generation++，
 *     唤醒所有在 wenkernel_poll_block() 里睡眠的 epoll 等待者。
 *   - epoll_wait 扫描一轮无事件 -> 记下 generation，调用
 *     wenkernel_poll_block(gen, ticks)：关中断，若 generation 已变则立刻
 *     返回（调用方重扫）；否则睡在队列上，至多 ticks 个时钟滴答。
 *
 * 「比对 generation」与「入队睡眠」在同一关中断临界区，杜绝丢失唤醒。
 * 单核假设（cli/sti），与 sched::WaitQueue 的红线一致。
 *
 * 粗粒度设计：所有 epoll 等待者共用一个队列，任一 fd 变化都会唤醒全部
 * 等待者（惊群）。epoll_wait 醒来后重扫并只返回真正就绪的 fd，故惊群只
 * 影响性能不影响正确性。socket 没有异步唤醒点，仍由调用方每轮
 * wenkernel_net_poll_once() 推进 + 1 tick 超时兜底。
 */

#ifdef __cplusplus
extern "C" {
#endif

/* 当前世代号（只增不减，回绕按 u64 实际不可能）。 */
unsigned long long wenkernel_poll_gen(void);

/* fd 状态变化：递增世代号并唤醒所有 epoll 等待者。可在任务上下文调用；
 * 当前实现自行 cli/sti，允许在已关中断的路径调用（关中断状态保持）。 */
void wenkernel_poll_signal(void);

/* 阻塞等待 fd 就绪或超时。
 *   observed_gen : 调用方上次扫描开始时读到的 wenkernel_poll_gen()。
 *   ticks        : 最多睡多少个时钟滴答（0 = 不睡，直接返回）。
 * 返回 1 表示生成号已变化/被唤醒（调用方应重扫），0 表示超时，
 * 负 errno（-EINTR）表示被信号打断。 */
long wenkernel_poll_block(unsigned long long observed_gen, unsigned long long ticks);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_FS_POLL_WQ_H */
