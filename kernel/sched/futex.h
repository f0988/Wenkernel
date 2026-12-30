/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SCHED_FUTEX_H
#define WENKERNEL_KERNEL_SCHED_FUTEX_H

#include "kernel/sched/task.h"

/*
 * M8.7：用户态 futex（futex(2)）内核核心。
 *
 * 单核实现：队列操作为 cli 临界区，无丢失唤醒窗口。
 * 等待队列按 64 桶哈希组织：键 = (mm, uaddr)，mm 以根页表物理地址代表；
 * 同一进程/线程组（共享 mm）才互相可见。桶内为 Task::futex_next 单链。
 */

namespace wenkernel::sched {

constexpr int FUTEX_BUCKETS = 64;

/* FUTEX_WAIT 语义：若 *uaddr == expected 则阻塞。
 * bitset：等待位集（FUTEX_WAIT 为 0xFFFFFFFF）。
 * deadline_tick：绝对到期 tick；0 表示无限等待。
 * 返回 0（被唤醒）/ -EAGAIN(11)（值不匹配）/ -EINVAL(22)（地址非法）/
 *      -ETIMEDOUT(110)（超时）。 */
i64 futex_wait_user(u64 uaddr, u32 expected, u32 bitset, u64 deadline_tick);

/* FUTEX_WAKE 语义：唤醒至多 n 个等待者（bitset 过滤）。返回实际唤醒数。 */
i64 futex_wake_user(u64 uaddr, u32 n, u32 bitset);

/* FUTEX_REQUEUE / FUTEX_CMP_REQUEUE：先唤醒至多 wake_n 个，再把至多
 * requeue_n 个等待者从 uaddr 重排到 uaddr2（bitset 为 0xFFFFFFFF）。
 * cmp != nullptr 时先比较 *uaddr == *cmp，不等返回 -EAGAIN(11)。
 * 返回移动总数（唤醒 + 重排）。 */
i64 futex_requeue_user(u64 uaddr, u64 uaddr2, u32 wake_n, u32 requeue_n, const u32* cmp);

/* 由定时器 tick 调用（中断上下文）：令到期等待者超时出队。
 * 返回是否唤醒了任务（调用方据此触发重调度）。 */
bool futex_timeout_tick();

/* 把任务从其所在 futex 等待桶摘除（exit_group / 强杀时使用；幂等）。 */
void futex_remove_task(Task* t);

/* 内核自测（在内核线程中运行）：返回 0 = 通过，否则失败步骤号。 */
int futex_selftest();

/* 供内核自测使用的辅助：直接置等待者超时（模拟 tick 全扫）。 */
bool futex_debug_timeout(Task* t);

} // namespace wenkernel::sched

#endif /* WENKERNEL_KERNEL_SCHED_FUTEX_H */

