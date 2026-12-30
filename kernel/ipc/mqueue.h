/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_IPC_MQUEUE_H
#define WENKERNEL_KERNEL_IPC_MQUEUE_H

/* M15 第六批：POSIX 消息队列（mq_open 族 240-245）。
 *
 * 与 SysV 消息队列（kernel/ipc/sysvipc.cpp）刻意分成两套：Linux 里它们就是
 * 两套独立 ABI（名字空间、优先级语义、通知机制都不同），共用数据结构只会
 * 让两边都变形。
 *
 * 设计边界（记入 docs/m10_compat.md）：
 *  - 名字是内核内的一张表（不落文件系统），因此队列不会出现在 /dev/mqueue；
 *    名字必须以 '/' 开头且不含 '/'，长度上限 63。
 *  - 每条消息按优先级降序插入（Linux 语义：先到先出只在同优先级内成立）。
 *  - 阻塞等待由 Rust 侧轮转重试实现（与 SysV IPC/socket 一致），C++ 单次
 *    尝试返回 -EAGAIN，不在这里睡眠。
 *  - mq_notify 只支持 SIGEV_NONE 与 SIGEV_SIGNAL；SIGEV_THREAD 需要用户态
 *    回调线程，返回 -EINVAL。通知是一次性的，且只在该队列「由空变非空」时
 *    触发（与 Linux 的「接收者阻塞时不再通知」有偏差，已在文档里写明）。 */

#include <stdint.h>

namespace wenkernel::ipc {

/* 队列上限：16 个具名队列，每个最多 64 条、单条 8 KiB。 */
constexpr int kMqMaxQueues = 16;
constexpr int kMqMaxMsgs = 64;
constexpr int kMqMaxMsgSize = 8192;
constexpr int kMqNameMax = 64;

/* 实例级接口（fd 级包装在 kernel/fs/vfs.cpp，槽号由那里持有）。 */
int mqueue_open(const char* name, long long oflag, const void* attr,
                long long attr_len, int* out_slot);
int mqueue_close(int slot);
int mqueue_unlink(const char* name);
long long mqueue_send(int slot, const void* data, unsigned long long len,
                      unsigned long long prio);
long long mqueue_receive(int slot, void* out, unsigned long long cap,
                         unsigned long long* out_len,
                         unsigned long long* out_prio);
int mqueue_getattr(int slot, void* out, long long out_len);
int mqueue_setattr(int slot, const void* attr, long long attr_len);
int mqueue_notify(int slot, long long notify, long long signo);

bool selftest();

} // namespace wenkernel::ipc

extern "C" {
bool wenkernel_mqueue_selftest(void);
}

#endif /* WENKERNEL_KERNEL_IPC_MQUEUE_H */

