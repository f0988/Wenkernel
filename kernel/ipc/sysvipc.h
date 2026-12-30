/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15：System V IPC（信号量 / 消息队列 / 共享内存）。
 *
 * 这三族的经典用途在 WenKernel 之前全部返回 -ENOSYS：
 *   - 传统 X11 / 数据库 / 部分共享内存程序靠 shmget+shmat 起不来；
 *   - 构建工具与守护进程用 semget 做互斥；
 *   - 老代码用 msgget 传事件。
 *
 * 实现边界（与 Linux 的偏差都写在 docs/m14_sysvipc.md）：
 *   - 槽位上限：信号量集 32（每集 ≤32 个信号量）、消息队列 32（每队列
 *     16 KiB、单消息 ≤8 KiB）、共享段 32（单段 ≤64 MiB）；
 *   - 阻塞语义：C 层一次尝试，无法推进时返回 -EAGAIN，由 Rust syscall 层
 *     的等待循环轮转重试（与 socket 的 recv_wait_poll 同一套做法）；
 *   - 共享段用「段对象持有物理页 + PTE_SHARED 别名映射」实现，因此
 *     fork 继承的映射不复制页、unmap/退出/swap 都不会误回收。
 */
#ifndef WENKERNEL_KERNEL_IPC_SYSVIPC_H
#define WENKERNEL_KERNEL_IPC_SYSVIPC_H

namespace wenkernel::ipc {

/* M15 自测：信号量（setval/semop/GETVAL/undo）、消息队列（优先级取用、
 * 边界）、共享段（create/stat/rmid 的生命周期）各跑一遍。
 * 返回 true = PASS；不依赖用户地址空间（shmat 由用户态用例覆盖）。
 * 注意：名字带 sysvipc_ 前缀，因为 mqueue.cpp 在同一个 namespace 里也有一个
 * selftest()，两者都叫 selftest 会在链接期 multiple definition。 */
bool sysvipc_selftest();

} // namespace wenkernel::ipc

#endif

