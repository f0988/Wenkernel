/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SECURITY_SEC_H
#define WENKERNEL_KERNEL_SECURITY_SEC_H

/*
 * M13：安全子系统汇总头。
 *
 *   caps.{h,cpp}      POSIX capabilities 与凭证演算
 *   seccomp.{h,cpp}   cBPF 系统调用过滤器（seccomp(2)/seccomp 模式）
 *   bpf.{h,cpp}       bpf(2) 的 map/prog 最小面（供 seccomp 规则装配）
 *   landlock.{h,cpp}  Landlock 路径沙箱（ruleset/rule/restrict_self）
 *
 * 任务侧的 seccomp 过滤器链与 landlock 域名是引用计数对象，Task 只持有
 * 不透明指针；fork 加引用、任务回收减引用，由这里统一转发，避免
 * kernel/sched 反向依赖 security。
 */

#include "kernel/security/bpf.h"
#include "kernel/security/caps.h"
#include "kernel/security/landlock.h"
#include "kernel/security/seccomp.h"

namespace wenkernel::sched {
struct Task;
}

namespace wenkernel::security {

/* fork/clone：过滤器链与 landlock 域名各加一次引用（Linux：子进程共享
 * 同一份过滤器，语义上等价于复制且不可撤销）。 */
void sec_task_fork(const sched::Task* parent, sched::Task* t);
/* 任务回收：释放本任务持有的引用（不自动释放共享对象）。 */
void sec_task_release(sched::Task* t);

/* 汇总自测（kmain 调用）。返回 true 表示全部用例通过。 */
bool sec_selftest();

} // namespace wenkernel::security

#endif /* WENKERNEL_KERNEL_SECURITY_SEC_H */

