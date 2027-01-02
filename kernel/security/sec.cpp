/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/security/sec.h"

#include "kernel/lib/klog.h"
#include "kernel/sched/task.h"

#define SEC_MOD "sec"

/*
 * M13：安全子系统汇总实现。
 *
 * 这里只做三件事：
 *  1) fork 时把凭证（caps + fsuid/fsgid + no_new_privs + umask）与
 *     seccomp 过滤器链、landlock 域名继承给子任务；
 *  2) 任务回收时释放 seccomp/landlock 持有的引用；
 *  3) 汇总各模块自测。
 *
 * 凭证继承本身由 caps.cpp 的 cap_task_inherit 完成（它同时属于 caps 的
 * 职责），这里负责把「所有安全状态」一次处理完，调用点只要一行。
 */

namespace wenkernel::security {

void sec_task_fork(const sched::Task* parent, sched::Task* t) {
    if (!t) return;
    if (!parent) {
        cap_task_init(t);
        return;
    }
    cap_task_inherit(parent, t);
    seccomp_task_fork(parent, t);
    landlock_task_fork(parent, t);
}

void sec_task_release(sched::Task* t) {
    if (!t) return;
    seccomp_task_release(t);
    landlock_task_release(t);
}

#if WENKERNEL_SELFTEST
bool sec_selftest() {
    bool ok = true;
    if (!selftest()) {
        KERR(SEC_MOD, "caps self-test FAILED");
        ok = false;
    }
    if (!seccomp_selftest()) {
        KERR(SEC_MOD, "seccomp self-test FAILED");
        ok = false;
    }
    if (!bpf_selftest()) {
        KERR(SEC_MOD, "bpf self-test FAILED");
        ok = false;
    }
    if (!landlock_selftest()) {
        KERR(SEC_MOD, "landlock self-test FAILED");
        ok = false;
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::security

