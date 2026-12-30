/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SECURITY_SECCOMP_H
#define WENKERNEL_KERNEL_SECURITY_SECCOMP_H

#include <stdint.h>

/*
 * M13：seccomp 系统调用过滤器（cBPF）。
 *
 * 覆盖面：
 *  - seccomp(SECCOMP_SET_MODE_STRICT/ FILTER) 与 prctl(PR_SET_SECCOMP)；
 *  - 一条 cBPF 指令流按 Linux 语义在系统调用入口执行，命中动作取
 *    RET_KILL_PROCESS / RET_KILL_THREAD / RET_TRAP / RET_ERRNO / RET_LOG /
 *    RET_ALLOW（TRACE / USER_NOTIF 按 LOG+ALLOW 退化，记偏差）；
 *  - 链式语义：同一任务可叠加多个过滤器，所有过滤器都必须是 ALLOW
 *    （取最严格的动作，与 Linux 的 min(action) 一致）；
 *  - fork/clone 复制过滤器链（共享底层过滤器对象），execve 保留。
 *
 * 实现范围：
 *  - 指令数上限 1024，支持经典 cBPF 的 LD/LDX/ST/STX/ALU/JMP/RET/MISC；
 *  - 验证器逐条检查合法性、前向跳转边界，并要求最后一条为 RET；
 *  - FILTER 模式真实强制（含 KILL/TRAP/ERRNO/LOG/ALLOW），支持 TSYNC 跨线程同步；
 *  - STRICT 模式真实强制，白名单外系统调用投递 SIGSYS 终止；
 *  - SECCOMP_RET_TRACE / USER_NOTIF 退化为 LOG + ALLOW（无 ptrace 支持）。
 */

namespace wenkernel::sched {
struct Task;
}

namespace wenkernel::security {

/* struct sock_filter：Linux UAPI 布局（8 字节）。 */
struct SockFilter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};

/* struct seccomp_data：Linux UAPI 布局（64 字节）。 */
struct SeccompData {
    int32_t nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
};

/* AUDIT_ARCH_X86_64（seccomp_data.arch）。 */
constexpr uint32_t kAuditArchX86_64 = 0xC000003Eu;

/* ---- 动作（SECCOMP_RET_*）——与 Linux 数值一致 ---- */
constexpr uint32_t SECCOMP_RET_KILL_PROCESS = 0x80000000u;
constexpr uint32_t SECCOMP_RET_KILL_THREAD = 0x00000000u;
constexpr uint32_t SECCOMP_RET_TRAP = 0x00030000u;
constexpr uint32_t SECCOMP_RET_ERRNO = 0x00050000u;
constexpr uint32_t SECCOMP_RET_USER_NOTIF = 0x7fc00000u;
constexpr uint32_t SECCOMP_RET_TRACE = 0x7ff00000u;
constexpr uint32_t SECCOMP_RET_LOG = 0x7ffc0000u;
constexpr uint32_t SECCOMP_RET_ALLOW = 0x7fff0000u;
constexpr uint32_t SECCOMP_RET_ACTION_FULL = 0xffff0000u;
constexpr uint32_t SECCOMP_RET_DATA = 0x0000ffffu;

/* ---- seccomp(2) op 与 prctl 选项 ---- */
constexpr int SECCOMP_SET_MODE_STRICT = 0;
constexpr int SECCOMP_SET_MODE_FILTER = 1;
constexpr int SECCOMP_GET_ACTION_AVAIL = 2;
constexpr int SECCOMP_GET_NOTIF_SIZES = 3;

constexpr uint32_t SECCOMP_FILTER_FLAG_TSYNC = 1u;
constexpr uint32_t SECCOMP_FILTER_FLAG_LOG = 2u;
constexpr uint32_t SECCOMP_FILTER_FLAG_SPEC_ALLOW = 4u;
constexpr uint32_t SECCOMP_FILTER_FLAG_NEW_LISTENER = 8u;
constexpr uint32_t SECCOMP_FILTER_FLAG_TSYNC_ESRCH = 16u;
constexpr uint32_t SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV = 32u;

/* 指令数上限（Linux BPF_MAXINSNS=4096，本实现取 1024）。 */
constexpr int SECCOMP_MAX_INSNS = 1024;
/* 每任务最多叠加的过滤器数（Linux 为 32768 层）。 */
constexpr int SECCOMP_MAX_CHAIN = 16;

/* ---- 安装与判定 ---- */

/* 把 insns 验证后追加到当前任务的过滤器链。
 * 需要 no_new_privs=1 或 CAP_SYS_ADMIN（Linux 语义）。返回 0 或负 errno。 */
int seccomp_apply(const SockFilter* insns, unsigned count, uint32_t flags);

/* 严格模式（SECCOMP_SET_MODE_STRICT）：只允许 read/write/_exit/sigreturn。 */
int seccomp_apply_strict();

/* 系统调用入口判定。返回 verdict：
 *   SEC_ALLOW(0) 放行；SEC_ERRNO(1) 由 errno_out 给出正 errno；
 *   SEC_KILL(2) 已投递 SIGSYS，调用方应中止本次系统调用；
 *   SEC_TRAP(3) 已投递 SIGSYS，调用方按 -ENOSYS 返回。 */
enum SecVerdict { SEC_ALLOW = 0, SEC_ERRNO = 1, SEC_KILL = 2, SEC_TRAP = 3 };

SecVerdict seccomp_check(const SeccompData& d, int* errno_out);

/* 结果码 -> 动作字符串（日志用）。 */
const char* seccomp_action_name(uint32_t action);

/* /proc/<pid>/status 的 Seccomp 字段：0=disabled, 1=strict, 2=filter。
 * 传入 nullptr 表示当前任务。 */
int seccomp_mode_of(const sched::Task* t);

/* cBPF 验证器（bpf(2) 的 BPF_PROG_LOAD 与 seccomp_apply 共用）。
 * 返回 0 或负 errno（-EINVAL / -EPERM）。 */
int bpf_verify(const SockFilter* insns, unsigned count);

bool seccomp_selftest();

} // namespace wenkernel::security

/* 任务侧生命周期（sec.cpp 转发，seccomp.cpp 实现）。 */
namespace wenkernel::security {
void seccomp_task_fork(const sched::Task* parent, sched::Task* t);
void seccomp_task_release(sched::Task* t);
} // namespace wenkernel::security

/* ---- C 桥（Rust syscall 层调用） ---- */

/* 安装过滤器（insns 指向内核缓冲，已由 Rust 侧拷贝）。返回 0 或负 errno。 */
extern "C" int wenkernel_sec_seccomp_apply(const void* insns, unsigned count, unsigned flags);
/* 严格模式。 */
extern "C" int wenkernel_sec_seccomp_strict(void);
/* syscall 入口判定：返回 SecVerdict（0/1/2/3），errno_out 在 1 时写正 errno。 */
extern "C" int wenkernel_sec_seccomp_check(long nr, unsigned long long ip,
                                           const unsigned long long* args6, int* errno_out);
/* 当前任务的 seccomp 模式（0/1/2）。 */
extern "C" int wenkernel_sec_seccomp_mode(void);

/* M13：按 pid 取该任务的 seccomp 模式（/proc/<pid>/status 用；
 * 目标不存在返回 -3 ESRCH）。 */
extern "C" int wenkernel_sec_proc_seccomp_mode(unsigned pid);
/* SECCOMP_GET_ACTION_AVAIL：action 是否是本实现支持的动作。 */
extern "C" int wenkernel_sec_seccomp_action_avail(unsigned action);

#endif /* WENKERNEL_KERNEL_SECURITY_SECCOMP_H */

