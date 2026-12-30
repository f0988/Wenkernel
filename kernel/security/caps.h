/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SECURITY_CAPS_H
#define WENKERNEL_KERNEL_SECURITY_CAPS_H

#include <stdint.h>

/*
 * M13：POSIX capabilities 与凭证（uid/gid + fsuid/fsgid + 能力集）。
 *
 * 设计要点：
 *  - 每任务五组能力集（inheritable/permitted/effective/bounding/ambient），
 *    与 Linux 的 cred->cap_* 一一对应；掩码只用低 41 位（CAP_LAST_CAP=40）。
 *  - 文件访问判定一律走 fsuid/fsgid（不是 euid/egid），与 Linux 一致；
 *    setuid 只改 euid，fsuid 由 setfsuid(2) 单独改。
 *  - 内核线程（无当前任务）视为拥有全部能力：启动期自测与初始化路径
 *    不受限制，行为与引入 caps 之前一致。
 *  - 本模块只做判定与状态演算，不直接改 VFS；强制点分散在 vfs.cpp 的
 *    权限检查、uspace.cpp 的 execve 重算与 syscall 层。
 */

namespace wenkernel::sched {
struct Task;
}

namespace wenkernel::security {

using CapMask = unsigned long long;

/* Linux capability 编号（<linux/capability.h>，x86_64 上游 40 号封顶）。 */
enum CapBit {
    CAP_CHOWN = 0,
    CAP_DAC_OVERRIDE = 1,
    CAP_DAC_READ_SEARCH = 2,
    CAP_FOWNER = 3,
    CAP_FSETID = 4,
    CAP_KILL = 5,
    CAP_SETGID = 6,
    CAP_SETUID = 7,
    CAP_SETPCAP = 8,
    CAP_LINUX_IMMUTABLE = 9,
    CAP_NET_BIND_SERVICE = 10,
    CAP_NET_BROADCAST = 11,
    CAP_NET_ADMIN = 12,
    CAP_NET_RAW = 13,
    CAP_IPC_LOCK = 14,
    CAP_IPC_OWNER = 15,
    CAP_SYS_MODULE = 16,
    CAP_SYS_RAWIO = 17,
    CAP_SYS_CHROOT = 18,
    CAP_SYS_PTRACE = 19,
    CAP_SYS_PACCT = 20,
    CAP_SYS_ADMIN = 21,
    CAP_SYS_BOOT = 22,
    CAP_SYS_NICE = 23,
    CAP_SYS_RESOURCE = 24,
    CAP_SYS_TIME = 25,
    CAP_SYS_TTY_CONFIG = 26,
    CAP_MKNOD = 27,
    CAP_LEASE = 28,
    CAP_AUDIT_WRITE = 29,
    CAP_AUDIT_CONTROL = 30,
    CAP_SETFCAP = 31,
    CAP_MAC_OVERRIDE = 32,
    CAP_MAC_ADMIN = 33,
    CAP_SYSLOG = 34,
    CAP_WAKE_ALARM = 35,
    CAP_BLOCK_SUSPEND = 36,
    CAP_AUDIT_READ = 37,
    CAP_PERFMON = 38,
    CAP_BPF = 39,
    CAP_CHECKPOINT_RESTORE = 40,
    CAP_LAST_CAP = CAP_CHECKPOINT_RESTORE,
};

constexpr CapMask cap_bit(int cap) {
    return (cap >= 0 && cap <= CAP_LAST_CAP) ? (1ULL << cap) : 0ULL;
}

/* 全部合法能力位（0..40）。 */
constexpr CapMask kCapAll = (1ULL << (CAP_LAST_CAP + 1)) - 1ULL;

/* 能力集序号：capget/capset 与 /proc/<pid>/status 的 Cap* 行共用。 */
enum CapSet {
    CAPSET_EFFECTIVE = 0,
    CAPSET_PERMITTED = 1,
    CAPSET_INHERITABLE = 2,
    CAPSET_BOUNDING = 3,
    CAPSET_AMBIENT = 4,
};

/* ---- 当前任务判定（无任务上下文 → root，全放行） ---- */
bool current_has_cap(int cap);
bool current_has_caps(CapMask need); /* need 的每一位都在 effective 里 */
CapMask current_cap_effective();
unsigned current_fsuid();
unsigned current_fsgid();

/* ---- 任务初始化 / fork 继承 / 凭证变更 ---- */
/* 新任务归位为 root 全能力（内核线程与初始用户进程）。 */
void cap_task_init(sched::Task* t);
/* fork/clone：五组能力集与 fsuid/fsgid/no_new_privs 全部继承。 */
void cap_task_inherit(const sched::Task* parent, sched::Task* t);
/* euid/uid 变化之后的重算（Linux 规则子集）：
 *  - euid 由 0 变为非 0：permitted/effective/ambient 清零；
 *  - euid 由非 0 变回 0：permitted = effective = bounding & kCapAll；
 *  - fsuid/fsgid 恒跟随新的 euid/egid（无 setfsuid(2) 干预时）。 */
void cap_on_uid_change(sched::Task* t);

/* ---- 文件 capabilities（security.capability xattr） ---- */
/* Linux v2/v3 布局：magic_etc(u32) + data[2]{permitted,inheritable}，v3 尾巴
 * 多一个 rootid(u32)。总长 20 或 24 字节。magic 低 24 位为版本号，
 * VFS_CAP_FLAGS_EFFECTIVE(0x000001) 表示「execve 时置 effective」。 */
struct FileCaps {
    bool present;
    CapMask permitted;
    CapMask inheritable;
    bool effective;
    unsigned rootid;   /* v3 专用；0 = 不限制 */
    bool rootid_ok;    /* rootid 与调用者 uid 相符（无 user ns 时恒 true/0） */
};

/* 从 xattr 原始字节解析；布局非法返回 false（present=false）。 */
bool parse_file_caps(const void* buf, uint64_t len, FileCaps* out);

/* execve 时的凭证重算。参数为映像的 setuid/setgid 位与文件 capabilities。
 * no_new_privs 置位时，setuid 位与文件 capabilities 都被忽略（Linux 语义）。
 * 职责：改 euid/egid/fsuid/fsgid 与五组能力集；不改 uid/gid（真实 id）。 */
void cap_on_execve(sched::Task* t, bool file_setuid, unsigned file_uid,
                   bool file_setgid, unsigned file_gid, const FileCaps* fc);

/* ---- setuid/setgid 一族的权限判定 ----
 * 返回 0 表示允许，负 errno 表示拒绝。`new_uid` 为要设置的有效/真实 id。
 * 规则（Linux 子集）：
 *  - 拥有 CAP_SETUID/CAP_SETGID → 任意设；
 *  - 否则只允许设成当前 ruid / euid（或 suid，本实现 suid==euid）。 */
int cap_check_setuid(unsigned new_uid);
int cap_check_setgid(unsigned new_gid);

/* ---- 自测（kmain 调用；无失败返回 true） ---- */
bool selftest();

} // namespace wenkernel::security

/* ---- C 桥（Rust syscall 层调用） ---- */

/* capget/capset 的底座：读取/写入某一组能力集。
 * get 成功返回 0 并把掩码写入 out；set 成功返回 0。 */
extern "C" int wenkernel_sec_cap_get(int which, unsigned long long* out);
extern "C" int wenkernel_sec_cap_set(int which, unsigned long long mask);
/* capset 的三组集一次性提交（effective/permitted/inheritable）。
 * 语义校验：effective ⊆ permitted、permitted ⊆ (bounding|...)，失败 -EPERM。 */
extern "C" int wenkernel_sec_capset(unsigned long long effective,
                                   unsigned long long permitted,
                                   unsigned long long inheritable);
/* PR_CAPBSET_READ(23)/PR_CAPBSET_DROP(24)：op=0 读（返回 0/1），op=1 丢弃。 */
extern "C" int wenkernel_sec_capbset(int op, unsigned long long cap);
/* PR_CAP_AMBIENT(47)：subcmd 见 Linux uapi：1=IS_SET, 2=RAISE, 3=LOWER, 4=CLEAR_ALL。 */
extern "C" int wenkernel_sec_cap_ambient(int subcmd, unsigned long long cap);
/* no_new_privs：PR_GET_NO_NEW_PRIVS(39)/PR_SET_NO_NEW_PRIVS(38)。 */
extern "C" int wenkernel_sec_get_no_new_privs(void);
extern "C" int wenkernel_sec_set_no_new_privs(int value);
/* setfsuid(122)/setfsgid(123)：返回旧值。 */
extern "C" unsigned wenkernel_sec_set_fsuid(unsigned uid);
extern "C" unsigned wenkernel_sec_set_fsgid(unsigned gid);
/* umask(2) 的每任务保存（syscall 层同时维护自己的掩码，这里只供
 * /proc/<pid>/status 报告与 fork 继承）。 */
extern "C" unsigned wenkernel_sec_umask(unsigned mask);
extern "C" unsigned wenkernel_sec_get_umask(void);
/* /proc/<pid> 侧：按 pid 取 fsuid/fsgid/五组能力集/no_new_privs/umask。
 * caps 为 5 个 u64 的输出数组（顺序同 CapSet）；成功返回 0，无任务 -1。 */
extern "C" int wenkernel_sec_proc_task_creds(unsigned pid, unsigned* fsuid, unsigned* fsgid,
                                             unsigned long long* caps, int* no_new_privs,
                                             unsigned* umask_out);

#endif /* WENKERNEL_KERNEL_SECURITY_CAPS_H */

