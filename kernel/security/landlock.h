/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SECURITY_LANDLOCK_H
#define WENKERNEL_KERNEL_SECURITY_LANDLOCK_H

#include <stdint.h>

/*
 * M13：Landlock（非特权沙箱）的最小可实现面。
 *
 * 语义（与 Linux 对齐的部分）：
 *  - landlock_create_ruleset(attr, size, flags)：建规则集，返回 fd；
 *    attr 为 NULL 且 flags 含 LANDLOCK_CREATE_RULESET_VERSION 时返回 ABI 版本。
 *  - landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &attr, flags)：
 *    把「某目录之下的允许访问掩码」加进规则集。
 *  - landlock_restrict_self(ruleset_fd, flags)：把规则集变成当前任务的域，
 *    之后所有文件访问都要过这道闸。要求 no_new_privs=1（Linux 同款）。
 *
 * 强制方式：VFS 在每次路径解析成功后按「目标绝对路径 + 访问位」调用
 * landlock_check()；域链从新到旧逐层求交（每一层都必须放行）。
 * 只约束本任务及其后代（域随 fork 继承、不随 execve 撤销）。
 *
 * 偏差（记入 docs/refactor_plan.md §5 与 docs/m10_compat.md）：
 *  - 只支持 LANDLOCK_RULE_PATH_BENEATH 一种规则类型，无网络/范围（scoped）规则；
 *  - 规则匹配为「最长前缀」而非 Linux 的 inode 祖先链，父目录规则对同一
 *    子树等价，但通过 bind mount 绕过的手段不被覆盖（本内核无 bind mount）；
 *  - 每规则集最多 32 条规则、路径最长 256 字节，超出返回 -ENOSPC/-ENAMETOOLONG；
 *  - ABI 版本报告为 1（不含 REFER/TRUNCATE/IOCTL_DEV 之外的后续扩展）。
 */

namespace wenkernel::sched {
struct Task;
}

namespace wenkernel::security {

/* ---- 访问位（LANDLOCK_ACCESS_FS_*） ---- */
constexpr uint32_t LL_FS_EXECUTE = 1u << 0;
constexpr uint32_t LL_FS_WRITE_FILE = 1u << 1;
constexpr uint32_t LL_FS_READ_FILE = 1u << 2;
constexpr uint32_t LL_FS_READ_DIR = 1u << 3;
constexpr uint32_t LL_FS_REMOVE_DIR = 1u << 4;
constexpr uint32_t LL_FS_REMOVE_FILE = 1u << 5;
constexpr uint32_t LL_FS_MAKE_CHAR = 1u << 6;
constexpr uint32_t LL_FS_MAKE_DIR = 1u << 7;
constexpr uint32_t LL_FS_MAKE_REG = 1u << 8;
constexpr uint32_t LL_FS_MAKE_SOCK = 1u << 9;
constexpr uint32_t LL_FS_MAKE_FIFO = 1u << 10;
constexpr uint32_t LL_FS_MAKE_BLOCK = 1u << 11;
constexpr uint32_t LL_FS_MAKE_SYM = 1u << 12;
constexpr uint32_t LL_FS_REFER = 1u << 13;
constexpr uint32_t LL_FS_TRUNCATE = 1u << 14;
constexpr uint32_t LL_FS_IOCTL_DEV = 1u << 15;
constexpr uint32_t LL_FS_ALL = (1u << 16) - 1u;

/* ---- syscall 参数 ---- */
constexpr int LANDLOCK_CREATE_RULESET_VERSION = 1;
constexpr int LANDLOCK_RULE_PATH_BENEATH = 1;
constexpr uint32_t LANDLOCK_ABI_VERSION = 1;

constexpr int LL_MAX_RULES = 32;
constexpr int LL_MAX_RULESETS = 8;
constexpr int LL_MAX_DEPTH = 8;
constexpr int LL_PATH_MAX = 256;

/* struct landlock_ruleset_attr { __u64 handled_access_fs; __u64 handled_access_net;
 *                                 __u64 scoped; } —— 只认第一个字段，其余必须为 0。 */
struct LandlockRulesetAttr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

/* struct landlock_path_beneath_attr { __u64 allowed_access; __s32 parent_fd; } */
struct LandlockPathBeneathAttr {
    uint64_t allowed_access;
    int32_t parent_fd;
};

/* 不透明句柄（fd 侧由 VFS 的 KIND_LANDLOCK 承载）。 */
struct LandlockRuleset;

/* ---- syscall 面 ---- */
/* 建规则集，返回句柄指针（成功时写 *out）；失败返回负 errno。 */
struct LandlockRuleset* landlock_create_ruleset(const LandlockRulesetAttr* attr, uint64_t size,
                                                uint32_t flags);
int landlock_add_rule(struct LandlockRuleset* rs, int rule_type,
                      const LandlockPathBeneathAttr* attr, uint32_t flags);
int landlock_restrict_self(struct LandlockRuleset* rs, uint32_t flags);

/* 句柄释放（fd 关闭时由 VFS 调用）。 */
void landlock_ruleset_put(struct LandlockRuleset* rs);

/* ---- 强制点（VFS 调用） ----
 * abs_path 必须是已规范化的绝对路径；access 为 LL_FS_* 的或。
 * 无域或无当前任务时返回 0；被拒绝返回 -WENKERNEL_EACCES。 */
int landlock_check(const char* abs_path, uint32_t access);
/* Handle-based opens have no path to evaluate; callers must fail closed when restricted. */
bool landlock_current_restricted();

/* ---- 生命周期 ---- */
void landlock_task_fork(const sched::Task* parent, sched::Task* t);
void landlock_task_release(sched::Task* t);

bool landlock_selftest();

} // namespace wenkernel::security

/* ---- C 桥 ---- */
extern "C" void* wenkernel_sec_landlock_create(const void* attr, unsigned long long size,
                                               unsigned flags);
extern "C" int wenkernel_sec_landlock_add_rule(void* rs, int rule_type, const void* attr,
                                               unsigned flags);
extern "C" int wenkernel_sec_landlock_restrict(void* rs, unsigned flags);
extern "C" void wenkernel_sec_landlock_put(void* rs);
/* VFS 侧强制点：path 为绝对路径。 */
extern "C" int wenkernel_sec_landlock_check(const char* abs_path, unsigned access);

#endif /* WENKERNEL_KERNEL_SECURITY_LANDLOCK_H */

