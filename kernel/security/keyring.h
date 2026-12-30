/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SECURITY_KEYRING_H
#define WENKERNEL_KERNEL_SECURITY_KEYRING_H

#include <stdint.h>

/* M15 第九批：内核密钥环（add_key(248)/request_key(249)/keyctl(250)）。
 *
 * 缺这一族时 LUKS/NFSv4/kerberos/部分 TLS 库的凭证缓存完全无路可走
 * （它们把用户口令、会话票据塞进用户/会话钥匙环）。
 *
 * 设计偏差（docs/m10_compat.md 同步记录）：
 *  - 只实现 `user`/`logon`/`keyring` 三种类型；`big_key`/`asymmetric`/`trusted`
 *    等一律 -ENOTSUPP。
 *  - 不做 /sbin/request-key 上行调用：`request_key(2)` 在钥匙环里找不到目标
 *    时直接返 -ENOKEY，不会调起用户态构造 key。
 *  - payload 上限 1024 字节（Linux 允许 32 KiB），key 总数 64，单钥匙环成员 32。
 *  - 会话/进程钥匙环按「线程组 id」记账（fork 复制、退出回收）；USER 与
 *    PERSISTENT 钥匙环全局一个、不按 uid 分域（单用户系统下等价）。
 *  - 无 key 超时（KEYCTL_SET_TIMEOUT 返 -EOPNOTSUPP）、无 DH 计算、
 *    无权限位的 group/other 传播演算（只按 possessor/user 两组判定）。
 *  - 只读凭证面：没有加密/签名校验，`logon` 类型的 payload 也照常可读
 *    （Linux 里 logon key 不能被 read，这里记为偏差）。
 */

namespace wenkernel::security {

constexpr int kKeyringMaxKeys = 128;
constexpr int kKeyringMaxOwners = 128;
constexpr int kKeyringMaxPayload = 1024;
constexpr int kKeyringDescMax = 64;
constexpr int kKeyringTypeMax = 16;
constexpr int kKeyringMaxMembers = 64;

/* 启动链自测：建环 → add_key → search/read/describe → 更新 → revoke →
 * unlink → clear，全部通过返 true。 */
bool keyring_selftest();

} // namespace wenkernel::security

extern "C" {

/* add_key(2)：type/desc 是以 NUL 结尾的内核指针（Rust 侧已 copy_from_user），
 * payload 可为空（plen==0）。ringid 取负数特殊 id 或已存在的钥匙环序号。
 * 返回 key 序号（>0）或负 errno。 */
long wenkernel_key_add(const char* type, const char* desc, const void* payload,
                   unsigned long long plen, long long ringid);

/* request_key(2)：无上行调用，找不到即 -ENOKEY。 */
long wenkernel_key_request(const char* type, const char* desc, long long dest_ring);

/* keyctl(2) 子命令。所有指针参数都是内核指针（Rust 侧预检并拷贝）。 */
long wenkernel_keyctl_get_keyring_id(long long id, long long create);
long wenkernel_keyctl_join_session(const char* name);
long wenkernel_keyctl_update(long long key, const void* payload, unsigned long long plen);
long wenkernel_keyctl_revoke(long long key);
long wenkernel_keyctl_chown(long long key, long long uid, long long gid);
long wenkernel_keyctl_setperm(long long key, long long perm);
/* 返回描述串总长度；out 非空时写入 min(cap, 总长) 字节（不带结尾 NUL）。 */
long wenkernel_keyctl_describe(long long key, char* out, unsigned long long cap);
long wenkernel_keyctl_clear(long long ring);
long wenkernel_keyctl_link(long long key, long long ring);
long wenkernel_keyctl_unlink(long long key, long long ring);
long wenkernel_keyctl_search(long long ring, const char* type, const char* desc);
/* 返回 payload 总长度；out 非空时写入 min(cap, 总长) 字节。 */
long wenkernel_keyctl_read(long long key, void* out, unsigned long long cap);
long wenkernel_keyctl_invalidate(long long key);
long wenkernel_keyctl_get_persistent(long long uid);
long wenkernel_keyctl_set_perm_group(long long key, long long perm);

/* 任务生命周期：fork 复制父进程的会话/进程钥匙环引用，退出释放引用
 * （成员关系仍留在环里，由环自己持有）。 */
void wenkernel_keyring_task_fork(long long parent_tgid, long long child_tgid);
void wenkernel_keyring_task_exit(long long tgid);

bool wenkernel_keyring_selftest(void);

} // extern "C"

#endif /* WENKERNEL_KERNEL_SECURITY_KEYRING_H */
