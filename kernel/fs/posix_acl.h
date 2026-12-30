/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_POSIX_ACL_H
#define WENKERNEL_KERNEL_FS_POSIX_ACL_H

#include <stdint.h>

#include "kernel/fs/vfs.h"

/*
 * M33：POSIX ACL 判定与默认 ACL 继承。
 *
 * 磁盘/属性格式就是 Linux 的 `system.posix_acl_access` / `system.posix_acl_default`
 * xattr 值（ext4 的 posix_acl_xattr_header/entry，小端）：
 *
 *   u32  a_version (= 2)
 *   N ×  { u16 e_tag; u16 e_perm; u32 e_id }
 *
 * 条目顺序固定：USER_OBJ → USER×n → GROUP_OBJ → GROUP×n → MASK → OTHER；
 * 一旦出现命名用户/命名组就必须有 MASK（POSIX 1003.1e 草案 23.1）；
 * `e_id` 只对 USER/GROUP 有意义，其余条目必须写 0xFFFFFFFF。
 *
 * 本模块只做「读/判/写」，xattr 的存取仍由各后端 ops->getxattr/setxattr 完成。
 * 和 Linux 的差异见 docs/fs.md 的「POSIX ACL（M33）」一节：没有补充组模型
 * （组匹配只看 fsgid）、没有 ACL 缓存（每次权限检查都重读 xattr）。ACL 内容
 * 不合规按 -EIO 失败关闭；但 ext2/ext4 把「值存在独立 inode」的大值 EA
 * （e_value_inum）报成 -EOPNOTSUPP，与「后端根本没有 xattr」无法区分，因此
 * 这种属性存在时权限检查会回退 mode 位——ACL 至多 260B，正常情况下走不到。
 */

namespace wenkernel::vfs {

enum : uint16_t {
    kAclUserObj  = 0x01,
    kAclUser     = 0x02,
    kAclGroupObj = 0x04,
    kAclGroup    = 0x08,
    kAclMask     = 0x10,
    kAclOther    = 0x20,
};

constexpr uint32_t kAclVersion = 2;
/* Linux 的 posix_acl_xattr 上限就是 32 条（POSIX_ACL_XATTR_MAX_ENTRIES）。 */
constexpr int kAclMaxEntries = 32;
constexpr uint64_t kAclMaxBytes = 4 + 8 * (uint64_t)kAclMaxEntries; /* 260 */
constexpr uint32_t kAclUndefinedId = 0xFFFFFFFFu;

inline constexpr char kAclAccessName[] = "system.posix_acl_access";
inline constexpr char kAclDefaultName[] = "system.posix_acl_default";

struct AclEntry {
    uint16_t tag;
    uint16_t perm;
    uint32_t id;
};

struct Acl {
    uint8_t count;
    AclEntry e[kAclMaxEntries];
};

/* 解析并校验 xattr 值。格式/顺序/重复 id/权限位越界等任一不合规返回 false。 */
bool acl_parse(const void* buf, uint64_t len, Acl* out);

/* 序列化为 xattr 值。cap 不够时返回 0；成功返回写入字节数（4 + 8n）。 */
uint64_t acl_encode(const Acl& acl, void* buf, uint64_t cap);

/* 是否与 mode 位等价（即没有命名用户/命名组/MASK 条目；Linux
 * posix_acl_equiv_mode 用 MASK 存在与否判定）。等价时 setxattr 不落属性。 */
bool acl_is_equiv(const Acl& acl);

/* 创建时按创建 mode 求交（Linux posix_acl_create_masq 的等价实现）：
 * USER_OBJ ∩ (mode>>6)、OTHER ∩ mode、MASK（无 MASK 时 GROUP_OBJ）∩ (mode>>3)，
 * 命名用户/命名组条目保持原权限（实际生效位由 MASK 限制）；返回由 ACL 推导出
 * 的新 mode（非权限位原样保留）。 */
uint32_t acl_create(Acl& acl, uint32_t mode);

/* chmod 后的同步（Linux __posix_acl_chmod_masq）：USER_OBJ = mode>>6、
 * MASK（无 MASK 时 GROUP_OBJ）= mode>>3、OTHER = mode；命名条目权限不动，
 * 实际生效位由新 MASK 决定。 */
void acl_chmod_entries(Acl& acl, uint32_t mode);

/* 由 ACL 推导 mode（owner = USER_OBJ，group = MASK 或 GROUP_OBJ，other = OTHER），
 * type_bits 原样保留。 */
uint32_t acl_mode_of(uint32_t type_bits, const Acl& acl);

/* POSIX 访问判定（Linux posix_acl_permission 的等价实现）：0 = 放行、
 * -EACCES = 拒绝、-EIO = ACL 结构不可解释。 */
int acl_check(const wenkernel_vfs_attr& attr, const Acl& acl, bool want_r, bool want_w,
              bool want_x);

/* 取 ACL（直接调后端，不过 VFS 权限门）：0 = 已载入、-ENODATA = 没有该属性、
 * -EINVAL = 属性内容不合规、其它负值为后端错误。 */
int acl_load(const Inode& in, const char* name, Acl* out);

/* 写/删 ACL 属性（直接调后端）。返回 0 或负 errno。 */
int acl_store(const Inode& in, const char* name, const Acl& acl);
int acl_remove(const Inode& in, const char* name);

/* name 是否是 ACL 属性名；is_default 回填 access/default 区分。 */
bool acl_is_name(const char* name, bool* is_default);

/* setxattr 的 ACL 拦截：命中 ACL 名字时完整处理（校验 + 存/删 + 同步 mode），
 * 返回 true 并把结果写进 out_rc；非 ACL 名字返回 false（调用方继续走后端）。
 * 语义对齐 Linux posix_acl_xattr_set：空值 = 删除；与 mode 等价的 ACL 不落
 * 属性而只改 mode；越权（非属主且无 CAP_FOWNER）返回 -EPERM；默认 ACL 落在
 * 非目录上返回 -EACCES。 */
bool acl_handle_setxattr(const Inode& in, const char* name, const void* value, uint64_t size,
                         int* out_rc);

/* removexattr 的 ACL 分支（含属主门禁与 Linux 的「属性不存在也算成功」语义）：
 * 非目录上的默认 ACL 是空操作；底层 -ENODATA 归一成 0。返回 0 或负 errno。 */
int acl_removexattr(const Inode& in, const char* name);

/* chmod 之后把 access（以及目录的 default）ACL 同步到新 mode。尽力而为：
 * 后端无 xattr/只读时静默跳过。 */
void acl_chmod_sync(const Inode& in, uint32_t mode);

/* 新建条目时继承父目录的默认 ACL（posix_acl_create 的等价实现）：
 * - 访问 ACL：克隆父默认 ACL 后与已落地的创建 mode 求交（acl_create），与 mode
 *   等价时只留 mode、不落属性；
 * - 子目录：再把父默认 ACL 原样存为自己的 default ACL（继续向下传一层）。
 * 父目录没有默认 ACL 时什么也不做（绝大多数路径）。失败只记日志不回滚创建。
 * 注意调用方传入的 mode 已由 Rust 侧应用过 umask，而 Linux 在有默认 ACL 时
 * 会跳过 umask——本轮按已掩码的 mode 求交，差异记在 docs/fs.md。 */
void acl_inherit_child(const char* parent_abs, const char* child_abs, bool is_dir);

/* 启动自测（`[acl]`）：判定/掩码/chmod 同步/继承/非法输入/越权写入全链。
 * 返回 >0 通过、<0 跳过、0 失败（与 kmain 的 FsSelfTest 约定一致）。 */
int acl_selftest(void);

} // namespace wenkernel::vfs

#endif /* WENKERNEL_KERNEL_FS_POSIX_ACL_H */
