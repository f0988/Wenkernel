/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/fs/posix_acl.h"

#include "kernel/lib/klog.h"
#include "kernel/sched/task.h"
#include "kernel/security/caps.h"

/*
 * M33：POSIX ACL（system.posix_acl_access / system.posix_acl_default）。
 *
 * 判定语义照 Linux fs/posix_acl.c 的三段逻辑实现：
 *   1) USER_OBJ 命中属主 → 直接用该条目（不经 MASK）；
 *   2) 命名 USER 命中 → 权限与 MASK 求交；
 *   3) GROUP_OBJ / 命名 GROUP 命中 → 权限与 MASK 求交；命中过但权限不够，
 *      OTHER 段不再兜底（Linux 的 `found` 分支）；
 *   4) 否则 OTHER（不经 MASK）。
 *
 * 本内核没有补充组，`in_group_p()` 只等价于「fsgid == 条目 gid」。
 */

namespace wenkernel::vfs {

namespace {

uint16_t rd16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void wr16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

void wr32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

bool bytes_eq(const void* a, const void* b, uint64_t n) {
    const uint8_t* x = (const uint8_t*)a;
    const uint8_t* y = (const uint8_t*)b;
    for (uint64_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return false;
    }
    return true;
}

/* 单例条目（USER_OBJ/GROUP_OBJ/MASK/OTHER）在 ACL 里只能出现一次且顺序严格
 * 递增；USER/GROUP 可以连续多条。返回 0..6，未知 tag 返回 -1。 */
int acl_rank(uint16_t tag) {
    switch (tag) {
    case kAclUserObj: return 1;
    case kAclUser: return 2;
    case kAclGroupObj: return 3;
    case kAclGroup: return 4;
    case kAclMask: return 5;
    case kAclOther: return 6;
    default: return -1;
    }
}

bool acl_singleton(uint16_t tag) {
    return tag != kAclUser && tag != kAclGroup;
}

int acl_find_entry(const Acl& acl, uint16_t tag, uint32_t id) {
    for (int i = 0; i < (int)acl.count; i++) {
        if (acl.e[i].tag != tag) continue;
        if (tag == kAclUser || tag == kAclGroup) {
            if (acl.e[i].id == id) return i;
        } else {
            return i;
        }
    }
    return -1;
}

int acl_find_tag(const Acl& acl, uint16_t tag) {
    for (int i = 0; i < (int)acl.count; i++) {
        if (acl.e[i].tag == tag) return i;
    }
    return -1;
}

/* 单个条目的权限是否覆盖 want（MASK 由调用方决定是否参与）。 */
bool acl_perm_covers(uint16_t perm, int want) {
    return (perm & want) == want;
}

bool acl_name_is(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

/* 直接改后端 mode（不过 setattr_guard——调用方已经做过属主/能力校验）。 */
int acl_set_mode_direct(const Inode& in, uint32_t mode) {
    if (!in.sb || !in.sb->ops || !in.sb->ops->setattr) return -WENKERNEL_EROFS;
    struct wenkernel_vfs_setattr sa = {};
    sa.valid = WENKERNEL_ATTR_MODE;
    sa.mode = mode & 0xFFFu;
    return in.sb->ops->setattr(in.sb, in.ino, &sa);
}

int acl_get_attr(const Inode& in, struct wenkernel_vfs_attr* out) {
    if (!in.sb || !in.sb->ops || !in.sb->ops->getattr) return -WENKERNEL_ENOENT;
    return in.sb->ops->getattr(in.sb, in.ino, out);
}

} // namespace

bool acl_parse(const void* buf, uint64_t len, Acl* out) {
    if (buf == nullptr || out == nullptr) return false;
    /* 至少 USER_OBJ + OTHER 两条；上限与 Linux posix_acl_xattr 一致。 */
    if (len < 4 + 8 * 2 || len > kAclMaxBytes) return false;
    if ((len - 4) % 8 != 0) return false;
    const uint8_t* p = (const uint8_t*)buf;
    if (rd32(p) != kAclVersion) return false;
    const unsigned n = (unsigned)((len - 4) / 8);
    if (n > (unsigned)kAclMaxEntries) return false;

    bool user_obj_seen = false;
    bool group_obj_seen = false;
    bool mask_seen = false;
    bool other_seen = false;
    bool need_mask = false;
    int last_rank = 0;
    for (unsigned i = 0; i < n; i++) {
        const uint8_t* e = p + 4 + (uint64_t)i * 8;
        const uint16_t tag = rd16(e);
        const uint16_t perm = rd16(e + 2);
        const uint32_t id = rd32(e + 4);
        const int rank = acl_rank(tag);
        if (rank < 0) return false;
        /* 权限位只有 rwx 三位，别的位一律视为格式错误。 */
        if ((perm & ~7u) != 0) return false;
        if (rank < last_rank) return false;
        if (acl_singleton(tag) && rank == last_rank) return false;
        last_rank = rank;
        switch (tag) {
        case kAclUserObj:
            if (i != 0) return false; /* USER_OBJ 必须打头 */
            user_obj_seen = true;
            break;
        case kAclUser:
            if (id == kAclUndefinedId) return false;
            need_mask = true;
            break;
        case kAclGroupObj:
            group_obj_seen = true;
            break;
        case kAclGroup:
            if (id == kAclUndefinedId) return false;
            need_mask = true;
            break;
        case kAclMask:
            mask_seen = true;
            break;
        case kAclOther:
            if (i + 1 != n) return false; /* OTHER 必须收尾 */
            other_seen = true;
            break;
        default:
            return false;
        }
        /* id 只对命名用户/命名组有意义（Linux 写 -1，其余必须未定义）。 */
        if (tag != kAclUser && tag != kAclGroup && id != kAclUndefinedId) return false;
        out->e[i].tag = tag;
        out->e[i].perm = perm;
        out->e[i].id = id;
    }
    if (!user_obj_seen || !group_obj_seen || !other_seen) return false;
    if (need_mask && !mask_seen) return false;
    out->count = (uint8_t)n;
    return true;
}

uint64_t acl_encode(const Acl& acl, void* buf, uint64_t cap) {
    if (buf == nullptr || acl.count == 0) return 0;
    const uint64_t need = 4 + 8 * (uint64_t)acl.count;
    if (cap < need) return 0;
    uint8_t* p = (uint8_t*)buf;
    wr32(p, kAclVersion);
    for (unsigned i = 0; i < acl.count; i++) {
        uint8_t* e = p + 4 + (uint64_t)i * 8;
        wr16(e, acl.e[i].tag);
        wr16(e + 2, acl.e[i].perm);
        wr32(e + 4, acl.e[i].id);
    }
    return need;
}

bool acl_is_equiv(const Acl& acl) {
    for (int i = 0; i < (int)acl.count; i++) {
        const uint16_t tag = acl.e[i].tag;
        if (tag == kAclUser || tag == kAclGroup || tag == kAclMask) return false;
    }
    return true;
}

uint32_t acl_create(Acl& acl, uint32_t mode) {
    const uint16_t owner_mask = (uint16_t)((mode >> 6) & 7u);
    const uint16_t group_mask = (uint16_t)((mode >> 3) & 7u);
    const uint16_t other_mask = (uint16_t)(mode & 7u);
    int group_obj = -1;
    int mask = -1;
    uint16_t owner = 0;
    uint16_t other = 0;
    for (int i = 0; i < (int)acl.count; i++) {
        switch (acl.e[i].tag) {
        case kAclUserObj:
            acl.e[i].perm = (uint16_t)(acl.e[i].perm & owner_mask);
            owner = acl.e[i].perm;
            break;
        case kAclGroupObj:
            group_obj = i;
            break;
        case kAclUser:
        case kAclGroup:
            /* Linux 创建路径不动命名条目的权限位。 */
            break;
        case kAclMask:
            mask = i;
            break;
        case kAclOther:
            acl.e[i].perm = (uint16_t)(acl.e[i].perm & other_mask);
            other = acl.e[i].perm;
            break;
        default:
            break;
        }
    }
    uint16_t group = 0;
    if (mask >= 0) {
        acl.e[mask].perm = (uint16_t)(acl.e[mask].perm & group_mask);
        group = acl.e[mask].perm;
    } else if (group_obj >= 0) {
        acl.e[group_obj].perm = (uint16_t)(acl.e[group_obj].perm & group_mask);
        group = acl.e[group_obj].perm;
    }
    return (mode & ~0777u) | ((uint32_t)owner << 6) | ((uint32_t)group << 3) | other;
}

void acl_chmod_entries(Acl& acl, uint32_t mode) {
    const uint16_t owner = (uint16_t)((mode >> 6) & 7u);
    const uint16_t group = (uint16_t)((mode >> 3) & 7u);
    const uint16_t other = (uint16_t)(mode & 7u);
    const int group_obj = acl_find_tag(acl, kAclGroupObj);
    const int mask = acl_find_tag(acl, kAclMask);
    for (int i = 0; i < (int)acl.count; i++) {
        switch (acl.e[i].tag) {
        case kAclUserObj: acl.e[i].perm = owner; break;
        case kAclUser:
        case kAclGroup:
            /* 命名条目权限不动，实际生效位由新 MASK 决定（Linux 同）。 */
            break;
        case kAclGroupObj: break; /* 循环后按有无 MASK 处理 */
        case kAclMask: acl.e[i].perm = group; break;
        case kAclOther: acl.e[i].perm = other; break;
        default: break;
        }
    }
    if (mask < 0 && group_obj >= 0) acl.e[group_obj].perm = group;
}

uint32_t acl_mode_of(uint32_t type_bits, const Acl& acl) {
    const int owner = acl_find_tag(acl, kAclUserObj);
    const int other = acl_find_tag(acl, kAclOther);
    int group = acl_find_tag(acl, kAclMask);
    if (group < 0) group = acl_find_tag(acl, kAclGroupObj);
    if (owner < 0 || other < 0 || group < 0) return type_bits;
    return type_bits | ((uint32_t)(acl.e[owner].perm & 7u) << 6) |
           ((uint32_t)(acl.e[group].perm & 7u) << 3) | (uint32_t)(acl.e[other].perm & 7u);
}

int acl_check(const wenkernel_vfs_attr& attr, const Acl& acl, bool want_r, bool want_w,
              bool want_x) {
    const int want = (want_r ? 4 : 0) | (want_w ? 2 : 0) | (want_x ? 1 : 0);
    if (want == 0) return 0;
    const unsigned fsuid = security::current_fsuid();
    const unsigned fsgid = security::current_fsgid();
    bool group_hit = false;
    for (int i = 0; i < (int)acl.count; i++) {
        const AclEntry& e = acl.e[i];
        switch (e.tag) {
        case kAclUserObj:
            /* 属主只看 USER_OBJ，不受 MASK 约束。 */
            if (attr.uid == fsuid) return acl_perm_covers(e.perm, want) ? 0 : -WENKERNEL_EACCES;
            break;
        case kAclUser: {
            if (e.id != fsuid) break;
            const int mask = acl_find_tag(acl, kAclMask);
            const uint16_t perm =
                mask < 0 ? e.perm : (uint16_t)(e.perm & acl.e[mask].perm);
            /* 命名用户条目一旦命中就不再往组/other 兜底（Linux goto mask）。 */
            return acl_perm_covers(perm, want) ? 0 : -WENKERNEL_EACCES;
        }
        case kAclGroupObj:
        case kAclGroup: {
            const bool hit = (e.tag == kAclGroupObj) ? (attr.gid == fsgid) : (e.id == fsgid);
            if (!hit) break;
            group_hit = true;
            const int mask = acl_find_tag(acl, kAclMask);
            const uint16_t perm =
                mask < 0 ? e.perm : (uint16_t)(e.perm & acl.e[mask].perm);
            if (acl_perm_covers(perm, want)) return 0;
            break;
        }
        case kAclMask:
            break;
        case kAclOther:
            if (group_hit) return -WENKERNEL_EACCES;
            return acl_perm_covers(e.perm, want) ? 0 : -WENKERNEL_EACCES;
        default:
            return -WENKERNEL_EIO;
        }
    }
    return -WENKERNEL_EIO;
}

int acl_load(const Inode& in, const char* name, Acl* out) {
    if (out == nullptr) return -WENKERNEL_EINVAL;
    if (!in.sb || !in.sb->ops || !in.sb->ops->getxattr) return -WENKERNEL_EOPNOTSUPP;
    uint8_t buf[kAclMaxBytes];
    const int64_t n = in.sb->ops->getxattr(in.sb, in.ino, name, buf, sizeof(buf));
    if (n < 0) return (int)n;
    /* 后端在缓冲不足时回所需长度：ACL 超上限即视为不可解释。 */
    if ((uint64_t)n > sizeof(buf)) return -WENKERNEL_EINVAL;
    if (!acl_parse(buf, (uint64_t)n, out)) return -WENKERNEL_EINVAL;
    return 0;
}

int acl_store(const Inode& in, const char* name, const Acl& acl) {
    if (!in.sb || !in.sb->ops || !in.sb->ops->setxattr) return -WENKERNEL_EOPNOTSUPP;
    uint8_t buf[kAclMaxBytes];
    const uint64_t len = acl_encode(acl, buf, sizeof(buf));
    if (len == 0) return -WENKERNEL_EINVAL;
    return in.sb->ops->setxattr(in.sb, in.ino, name, buf, len, 0);
}

int acl_remove(const Inode& in, const char* name) {
    if (!in.sb || !in.sb->ops || !in.sb->ops->removexattr) return -WENKERNEL_EOPNOTSUPP;
    return in.sb->ops->removexattr(in.sb, in.ino, name);
}

bool acl_is_name(const char* name, bool* is_default) {
    if (acl_name_is(name, kAclAccessName)) {
        if (is_default) *is_default = false;
        return true;
    }
    if (acl_name_is(name, kAclDefaultName)) {
        if (is_default) *is_default = true;
        return true;
    }
    return false;
}

bool acl_handle_setxattr(const Inode& in, const char* name, const void* value, uint64_t size,
                         int* out_rc) {
    bool is_default = false;
    if (!acl_is_name(name, &is_default)) return false;
    if (out_rc == nullptr) return false;

    struct wenkernel_vfs_attr a = {};
    const int grc = acl_get_attr(in, &a);
    if (grc != 0) {
        *out_rc = grc;
        return true;
    }
    /* Linux posix_acl_xattr_set → set_posix_acl 的属主门禁。 */
    if (a.uid != security::current_fsuid() && !security::current_has_cap(security::CAP_FOWNER)) {
        *out_rc = -WENKERNEL_EPERM;
        return true;
    }
    /* Linux posix_acl_from_xattr：空值或「版本头正确但 0 条目」都映射成 NULL ACL，
     * 等价于删除。先判这个，默认 ACL 落在非目录上时也按「空 = 成功」处理。 */
    bool empty = (size == 0);
    if (!empty && size == 4) {
        const uint8_t* p = (const uint8_t*)value;
        const uint32_t ver = p ? (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                                     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24)
                               : 0;
        if (ver == kAclVersion) empty = true;
    }
    if (is_default && a.type != WENKERNEL_NODE_DIR) {
        /* 删除非目录上的默认 ACL 是空操作，写入才是 EACCES（Linux 同）。 */
        *out_rc = empty ? 0 : -WENKERNEL_EACCES;
        return true;
    }
    if (empty) {
        /* 属性本来不存在也算成功。 */
        const int rr = acl_remove(in, name);
        *out_rc = (rr == -WENKERNEL_ENODATA) ? 0 : rr;
        return true;
    }
    if (value == nullptr || size < 4) {
        *out_rc = -WENKERNEL_EINVAL;
        return true;
    }
    /* Linux posix_acl_fix_xattr_common：版本不是 2 一律 -EOPNOTSUPP。 */
    if (rd32((const uint8_t*)value) != kAclVersion) {
        *out_rc = -WENKERNEL_EOPNOTSUPP;
        return true;
    }
    Acl acl;
    if (!acl_parse(value, size, &acl)) {
        *out_rc = -WENKERNEL_EINVAL;
        return true;
    }
    if (is_default) {
        /* 默认 ACL 只影响后续继承，不动当前 mode。 */
        *out_rc = acl_store(in, name, acl);
        return true;
    }
    if (a.type == WENKERNEL_NODE_SYMLINK) {
        /* 符号链接没有可判定的权限位（Linux 同样不落 ACL）。 */
        *out_rc = -WENKERNEL_EOPNOTSUPP;
        return true;
    }
    const uint32_t keep = a.mode & 07000u;
    uint32_t new_mode = acl_mode_of(a.mode & 0xF000u, acl) | keep;
    if (acl_is_equiv(acl)) {
        /* 与 mode 位等价：Linux 不落属性，只按 ACL 改写 mode。 */
        const int rr = acl_remove(in, kAclAccessName);
        if (rr != 0 && rr != -WENKERNEL_ENODATA) {
            *out_rc = rr;
            return true;
        }
        *out_rc = acl_set_mode_direct(in, new_mode);
        return true;
    }
    const int sr = acl_store(in, kAclAccessName, acl);
    if (sr != 0) {
        *out_rc = sr;
        return true;
    }
    *out_rc = acl_set_mode_direct(in, new_mode);
    return true;
}

int acl_removexattr(const Inode& in, const char* name) {
    bool is_default = false;
    if (!acl_is_name(name, &is_default)) return -WENKERNEL_EINVAL;
    struct wenkernel_vfs_attr a = {};
    const int grc = acl_get_attr(in, &a);
    if (grc != 0) return grc;
    if (a.uid != security::current_fsuid() && !security::current_has_cap(security::CAP_FOWNER)) {
        return -WENKERNEL_EPERM;
    }
    /* Linux set_posix_acl(type=DEFAULT, acl=NULL) 在非目录上直接返回 0。 */
    if (is_default && a.type != WENKERNEL_NODE_DIR) return 0;
    const int rr = acl_remove(in, name);
    /* Linux 的 ACL 删除不依赖属性是否存在（setfacl -b 对无 ACL 文件也成功）。 */
    return rr == -WENKERNEL_ENODATA ? 0 : rr;
}

void acl_chmod_sync(const Inode& in, uint32_t mode) {
    if (!in.sb || !in.sb->ops || !in.sb->ops->setxattr) return;
    Acl acl;
    if (acl_load(in, kAclAccessName, &acl) == 0) {
        acl_chmod_entries(acl, mode);
        (void)acl_store(in, kAclAccessName, acl);
    }
    if (in.type == WENKERNEL_NODE_DIR && acl_load(in, kAclDefaultName, &acl) == 0) {
        acl_chmod_entries(acl, mode);
        (void)acl_store(in, kAclDefaultName, acl);
    }
}

void acl_inherit_child(const char* parent_abs, const char* child_abs, bool is_dir) {
    if (parent_abs == nullptr || child_abs == nullptr) return;
    Inode pin;
    if (vfs_resolve_ex(parent_abs, &pin, true) != 0) return;
    Acl dacl;
    /* 绝大多数目录没有默认 ACL：这是唯一的常见早退路径。 */
    if (acl_load(pin, kAclDefaultName, &dacl) != 0) return;
    Inode cin;
    if (vfs_resolve_ex(child_abs, &cin, true) != 0) return;
    if (!cin.sb || !cin.sb->ops || !cin.sb->ops->setxattr) return;
    struct wenkernel_vfs_attr ca = {};
    if (acl_get_attr(cin, &ca) != 0) return;

    /* Linux posix_acl_create：先把默认 ACL 拷一份按创建 mode 求交，得到访问
     * ACL 与新 mode；等价时访问 ACL 不落属性（只留 mode）。 */
    Acl access = dacl;
    const uint32_t new_mode = acl_create(access, ca.mode);
    if (acl_is_equiv(access)) {
        const int rr = acl_remove(cin, kAclAccessName);
        if (rr != 0 && rr != -WENKERNEL_ENODATA && rr != -WENKERNEL_EOPNOTSUPP) {
            KWARN("acl", "inherit: remove access ACL on %s failed: %d", child_abs, rr);
        }
    } else {
        const int ar = acl_store(cin, kAclAccessName, access);
        if (ar != 0) {
            KWARN("acl", "inherit: access ACL store on %s failed: %d", child_abs, ar);
            return;
        }
    }
    /* 子目录把父目录的默认 ACL 原样再传一层下去（不受创建 mode 影响）。 */
    if (is_dir) {
        const int dr = acl_store(cin, kAclDefaultName, dacl);
        if (dr != 0) {
            KWARN("acl", "inherit: default ACL store on %s failed: %d", child_abs, dr);
            return;
        }
    }
    if (new_mode != ca.mode) (void)acl_set_mode_direct(cin, new_mode);
}

/* ------------------------------------------------------------------ */
/* 启动自测                                                            */
/* ------------------------------------------------------------------ */

namespace {

#if WENKERNEL_SELFTEST
int acl_selftest_entry(const Acl& acl, uint16_t tag, uint32_t id) {
    return acl_find_entry(acl, tag, id);
}
#endif /* WENKERNEL_SELFTEST */

bool acl_read_back(const char* path, Acl* out, uint64_t* out_len = nullptr,
                   uint64_t* out_raw_len = nullptr) {
    uint8_t buf[kAclMaxBytes];
    const int64_t n = vfs_getxattr(path, kAclAccessName, buf, sizeof(buf), true);
    if (n <= 0) return false;
    if (out_raw_len) *out_raw_len = (uint64_t)n;
    if (n > (int64_t)sizeof(buf)) return false;
    if (!acl_parse(buf, (uint64_t)n, out)) return false;
    if (out_len) *out_len = (uint64_t)n;
    return true;
}

} // namespace

#if WENKERNEL_SELFTEST
int acl_selftest(void) {
    const char* kFile = "/acl-sel.f";
    const char* kDir = "/acl-sel.d";
    const char* kSub = "/acl-sel.d/sub";
    const char* kChildFile = "/acl-sel.d/f";
    const char* kGrandFile = "/acl-sel.d/sub/g";

    int result = 1;
    bool ids_changed = false;
    Acl acl;
    Acl gacl;
    uint8_t raw[kAclMaxBytes];
    uint64_t raw_len = 0;
    int fd = -1;
    struct wenkernel_vfs_attr a = {};

/* 失败统一走 out（清理 + 还原凭证）。 */
#define ACL_FAIL(step, fmt, ...)                                                                   \
    do {                                                                                           \
        KERR("acl", "selftest step %s: " fmt, step, ##__VA_ARGS__);                                \
        result = 0;                                                                                \
        goto out;                                                                                  \
    } while (0)

    /* 清场：上一次中断可能留下同名节点。 */
    (void)vfs_unlink(kGrandFile);
    (void)vfs_unlink(kChildFile);
    (void)vfs_unlink(kSub);
    (void)vfs_rmdir(kDir);
    (void)vfs_unlink(kFile);

    /* ---- step 1：建被测文件 ---- */
    if (vfs_open(kFile, WENKERNEL_O_RDWR | WENKERNEL_O_CREAT, &fd) != 0) {
        ACL_FAIL("1", "create %s failed", kFile);
    }
    (void)vfs_close(fd);

    /* ---- step 2：写命名用户 ACL（USER_OBJ rw / USER:1000 rw / GROUP_OBJ r /
     *              MASK rw / OTHER ---），mode 必须变成 0660 ---- */
    acl.count = 5;
    acl.e[0] = {kAclUserObj, 6, kAclUndefinedId};
    acl.e[1] = {kAclUser, 6, 1000};
    acl.e[2] = {kAclGroupObj, 4, kAclUndefinedId};
    acl.e[3] = {kAclMask, 6, kAclUndefinedId};
    acl.e[4] = {kAclOther, 0, kAclUndefinedId};
    raw_len = acl_encode(acl, raw, sizeof(raw));
    if (raw_len == 0) ACL_FAIL("2", "encode failed");
    {
        const int rc = vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true);
        if (rc != 0) ACL_FAIL("2", "setxattr -> %d", rc);
    }

    /* ---- step 3：mode 由 ACL 推导（owner 6 | mask 6 | other 0） ---- */
    {
        const int src = vfs_stat(kFile, &a);
        if (src != 0 || (a.mode & 0777u) != 0660u) {
            ACL_FAIL("3", "mode want 0660 got 0%o (stat %d)", (unsigned)(a.mode & 0777u), src);
        }
    }

    /* ---- step 4：回读与写入字节一致（版本/顺序/编码往返） ---- */
    {
        uint8_t buf[kAclMaxBytes];
        const int64_t n = vfs_getxattr(kFile, kAclAccessName, buf, sizeof(buf), true);
        if (n != (int64_t)raw_len || !bytes_eq(buf, raw, raw_len)) {
            ACL_FAIL("4", "readback mismatch (len %lld want %llu)", (long long)n,
                     (unsigned long long)raw_len);
        }
    }

    /* ---- step 5~7：判定语义（需要任务凭证，内核线程下跳过） ---- */
    (void)sched::wenkernel_task_set_ids(1000, 1000, 1000, 1000);
    if (sched::wenkernel_task_get_euid() == 1000u) {
        ids_changed = true;
        /* step 5：命名用户 rw 放行、x 拒绝。 */
        if (vfs_access_path(kFile, 4) != 0 || vfs_access_path(kFile, 2) != 0) {
            ACL_FAIL("5", "named user rw denied");
        }
        if (vfs_access_path(kFile, 1) != -WENKERNEL_EACCES) {
            ACL_FAIL("5", "named user x not denied");
        }

        /* step 6：MASK 截断写入位（MASK=4 时命名用户只剩读）。 */
        (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
        ids_changed = false;
        acl.e[3].perm = 4;
        raw_len = acl_encode(acl, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) != 0) {
            ACL_FAIL("6", "set masked ACL failed");
        }
        if (vfs_stat(kFile, &a) != 0 || (a.mode & 0777u) != 0640u) {
            ACL_FAIL("6", "mode after mask want 0640 got 0%o", (unsigned)(a.mode & 0777u));
        }
        (void)sched::wenkernel_task_set_ids(1000, 1000, 1000, 1000);
        ids_changed = true;
        if (vfs_access_path(kFile, 4) != 0 || vfs_access_path(kFile, 2) != -WENKERNEL_EACCES) {
            ACL_FAIL("6", "MASK truncation wrong");
        }

        /* step 7：命名组判定（fsgid 50），组命中但权限不够不得回落 OTHER。 */
        (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
        ids_changed = false;
        gacl.count = 5;
        gacl.e[0] = {kAclUserObj, 6, kAclUndefinedId};
        gacl.e[1] = {kAclGroupObj, 0, kAclUndefinedId};
        gacl.e[2] = {kAclGroup, 6, 50};
        gacl.e[3] = {kAclMask, 6, kAclUndefinedId};
        gacl.e[4] = {kAclOther, 0, kAclUndefinedId};
        raw_len = acl_encode(gacl, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) != 0) {
            ACL_FAIL("7", "set group ACL failed");
        }
        (void)sched::wenkernel_task_set_ids(1000, 50, 1000, 50);
        ids_changed = true;
        if (vfs_access_path(kFile, 4) != 0 || vfs_access_path(kFile, 2) != 0) {
            ACL_FAIL("7", "named group rw denied");
        }
        if (vfs_access_path(kFile, 1) != -WENKERNEL_EACCES) {
            ACL_FAIL("7", "named group x not denied");
        }
        (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
        ids_changed = false;
        gacl.e[2].perm = 4; /* GROUP:50 只有读 */
        gacl.e[4].perm = 7; /* OTHER 放满，验证不回退 */
        raw_len = acl_encode(gacl, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) != 0) {
            ACL_FAIL("7", "set fallback ACL failed");
        }
        (void)sched::wenkernel_task_set_ids(1000, 50, 1000, 50);
        ids_changed = true;
        if (vfs_access_path(kFile, 2) != -WENKERNEL_EACCES) {
            ACL_FAIL("7", "group hit fell through to OTHER");
        }
        if (vfs_access_path(kFile, 4) != 0) {
            ACL_FAIL("7", "group read denied");
        }
        (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
        ids_changed = false;
    } else {
        (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
        KWARN("acl", "selftest: no task context, permission checks skipped");
    }

    /* ---- step 8：chmod 同步 ACL（USER_OBJ/MASK/OTHER 重写，命名条目不动） ---- */
    {
        /* 先恢复一个带命名组的 ACL（当前可能是 gacl）。 */
        raw_len = acl_encode(gacl, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) != 0) {
            ACL_FAIL("8", "restore group ACL failed");
        }
        struct wenkernel_vfs_setattr sa = {};
        sa.valid = WENKERNEL_ATTR_MODE;
        sa.mode = 0640;
        if (vfs_setattr(kFile, &sa, true) != 0) ACL_FAIL("8", "chmod failed");
        Acl back;
        if (!acl_read_back(kFile, &back)) ACL_FAIL("8", "ACL missing after chmod");
        const int uo = acl_find_tag(back, kAclUserObj);
        const int mk = acl_find_tag(back, kAclMask);
        const int ot = acl_find_tag(back, kAclOther);
        const int ng = acl_selftest_entry(back, kAclGroup, 50);
        if (uo < 0 || mk < 0 || ot < 0 || ng < 0) ACL_FAIL("8", "chmod sync dropped entries");
        if (back.e[uo].perm != 6 || back.e[mk].perm != 4 || back.e[ot].perm != 0 ||
            back.e[ng].perm != 4) {
            ACL_FAIL("8", "chmod sync values wrong (uo=%u mask=%u other=%u grp=%u)",
                     back.e[uo].perm, back.e[mk].perm, back.e[ot].perm, back.e[ng].perm);
        }
        if (vfs_stat(kFile, &a) != 0 || (a.mode & 0777u) != 0640u) {
            ACL_FAIL("8", "mode want 0640 got 0%o", (unsigned)(a.mode & 0777u));
        }
    }

    /* ---- step 9：与 mode 等价的 ACL 不落属性，只改 mode ---- */
    {
        Acl eq;
        eq.count = 3;
        eq.e[0] = {kAclUserObj, 6, kAclUndefinedId};
        eq.e[1] = {kAclGroupObj, 4, kAclUndefinedId};
        eq.e[2] = {kAclOther, 4, kAclUndefinedId};
        raw_len = acl_encode(eq, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) != 0) {
            ACL_FAIL("9", "set equivalent ACL failed");
        }
        if (vfs_getxattr(kFile, kAclAccessName, raw, sizeof(raw), true) != -WENKERNEL_ENODATA) {
            ACL_FAIL("9", "equivalent ACL was stored");
        }
        if (vfs_stat(kFile, &a) != 0 || (a.mode & 0777u) != 0644u) {
            ACL_FAIL("9", "mode want 0644 got 0%o", (unsigned)(a.mode & 0777u));
        }
    }

    /* ---- step 10：非法输入一律 -EINVAL / 默认 ACL 只能落目录 ---- */
    {
        Acl bad;
        bad.count = 5;
        bad.e[0] = {kAclUserObj, 6, kAclUndefinedId};
        bad.e[1] = {kAclUser, 6, 1000};
        bad.e[2] = {kAclGroupObj, 4, kAclUndefinedId};
        bad.e[3] = {kAclOther, 0, kAclUndefinedId}; /* 缺 MASK */
        bad.e[4] = {kAclOther, 0, kAclUndefinedId}; /* 且 OTHER 重复 */
        raw_len = acl_encode(bad, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) != -WENKERNEL_EINVAL) {
            ACL_FAIL("10a", "missing MASK accepted");
        }
        Acl over;
        over.count = 3;
        over.e[0] = {kAclUserObj, 6, kAclUndefinedId};
        over.e[1] = {kAclGroupObj, 4, kAclUndefinedId};
        over.e[2] = {kAclOther, 4, kAclUndefinedId};
        raw_len = acl_encode(over, raw, sizeof(raw));
        raw[0] = 1; /* version != 2 → Linux 返回 EOPNOTSUPP */
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) !=
            -WENKERNEL_EOPNOTSUPP) {
            ACL_FAIL("10b", "bad version accepted");
        }
        over.e[0].perm = 8; /* perm 越界 */
        raw_len = acl_encode(over, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true) != -WENKERNEL_EINVAL) {
            ACL_FAIL("10c", "perm 8 accepted");
        }
        over.e[0].perm = 7;
        raw_len = acl_encode(over, raw, sizeof(raw));
        if (vfs_setxattr(kFile, kAclDefaultName, raw, raw_len, 0, true) != -WENKERNEL_EACCES) {
            ACL_FAIL("10d", "default ACL on file accepted");
        }
        /* 版本头 + 0 条目等价于删除（Linux posix_acl_from_xattr 的 NULL 分支）。 */
        acl.e[3].perm = 4;
        raw_len = acl_encode(acl, raw, sizeof(raw));
        (void)vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true);
        uint8_t hdr[4] = {2, 0, 0, 0};
        if (vfs_setxattr(kFile, kAclAccessName, hdr, sizeof(hdr), 0, true) != 0) {
            ACL_FAIL("10e", "empty-ACL header removal failed");
        }
        if (vfs_getxattr(kFile, kAclAccessName, raw, sizeof(raw), true) != -WENKERNEL_ENODATA) {
            ACL_FAIL("10e", "empty-ACL header did not remove attribute");
        }
    }

    /* ---- step 11：非属主写 ACL 必须 -EPERM（即便有写权限） ---- */
    {
        struct wenkernel_vfs_setattr sa = {};
        sa.valid = WENKERNEL_ATTR_MODE;
        sa.mode = 0666;
        if (vfs_setattr(kFile, &sa, true) != 0) ACL_FAIL("11", "chmod 0666 failed");
        (void)sched::wenkernel_task_set_ids(1000, 1000, 1000, 1000);
        if (sched::wenkernel_task_get_euid() == 1000u) {
            ids_changed = true;
            Acl small;
            small.count = 3;
            small.e[0] = {kAclUserObj, 6, kAclUndefinedId};
            small.e[1] = {kAclGroupObj, 4, kAclUndefinedId};
            small.e[2] = {kAclOther, 4, kAclUndefinedId};
            raw_len = acl_encode(small, raw, sizeof(raw));
            const int rc = vfs_setxattr(kFile, kAclAccessName, raw, raw_len, 0, true);
            (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
            ids_changed = false;
            if (rc != -WENKERNEL_EPERM) {
                ACL_FAIL("11", "non-owner setxattr -> %d (want EPERM)", rc);
            }
        }
    }

    /* ---- step 12：默认 ACL 继承（文件按创建 mode 求交，目录再传一层） ---- */
    {
        if (vfs_mkdir_mode(kDir, 0755) != 0) ACL_FAIL("12", "mkdir %s failed", kDir);
        Acl dflt;
        dflt.count = 5;
        dflt.e[0] = {kAclUserObj, 7, kAclUndefinedId};
        dflt.e[1] = {kAclUser, 6, 1000};
        dflt.e[2] = {kAclGroupObj, 5, kAclUndefinedId};
        dflt.e[3] = {kAclMask, 6, kAclUndefinedId};
        dflt.e[4] = {kAclOther, 5, kAclUndefinedId};
        raw_len = acl_encode(dflt, raw, sizeof(raw));
        if (vfs_setxattr(kDir, kAclDefaultName, raw, raw_len, 0, true) != 0) {
            ACL_FAIL("12", "set default ACL failed");
        }

        /* 新文件 0644：USER_OBJ 7→6、MASK 6→4、OTHER 5→4，命名条目权限不变。 */
        {
            const long cfd =
                wenkernel_vfs_open(kChildFile, WENKERNEL_O_WRONLY | WENKERNEL_O_CREAT, 0644);
            if (cfd < 0) ACL_FAIL("12", "create %s -> %ld", kChildFile, cfd);
            (void)vfs_close((int)cfd);
        }
        Acl back;
        if (!acl_read_back(kChildFile, &back)) ACL_FAIL("12", "inherited access ACL missing");
        {
            const int uo = acl_find_tag(back, kAclUserObj);
            const int nu = acl_selftest_entry(back, kAclUser, 1000);
            const int go = acl_find_tag(back, kAclGroupObj);
            const int mk = acl_find_tag(back, kAclMask);
            const int ot = acl_find_tag(back, kAclOther);
            if (uo < 0 || nu < 0 || go < 0 || mk < 0 || ot < 0) {
                ACL_FAIL("12", "inherited ACL lost entries");
            }
            if (back.e[uo].perm != 6 || back.e[nu].perm != 6 || back.e[go].perm != 5 ||
                back.e[mk].perm != 4 || back.e[ot].perm != 4) {
                ACL_FAIL("12", "inherited entries wrong (uo=%u u=%u go=%u m=%u o=%u)",
                         back.e[uo].perm, back.e[nu].perm, back.e[go].perm, back.e[mk].perm,
                         back.e[ot].perm);
            }
        }
        if (vfs_stat(kChildFile, &a) != 0 || (a.mode & 0777u) != 0644u) {
            ACL_FAIL("12", "child mode want 0644 got 0%o", (unsigned)(a.mode & 0777u));
        }

        /* 新目录 0755：访问 ACL 同样求交（mode 变 0745），默认 ACL 原样再传。 */
        if (vfs_mkdir_mode(kSub, 0755) != 0) ACL_FAIL("12", "mkdir %s failed", kSub);
        {
            uint8_t dbuf[kAclMaxBytes];
            const int64_t dn = vfs_getxattr(kSub, kAclDefaultName, dbuf, sizeof(dbuf), true);
            if (dn != (int64_t)raw_len || !bytes_eq(dbuf, raw, raw_len)) {
                ACL_FAIL("12", "default ACL not propagated (len %lld want %llu)", (long long)dn,
                         (unsigned long long)raw_len);
            }
        }
        if (vfs_stat(kSub, &a) != 0 || (a.mode & 0777u) != 0745u) {
            ACL_FAIL("12", "sub dir mode want 0745 got 0%o", (unsigned)(a.mode & 0777u));
        }

        /* 孙文件 0600：MASK 被 0 截断，命名用户即使条目是 6 也没有读权限。 */
        {
            const long gfd =
                wenkernel_vfs_open(kGrandFile, WENKERNEL_O_WRONLY | WENKERNEL_O_CREAT, 0600);
            if (gfd < 0) ACL_FAIL("12", "create %s -> %ld", kGrandFile, gfd);
            (void)vfs_close((int)gfd);
        }
        if (!acl_read_back(kGrandFile, &back)) ACL_FAIL("12", "grandchild ACL missing");
        {
            const int nu = acl_selftest_entry(back, kAclUser, 1000);
            const int mk = acl_find_tag(back, kAclMask);
            if (nu < 0 || mk < 0 || back.e[nu].perm != 6 || back.e[mk].perm != 0) {
                ACL_FAIL("12", "grandchild ACL wrong (u=%d m=%d)",
                         nu < 0 ? -1 : (int)back.e[nu].perm, mk < 0 ? -1 : (int)back.e[mk].perm);
            }
        }
        if (vfs_stat(kGrandFile, &a) != 0 || (a.mode & 0777u) != 0600u) {
            ACL_FAIL("12", "grandchild mode want 0600 got 0%o", (unsigned)(a.mode & 0777u));
        }
        (void)sched::wenkernel_task_set_ids(1000, 1000, 1000, 1000);
        if (sched::wenkernel_task_get_euid() == 1000u) {
            ids_changed = true;
            if (vfs_access_path(kGrandFile, 4) != -WENKERNEL_EACCES) {
                ACL_FAIL("12", "grandchild read not denied by MASK 0");
            }
            (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
            ids_changed = false;
        }
    }

    /* ---- step 13：删除 ACL 后回退到 mode 位 ---- */
    {
        if (vfs_removexattr(kChildFile, kAclAccessName, true) != 0) {
            ACL_FAIL("13", "removexattr failed");
        }
        if (vfs_getxattr(kChildFile, kAclAccessName, raw, sizeof(raw), true) !=
            -WENKERNEL_ENODATA) {
            ACL_FAIL("13", "ACL still present after removexattr");
        }
    }

out:
    if (ids_changed) (void)sched::wenkernel_task_set_ids(0, 0, 0, 0);
    (void)vfs_unlink(kGrandFile);
    (void)vfs_unlink(kChildFile);
    (void)vfs_rmdir(kSub);
    (void)vfs_rmdir(kDir);
    (void)vfs_unlink(kFile);
    return result;
#undef ACL_FAIL
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::vfs
