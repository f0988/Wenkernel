/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/security/landlock.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/sched/task.h"

#define LANDLOCK_MOD "sec"

/*
 * M13：Landlock 实现。
 *
 * 两层对象：
 *  - LandlockRuleset：用户态通过 fd 持有的候选规则集（可反复 add_rule）；
 *  - Domain：restrict_self 之后挂到任务上的不可变域，可嵌套（parent 链）。
 *
 * 规则用「绝对路径前缀 → 允许访问位」表示，匹配取最长前缀。
 * 之所以不用 inode 祖先链：本内核没有 bind mount，也不支持跨目录硬链接
 * 之外的路径别名，前缀语义与祖先链在本实现内等价，且不需要额外的 inode
 * 到规则的反向索引。（偏差已记文档。）
 */

namespace wenkernel::security {

namespace {

using sched::Task;

struct Rule {
    char path[LL_PATH_MAX];
    uint32_t allowed;
};

} // namespace

/* ruleset 的完整定义（头文件只前置声明，用户态不直接触碰其布局）。 */
struct LandlockRuleset {
    bool used;
    int refs;
    uint32_t handled;
    int nrules;
    Rule rules[LL_MAX_RULES];
};

namespace {

LandlockRuleset g_rulesets[LL_MAX_RULESETS];

struct Domain {
    bool used;
    int refs;
    Domain* parent;
    uint32_t handled;
    int nrules;
    Rule rules[LL_MAX_RULES];
};

Domain g_domains[LL_MAX_RULESETS * 2];
int g_domain_used;

volatile int g_lock;

void lock() {
    while (__atomic_test_and_set(&g_lock, __ATOMIC_ACQUIRE)) {
    }
}

void unlock() { __atomic_clear(&g_lock, __ATOMIC_RELEASE); }

/* ---- 小工具（无 libc） ---- */
unsigned s_len(const char* s, unsigned cap) {
    unsigned n = 0;
    while (n < cap && s[n]) ++n;
    return n;
}

void s_copy(char* dst, const char* src, unsigned cap) {
    unsigned i = 0;
    for (; i + 1 < cap && src[i]; ++i) dst[i] = src[i];
    dst[i] = 0;
}

bool path_has_prefix(const char* path, const char* prefix) {
    /* prefix 必须是 path 的目录前缀：相等，或 prefix 后紧跟 '/'。 */
    const unsigned pl = s_len(prefix, LL_PATH_MAX);
    if (pl == 0) return false;
    if (pl == 1 && prefix[0] == '/') return true; /* 根包含一切 */
    const unsigned tl = s_len(path, LL_PATH_MAX);
    if (tl < pl) return false;
    for (unsigned i = 0; i < pl; ++i) {
        if (path[i] != prefix[i]) return false;
    }
    if (tl == pl) return true;
    return path[pl] == '/';
}

/* 对单个域求判定：0 放行，-WENKERNEL_EACCES 拒绝。 */
int check_domain(const Domain* d, const char* abs_path, uint32_t access) {
    const uint32_t need = access & d->handled;
    if (need == 0) return 0;

    int best = -1;
    unsigned best_len = 0;
    for (int i = 0; i < d->nrules; ++i) {
        if (!path_has_prefix(abs_path, d->rules[i].path)) continue;
        const unsigned len = s_len(d->rules[i].path, LL_PATH_MAX);
        if (best < 0 || len > best_len) {
            best = i;
            best_len = len;
        }
    }
    const uint32_t allowed = (best < 0) ? 0u : d->rules[best].allowed;
    if ((need & ~allowed) != 0) return -WENKERNEL_EACCES;
    return 0;
}

Domain* domain_alloc() {
    lock();
    Domain* d = nullptr;
    for (int i = 0; i < LL_MAX_RULESETS * 2; ++i) {
        if (!g_domains[i].used) {
            d = &g_domains[i];
            d->used = true;
            d->refs = 1;
            d->parent = nullptr;
            d->handled = 0;
            d->nrules = 0;
            g_domain_used++;
            break;
        }
    }
    unlock();
    return d;
}

void domain_put(Domain* d) {
    while (d) {
        lock();
        const int left = --d->refs;
        if (left > 0) {
            unlock();
            return;
        }
        Domain* parent = d->parent;
        d->used = false;
        d->parent = nullptr;
        d->nrules = 0;
        g_domain_used--;
        unlock();
        d = parent;
    }
}

} // namespace

/* ---- ruleset 面 ---- */
LandlockRuleset* landlock_create_ruleset(const LandlockRulesetAttr* attr, uint64_t size,
                                         uint32_t flags) {
    (void)flags;
    if (!attr) return nullptr;
    if (size < sizeof(uint64_t)) return nullptr;
    /* 只支持文件系统访问位；网络与 scoped 必须为 0。 */
    if (size >= sizeof(LandlockRulesetAttr)) {
        if (attr->handled_access_net != 0 || attr->scoped != 0) return nullptr;
    }
    if ((attr->handled_access_fs & ~static_cast<uint64_t>(LL_FS_ALL)) != 0) return nullptr;
    if (attr->handled_access_fs == 0) return nullptr; /* 空规则集无意义，Linux 也拒绝 */

    lock();
    LandlockRuleset* rs = nullptr;
    for (int i = 0; i < LL_MAX_RULESETS; ++i) {
        if (!g_rulesets[i].used) {
            rs = &g_rulesets[i];
            rs->used = true;
            rs->refs = 1;
            rs->handled = static_cast<uint32_t>(attr->handled_access_fs);
            rs->nrules = 0;
            break;
        }
    }
    unlock();
    return rs;
}

int landlock_add_rule(LandlockRuleset* rs, int rule_type, const LandlockPathBeneathAttr* attr,
                      uint32_t flags) {
    (void)flags;
    if (!rs || !rs->used || !attr) return -WENKERNEL_EINVAL;
    if (rule_type != LANDLOCK_RULE_PATH_BENEATH) return -WENKERNEL_EINVAL;
    /* 允许位必须是规则集声明过的子集，Linux 同款。 */
    if ((static_cast<uint32_t>(attr->allowed_access) & ~rs->handled) != 0) return -WENKERNEL_EINVAL;
    if (rs->nrules >= LL_MAX_RULES) return -WENKERNEL_ENOSPC;

    char buf[LL_PATH_MAX];
    const int64_t n = wenkernel::vfs::vfs_fd_path(attr->parent_fd, buf, sizeof(buf));
    if (n < 0) return static_cast<int>(n);

    char norm[LL_PATH_MAX];
    if (wenkernel_vfs_normalize(buf, norm, sizeof(norm)) != 0) return -WENKERNEL_EINVAL;

    lock();
    s_copy(rs->rules[rs->nrules].path, norm, LL_PATH_MAX);
    rs->rules[rs->nrules].allowed = static_cast<uint32_t>(attr->allowed_access);
    rs->nrules++;
    unlock();
    return 0;
}

int landlock_restrict_self(LandlockRuleset* rs, uint32_t flags) {
    (void)flags;
    Task* t = sched::current();
    if (!t) return -WENKERNEL_EPERM;
    if (!rs || !rs->used) return -WENKERNEL_EINVAL;
    if (rs->nrules == 0) return -WENKERNEL_EINVAL; /* 无规则的域没有意义 */
    if (!t->no_new_privs) return -WENKERNEL_EPERM; /* Linux 要求先置 no_new_privs */

    Domain* d = domain_alloc();
    if (!d) return -WENKERNEL_ENOSPC;
    d->handled = rs->handled;
    lock();
    for (int i = 0; i < rs->nrules; ++i) {
        s_copy(d->rules[i].path, rs->rules[i].path, LL_PATH_MAX);
        d->rules[i].allowed = rs->rules[i].allowed;
    }
    d->nrules = rs->nrules;
    unlock();
    d->parent = static_cast<Domain*>(t->landlock_dom);
    t->landlock_dom = d;
    return 0;
}

void landlock_ruleset_put(LandlockRuleset* rs) {
    if (!rs) return;
    lock();
    if (--rs->refs <= 0) {
        rs->used = false;
        rs->refs = 0;
        rs->nrules = 0;
    }
    unlock();
}

/* ---- 强制点 ---- */
int landlock_check(const char* abs_path, uint32_t access) {
    Task* t = sched::current();
    if (!t || !t->landlock_dom) return 0;
    if (!abs_path || !abs_path[0]) return 0;
    for (const Domain* d = static_cast<const Domain*>(t->landlock_dom); d; d = d->parent) {
        const int rc = check_domain(d, abs_path, access);
        if (rc != 0) return rc;
    }
    return 0;
}

bool landlock_current_restricted() {
    Task* t = sched::current();
    return t && t->landlock_dom;
}

/* ---- 生命周期 ---- */
void landlock_task_fork(const Task* parent, Task* t) {
    Domain* d = parent ? static_cast<Domain*>(parent->landlock_dom) : nullptr;
    if (!d) return;
    for (Domain* p = d; p; p = p->parent) {
        lock();
        p->refs++;
        unlock();
    }
    t->landlock_dom = d;
}

void landlock_task_release(Task* t) {
    if (!t || !t->landlock_dom) return;
    domain_put(static_cast<Domain*>(t->landlock_dom));
    t->landlock_dom = nullptr;
}

/* ---- 自测 ---- */
#if WENKERNEL_SELFTEST
bool landlock_selftest() {
    bool ok = true;

    Domain d{};
    d.used = true;
    d.refs = 1;
    d.handled = LL_FS_WRITE_FILE | LL_FS_MAKE_REG | LL_FS_READ_FILE;
    d.nrules = 2;
    s_copy(d.rules[0].path, "/tmp", LL_PATH_MAX);
    d.rules[0].allowed = LL_FS_READ_FILE | LL_FS_WRITE_FILE;
    s_copy(d.rules[1].path, "/tmp/ro", LL_PATH_MAX);
    d.rules[1].allowed = LL_FS_READ_FILE;

    /* 最长前缀优先：/tmp/ro/a.txt 只读到 /tmp/ro 的规则。 */
    if (check_domain(&d, "/tmp/a.txt", LL_FS_WRITE_FILE) != 0) {
        KERR(LANDLOCK_MOD, "selftest: /tmp write should be allowed");
        ok = false;
    }
    if (check_domain(&d, "/tmp/ro/a.txt", LL_FS_WRITE_FILE) != -WENKERNEL_EACCES) {
        KERR(LANDLOCK_MOD, "selftest: /tmp/ro write should be denied");
        ok = false;
    }
    if (check_domain(&d, "/tmp/ro/a.txt", LL_FS_READ_FILE) != 0) {
        KERR(LANDLOCK_MOD, "selftest: /tmp/ro read should be allowed");
        ok = false;
    }
    /* 规则外路径：handled 位全拒。 */
    if (check_domain(&d, "/etc/passwd", LL_FS_WRITE_FILE) != -WENKERNEL_EACCES) {
        KERR(LANDLOCK_MOD, "selftest: /etc/passwd write should be denied");
        ok = false;
    }
    /* 未 handled 的位不参与判定（由 DAC 决定）。 */
    if (check_domain(&d, "/etc/passwd", LL_FS_EXECUTE) != 0) {
        KERR(LANDLOCK_MOD, "selftest: unhandled bit must not be judged");
        ok = false;
    }
    /* 前缀必须是目录边界：/tmpx 不是 /tmp 的子路径。 */
    if (check_domain(&d, "/tmpx", LL_FS_WRITE_FILE) != -WENKERNEL_EACCES) {
        KERR(LANDLOCK_MOD, "selftest: prefix must honour path boundary");
        ok = false;
    }
    /* 根规则包含一切。 */
    if (!path_has_prefix("/a/b", "/") || path_has_prefix("/abc", "/ab")) {
        KERR(LANDLOCK_MOD, "selftest: root/prefix matching wrong");
        ok = false;
    }
    /* 嵌套域：父域放行、子域拒绝时最终必须拒绝。 */
    Domain child{};
    child.used = true;
    child.refs = 1;
    child.handled = LL_FS_WRITE_FILE;
    child.nrules = 1;
    s_copy(child.rules[0].path, "/tmp", LL_PATH_MAX);
    child.rules[0].allowed = 0;
    child.parent = &d;
    bool denied = false;
    for (const Domain* p = &child; p; p = p->parent) {
        if (check_domain(p, "/tmp/a.txt", LL_FS_WRITE_FILE) != 0) {
            denied = true;
            break;
        }
    }
    if (!denied) {
        KERR(LANDLOCK_MOD, "selftest: nested domain must tighten");
        ok = false;
    }

    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::security

/* ---- C 桥 ---- */
extern "C" void* wenkernel_sec_landlock_create(const void* attr, unsigned long long size,
                                           unsigned flags) {
    return wenkernel::security::landlock_create_ruleset(
        static_cast<const wenkernel::security::LandlockRulesetAttr*>(attr), size, flags);
}

extern "C" int wenkernel_sec_landlock_add_rule(void* rs, int rule_type, const void* attr,
                                           unsigned flags) {
    return wenkernel::security::landlock_add_rule(
        static_cast<wenkernel::security::LandlockRuleset*>(rs), rule_type,
        static_cast<const wenkernel::security::LandlockPathBeneathAttr*>(attr), flags);
}

extern "C" int wenkernel_sec_landlock_restrict(void* rs, unsigned flags) {
    return wenkernel::security::landlock_restrict_self(
        static_cast<wenkernel::security::LandlockRuleset*>(rs), flags);
}

extern "C" void wenkernel_sec_landlock_put(void* rs) {
    wenkernel::security::landlock_ruleset_put(static_cast<wenkernel::security::LandlockRuleset*>(rs));
}

extern "C" int wenkernel_sec_landlock_check(const char* abs_path, unsigned access) {
    return wenkernel::security::landlock_check(abs_path, access);
}


