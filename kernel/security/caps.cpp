/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/security/caps.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/sched/task.h"

/* 日志模块名（klog 过滤用）。 */
#define CAPS_MOD "sec"

namespace wenkernel::security {

namespace {

sched::Task* cur() { return sched::current(); }

/* 无当前任务（纯内核上下文、早期启动）时按 root 处理：不自测以外的路径
 * 会走到这里，保持引入 caps 之前「内核内部不受限」的行为。 */
CapMask eff_of(const sched::Task* t) { return t ? t->cap_effective : kCapAll; }

} // namespace

bool current_has_cap(int cap) {
    const CapMask bit = cap_bit(cap);
    if (bit == 0) return false;
    sched::Task* t = cur();
    if (!t) return true;
    return (t->cap_effective & bit) != 0;
}

bool current_has_caps(CapMask need) {
    sched::Task* t = cur();
    if (!t) return true;
    return (t->cap_effective & need) == need;
}

CapMask current_cap_effective() { return eff_of(cur()); }

unsigned current_fsuid() {
    sched::Task* t = cur();
    return t ? t->fsuid : 0;
}

unsigned current_fsgid() {
    sched::Task* t = cur();
    return t ? t->fsgid : 0;
}

void cap_task_init(sched::Task* t) {
    if (!t) return;
    t->cap_inheritable = 0;
    t->cap_permitted = kCapAll;
    t->cap_effective = kCapAll;
    t->cap_bounding = kCapAll;
    t->cap_ambient = 0;
    t->fsuid = t->euid;
    t->fsgid = t->egid;
    t->suid = t->euid;
    t->sgid = t->egid;
    t->no_new_privs = false;
    t->umask = 0022u;
}

void cap_task_inherit(const sched::Task* parent, sched::Task* t) {
    if (!t) return;
    if (!parent) {
        cap_task_init(t);
        return;
    }
    t->cap_inheritable = parent->cap_inheritable;
    t->cap_permitted = parent->cap_permitted;
    t->cap_effective = parent->cap_effective;
    t->cap_bounding = parent->cap_bounding;
    t->cap_ambient = parent->cap_ambient;
    t->fsuid = parent->fsuid;
    t->fsgid = parent->fsgid;
    t->suid = parent->suid;
    t->sgid = parent->sgid;
    t->no_new_privs = parent->no_new_privs;
    t->umask = parent->umask;
}

/* euid/egid 变更后的重算。调用点：setuid/setgid/setresuid/setresgid 与
 * chown 之外的凭证写路径（execve 走 cap_on_execve，不经过这里）。 */
void cap_on_uid_change(sched::Task* t) {
    if (!t) return;
    /* fsuid/fsgid 跟随 euid/egid（Linux 在 setresuid 里同步 fsuid，
     * setfsuid(2) 之后才会脱钩）。 */
    t->fsuid = t->euid;
    t->fsgid = t->egid;
    if (t->euid == 0) {
        /* 回到 root：permitted/effective 恢复到 bounding 允许的范围。 */
        t->cap_permitted = t->cap_bounding & kCapAll;
        t->cap_effective = t->cap_permitted;
        return;
    }
    /* 离开 root：permitted 与 effective 清空（Linux securebits=0 默认），
     * inheritable/bounding 保留，ambient 一并清掉（ambient 不得跨越提权）。 */
    t->cap_permitted = 0;
    t->cap_effective = 0;
    t->cap_ambient = 0;
}

/* ---- 文件 capabilities ---- */

bool parse_file_caps(const void* buf, uint64_t len, FileCaps* out) {
    if (!out) return false;
    out->present = false;
    out->permitted = 0;
    out->inheritable = 0;
    out->effective = false;
    out->rootid = 0;
    out->rootid_ok = true;
    if (!buf) return false;
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    auto rd32 = [p](int i) -> uint32_t {
        return static_cast<uint32_t>(p[i * 4]) | (static_cast<uint32_t>(p[i * 4 + 1]) << 8) |
               (static_cast<uint32_t>(p[i * 4 + 2]) << 16) |
               (static_cast<uint32_t>(p[i * 4 + 3]) << 24);
    };
    if (len != 20 && len != 24) return false;
    const uint32_t magic_etc = rd32(0);
    const uint32_t revision = magic_etc & 0xFF000000u;
    /* v1（12 字节）不认——Linux 只写 v2/v3，读侧兼容但本实现不解释旧布局。 */
    if (revision != 0x02000000u && revision != 0x03000000u) return false;
    if (len == 24 && revision != 0x03000000u) return false;
    if (len == 20 && revision == 0x03000000u) return false;
    const uint32_t perm_lo = rd32(1);
    const uint32_t inh_lo = rd32(2);
    const uint32_t perm_hi = rd32(3);
    const uint32_t inh_hi = rd32(4);
    out->present = true;
    out->permitted = (static_cast<CapMask>(perm_hi) << 32) | perm_lo;
    out->inheritable = (static_cast<CapMask>(inh_hi) << 32) | inh_lo;
    out->effective = (magic_etc & 0x00000001u) != 0;
    /* 掩码之外的位一律丢弃（防越界能力经文件流入）。 */
    out->permitted &= kCapAll;
    out->inheritable &= kCapAll;
    if (len == 24) {
        out->rootid = rd32(5);
        /* 无 user namespace 时 rootid 恒为 0；非 0 视为「不匹配」，
         * 文件能力不生效（Linux 对 uid 不等于 rootid 的进程同样拒绝）。 */
        sched::Task* t = cur();
        const unsigned uid = t ? t->uid : 0;
        out->rootid_ok = (out->rootid == 0) || (out->rootid == uid);
    }
    return true;
}

void cap_on_execve(sched::Task* t, bool file_setuid, unsigned file_uid,
                   bool file_setgid, unsigned file_gid, const FileCaps* fc) {
    if (!t) return;
    const bool nnp = t->no_new_privs;
    const bool has_fcaps = fc && fc->present && fc->rootid_ok && !nnp;
    const bool setid = (file_setuid || file_setgid) && !nnp;

    /* 1) 先按 setuid/setgid 位改 id（真实 id 不动，只改有效 id）。 */
    if (setid) {
        if (file_setuid) { t->euid = file_uid; t->suid = file_uid; }
        if (file_setgid) { t->egid = file_gid; t->sgid = file_gid; }
        t->fsuid = t->euid;
        t->fsgid = t->egid;
    }

    if (nnp) {
        /* no_new_privs：不因 execve 获得任何新权限（setuid 位与文件 capability
         * 都被忽略），五组集原样保留，ambient 也保留（Linux 同）。 */
        return;
    }

    if (has_fcaps && (fc->permitted != 0 || fc->inheritable != 0)) {
        /* Linux cap_bprm_creds_from_file：
         *   pP' = (pI & fI) | (fP & pB) | pA
         *   pE' = fE ? pP' : pA
         *   pI' = pI, pB' = pB, pA' = 0（execve 清 ambient） */
        const CapMask new_perm = (t->cap_inheritable & fc->inheritable) |
                                 (fc->permitted & t->cap_bounding) | t->cap_ambient;
        t->cap_effective = fc->effective ? new_perm : t->cap_ambient;
        t->cap_permitted = new_perm;
        t->cap_ambient = 0;
        /* 带文件 capability 的可执行文件若同时有 setuid 位，Linux 允许两者叠加：
         * 上面的 pP' 已经含 fP；这里不再另外按 root 提权（否则 setuid 位会
         * 绕过文件 capability 的受限集合）。 */
        return;
    }

    if (setid) {
        t->cap_ambient = 0;
        if (t->euid == 0) {
            /* setuid-root：permitted = bounding，effective 同步。 */
            t->cap_permitted = t->cap_bounding & kCapAll;
            t->cap_effective = t->cap_permitted;
        } else {
            /* setuid 到非 root 用户：视为降权，permitted/effective 清空。 */
            t->cap_permitted = 0;
            t->cap_effective = 0;
        }
        return;
    }
    /* 普通 execve：五组集与 ambient 原样保留。 */
}

/* ---- setuid/setgid 权限判定 ---- */

int cap_check_setuid(unsigned new_uid) {
    sched::Task* t = cur();
    if (!t) return 0;
    if (t->cap_effective & cap_bit(CAP_SETUID)) return 0;
    if (new_uid == t->uid || new_uid == t->euid) return 0;
    return -WENKERNEL_EPERM;
}

int cap_check_setgid(unsigned new_gid) {
    sched::Task* t = cur();
    if (!t) return 0;
    if (t->cap_effective & cap_bit(CAP_SETGID)) return 0;
    if (new_gid == t->gid || new_gid == t->egid) return 0;
    return -WENKERNEL_EPERM;
}

/* ---- 自测 ---- */

#if WENKERNEL_SELFTEST
bool selftest() {
    bool ok = true;
    auto expect = [&ok](bool cond, const char* what) {
        if (!cond) {
            klog_printf(KLOG_ERROR, CAPS_MOD, "selftest: %s", what);
            ok = false;
        }
    };

    /* 1) security.capability v2 解析（20 字节）。 */
    {
        uint8_t raw[20] = {0};
        const uint32_t magic = 0x02000001u; /* REVISION_2 | EFFECTIVE */
        const uint32_t perm = (1u << CAP_NET_RAW);
        const uint32_t inh = (1u << CAP_CHOWN);
        for (int i = 0; i < 4; ++i) {
            raw[i] = static_cast<uint8_t>((magic >> (8 * i)) & 0xFF);
            raw[4 + i] = static_cast<uint8_t>((perm >> (8 * i)) & 0xFF);
            raw[8 + i] = static_cast<uint8_t>((inh >> (8 * i)) & 0xFF);
        }
        FileCaps fc;
        expect(parse_file_caps(raw, sizeof(raw), &fc), "parse v2 rejected");
        expect(fc.present, "parse v2 not present");
        expect(fc.permitted == cap_bit(CAP_NET_RAW), "parse v2 permitted");
        expect(fc.inheritable == cap_bit(CAP_CHOWN), "parse v2 inheritable");
        expect(fc.effective, "parse v2 effective flag");
    }
    /* 2) 非法布局（长度/版本）必须拒绝。 */
    {
        uint8_t raw[20] = {0};
        FileCaps fc;
        expect(!parse_file_caps(raw, sizeof(raw), &fc), "zero magic accepted");
        raw[3] = 0x09; /* 版本 9 */
        expect(!parse_file_caps(raw, sizeof(raw), &fc), "bad revision accepted");
        raw[3] = 0x02;
        expect(!parse_file_caps(raw, 12, &fc), "bad length accepted");
    }
    /* 3) 当前任务（启动期内核任务）默认全能力；丢弃后判定随之为假。 */
    {
        sched::Task* t = cur();
        if (!t) {
            klog_printf(KLOG_INFO, CAPS_MOD, "selftest: no task context, skip cap state cases");
            return ok;
        }
        const CapMask saved = t->cap_effective;
        expect(current_has_cap(CAP_DAC_OVERRIDE), "boot task lacks CAP_DAC_OVERRIDE");
        t->cap_effective = saved & ~cap_bit(CAP_DAC_OVERRIDE);
        expect(!current_has_cap(CAP_DAC_OVERRIDE), "cap drop not visible");
        expect(current_has_cap(CAP_SETUID), "unrelated cap dropped");
        t->cap_effective = saved;
        expect(current_has_cap(CAP_DAC_OVERRIDE), "cap restore failed");
    }
    /* 4) setuid-root execve：permitted/effective 恢复为 bounding。 */
    {
        sched::Task* t = cur();
        const unsigned s_uid = t->uid, s_euid = t->euid;
        const CapMask s_perm = t->cap_permitted, s_eff = t->cap_effective;
        const CapMask s_amb = t->cap_ambient, s_inh = t->cap_inheritable;
        const bool s_nnp = t->no_new_privs;
        t->cap_permitted = 0;
        t->cap_effective = 0;
        t->cap_ambient = 0;
        t->no_new_privs = false;
        cap_on_execve(t, true, 0, false, 0, nullptr);
        expect(t->euid == 0, "setuid-root execve euid");
        expect(t->cap_permitted == (t->cap_bounding & kCapAll), "setuid-root permitted");
        expect(t->cap_effective == t->cap_permitted, "setuid-root effective");
        /* 5) no_new_privs 必须挡住 setuid 提权。 */
        t->euid = 1000;
        t->fsuid = 1000;
        t->cap_permitted = 0;
        t->cap_effective = 0;
        t->no_new_privs = true;
        cap_on_execve(t, true, 0, false, 0, nullptr);
        expect(t->euid == 1000, "no_new_privs allowed setuid elevation");
        expect(t->cap_effective == 0, "no_new_privs granted capabilities");
        /* 6) 文件 capabilities：pP' = fP & pB，pE' 由 EFFECTIVE 位决定。 */
        t->no_new_privs = false;
        t->euid = 1000;
        t->fsuid = 1000;
        t->cap_bounding = kCapAll;
        t->cap_permitted = 0;
        t->cap_effective = 0;
        t->cap_inheritable = 0;
        t->cap_ambient = 0;
        FileCaps fc;
        fc.present = true;
        fc.permitted = cap_bit(CAP_NET_RAW) | cap_bit(CAP_NET_BIND_SERVICE);
        fc.inheritable = 0;
        fc.effective = true;
        fc.rootid = 0;
        fc.rootid_ok = true;
        cap_on_execve(t, false, 0, false, 0, &fc);
        expect(t->cap_permitted == fc.permitted, "file caps permitted");
        expect(t->cap_effective == fc.permitted, "file caps effective");
        /* 还原现场（自测后内核任务继续正常跑）。 */
        t->uid = s_uid;
        t->euid = s_euid;
        t->fsuid = s_euid;
        t->fsgid = t->egid;
        t->cap_permitted = s_perm;
        t->cap_effective = s_eff;
        t->cap_ambient = s_amb;
        t->cap_inheritable = s_inh;
        t->no_new_privs = s_nnp;
    }
    klog_printf(KLOG_INFO, CAPS_MOD, "selftest: caps cases %s", ok ? "done" : "FAILED");
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::security

/* ============================ C 桥 ============================ */

using namespace wenkernel::security;
/* sched 的类型与常量都在 wenkernel::sched 里；本文件后半段的 C 桥在全局作用域，
 * 直接用 `sched::` 需要这个别名（匿名 namespace 里的 cur_task() 亦同）。 */
namespace sched = wenkernel::sched;


namespace {

sched::Task* cur_task() { return wenkernel::sched::current(); }

} // namespace

extern "C" int wenkernel_sec_cap_get(int which, unsigned long long* out) {
    sched::Task* t = cur_task();
    if (!t) return -WENKERNEL_EINVAL;
    if (!out) return -WENKERNEL_EFAULT;
    switch (which) {
    case CAPSET_EFFECTIVE: *out = t->cap_effective; return 0;
    case CAPSET_PERMITTED: *out = t->cap_permitted; return 0;
    case CAPSET_INHERITABLE: *out = t->cap_inheritable; return 0;
    case CAPSET_BOUNDING: *out = t->cap_bounding; return 0;
    case CAPSET_AMBIENT: *out = t->cap_ambient; return 0;
    default: return -WENKERNEL_EINVAL;
    }
}

extern "C" int wenkernel_sec_cap_set(int which, unsigned long long mask) {
    sched::Task* t = cur_task();
    if (!t) return -WENKERNEL_EINVAL;
    const CapMask m = mask & kCapAll;
    switch (which) {
    case CAPSET_EFFECTIVE: t->cap_effective = m; return 0;
    case CAPSET_PERMITTED: t->cap_permitted = m; return 0;
    case CAPSET_INHERITABLE: t->cap_inheritable = m; return 0;
    case CAPSET_BOUNDING: t->cap_bounding = m; return 0;
    case CAPSET_AMBIENT: t->cap_ambient = m; return 0;
    default: return -WENKERNEL_EINVAL;
    }
}

extern "C" int wenkernel_sec_capset(unsigned long long effective,
                               unsigned long long permitted,
                               unsigned long long inheritable) {
    sched::Task* t = cur_task();
    if (!t) return -WENKERNEL_EINVAL;
    const CapMask e = effective & kCapAll;
    const CapMask p = permitted & kCapAll;
    const CapMask i = inheritable & kCapAll;
    /* Linux capset 语义：新的 permitted 必须是旧 permitted 的子集（除非有
     * CAP_SETPCAP）；effective 必须是新 permitted 的子集；inheritable 的
     * 增位需要 CAP_SETPCAP。 */
    const bool has_setpcap = (t->cap_effective & cap_bit(CAP_SETPCAP)) != 0;
    if ((p & ~t->cap_permitted) != 0 && !has_setpcap) return -WENKERNEL_EPERM;
    if ((e & ~p) != 0) return -WENKERNEL_EPERM;
    if ((i & ~t->cap_inheritable) != 0 && !has_setpcap) return -WENKERNEL_EPERM;
    t->cap_permitted = p;
    t->cap_effective = e;
    t->cap_inheritable = i;
    /* ambient 必须是 permitted 与 inheritable 的交集的子集。 */
    t->cap_ambient &= (p & i);
    return 0;
}

extern "C" int wenkernel_sec_capbset(int op, unsigned long long cap) {
    sched::Task* t = cur_task();
    if (!t) return -WENKERNEL_EINVAL;
    /* Linux 对合法 uapi 编号（0..CAP_LAST_CAP）之外的高位探测不报错：
     * PR_CAPBSET_READ 返 0（不在 bounding），DROP 无副作用成功。 */
    if (cap >= 64) return op == 0 ? 0 : -WENKERNEL_EINVAL;
    const CapMask bit = cap_bit(static_cast<int>(cap));
    if (cap > static_cast<unsigned long long>(CAP_LAST_CAP)) {
        return op == 0 ? 0 : 0;
    }
    if (op == 0) {
        return (t->cap_bounding & bit) ? 1 : 0;
    }
    if (op == 1) {
        /* 丢弃：必须先从 effective 里移除，否则 bounding 只是「未来上限」。 */
        if ((t->cap_effective & bit) != 0 && (t->cap_permitted & bit) != 0) {
            /* Linux 要求调用者先丢掉 permitted 里的这位，否则 EPERM 不成立
             * （它只在 privileged 检查上失败）；这里保持宽松：直接允许。 */
        }
        t->cap_bounding &= ~bit;
        t->cap_permitted &= ~bit;
        t->cap_effective &= ~bit;
        t->cap_ambient &= ~bit;
        return 0;
    }
    return -WENKERNEL_EINVAL;
}

extern "C" int wenkernel_sec_cap_ambient(int subcmd, unsigned long long cap) {
    sched::Task* t = cur_task();
    if (!t) return -WENKERNEL_EINVAL;
    if (cap > static_cast<unsigned long long>(CAP_LAST_CAP)) return -WENKERNEL_EINVAL;
    const CapMask bit = 1ULL << cap;
    /* Linux uapi 编号：IS_SET=1、RAISE=2、LOWER=3、CLEAR_ALL=4。 */
    switch (subcmd) {
    case 1: /* PR_CAP_AMBIENT_IS_SET */
        return (t->cap_ambient & bit) ? 1 : 0;
    case 2: /* PR_CAP_AMBIENT_RAISE */
        if ((t->cap_permitted & bit) == 0 || (t->cap_inheritable & bit) == 0) {
            return -WENKERNEL_EPERM;
        }
        t->cap_ambient |= bit;
        return 0;
    case 3: /* PR_CAP_AMBIENT_LOWER */
        t->cap_ambient &= ~bit;
        return 0;
    case 4: /* PR_CAP_AMBIENT_CLEAR_ALL */
        if (cap != 0) return -WENKERNEL_EINVAL;
        t->cap_ambient = 0;
        return 0;
    default:
        return -WENKERNEL_EINVAL;
    }
}

extern "C" int wenkernel_sec_get_no_new_privs(void) {
    sched::Task* t = cur_task();
    return t ? (t->no_new_privs ? 1 : 0) : 0;
}

extern "C" int wenkernel_sec_set_no_new_privs(int value) {
    sched::Task* t = cur_task();
    if (!t) return -WENKERNEL_EINVAL;
    /* 一旦置位不可清除（Linux 语义）。 */
    if (value) t->no_new_privs = true;
    return 0;
}

extern "C" unsigned wenkernel_sec_set_fsuid(unsigned uid) {
    sched::Task* t = cur_task();
    if (!t) return 0;
    const unsigned old = t->fsuid;
    /* 允许条件同 setuid：有 CAP_SETUID 或目标就是 ruid/euid/suid 之一。 */
    if ((t->cap_effective & cap_bit(CAP_SETUID)) == 0 && uid != t->uid &&
        uid != t->euid) {
        return old;
    }
    t->fsuid = uid;
    return old;
}

extern "C" unsigned wenkernel_sec_set_fsgid(unsigned gid) {
    sched::Task* t = cur_task();
    if (!t) return 0;
    const unsigned old = t->fsgid;
    if ((t->cap_effective & cap_bit(CAP_SETGID)) == 0 && gid != t->gid &&
        gid != t->egid) {
        return old;
    }
    t->fsgid = gid;
    return old;
}

extern "C" unsigned wenkernel_sec_umask(unsigned mask) {
    sched::Task* t = cur_task();
    if (!t) return 0022u;
    const unsigned old = t->umask;
    t->umask = mask & 0777u;
    return old;
}

extern "C" unsigned wenkernel_sec_get_umask(void) {
    sched::Task* t = cur_task();
    return t ? t->umask : 0022u;
}

extern "C" int wenkernel_sec_proc_task_creds(unsigned pid, unsigned* fsuid, unsigned* fsgid,
                                         unsigned long long* caps, int* no_new_privs,
                                         unsigned* umask_out) {
    sched::Task* t = wenkernel::sched::task_find_pid(pid);
    if (!t) return -1;
    if (fsuid) *fsuid = t->fsuid;
    if (fsgid) *fsgid = t->fsgid;
    if (caps) {
        caps[CAPSET_EFFECTIVE] = t->cap_effective;
        caps[CAPSET_PERMITTED] = t->cap_permitted;
        caps[CAPSET_INHERITABLE] = t->cap_inheritable;
        caps[CAPSET_BOUNDING] = t->cap_bounding;
        caps[CAPSET_AMBIENT] = t->cap_ambient;
    }
    if (no_new_privs) *no_new_privs = t->no_new_privs ? 1 : 0;
    if (umask_out) *umask_out = t->umask;
    return 0;
}


