/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/ns/ns.h"

#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"

/* 跨语言桥（vfs.cpp / cgroup.cpp）。C++ 的 linkage-specification 只能出现在
 * 命名空间作用域，不能写在函数体内，所以统一在这里前置声明。 */
extern "C" void* wenkernel_vfs_default_mounts(void);
extern "C" void* wenkernel_vfs_mounts_clone(void* table);
extern "C" void wenkernel_vfs_mounts_release(void* table);
extern "C" long long wenkernel_cgroup_proc_text(char* buf, unsigned long len);

namespace wenkernel::ns {

namespace {

/* 每种命名空间一张静态对象池。引用为 0 即空闲；命名空间数量在真机上很小，
 * 固定池可以避免在 exit/unshare 路径里做堆分配（可能处于不可睡眠上下文）。 */
UtsNs s_uts[kMaxNsObjects];
IpcNs s_ipc[kMaxNsObjects];
MntNs s_mnt[kMaxNsObjects];
PidNs s_pid[kMaxNsObjects];
NetNs s_net[kMaxNsObjects];
UserNs s_user[kMaxNsObjects];
CgroupNs s_cgroup[kMaxNsObjects];
TimeNs s_time[kMaxNsObjects];

/* proxy 池：与命名空间对象同量级，COW 时分配、最后一个引用消失时归还。 */
NsProxy s_proxies[kMaxNsObjects * 2];
NsProxy g_default_proxy;
bool s_ready = false;
u64 s_next_id = 4026531900ULL;
u64 s_next_proxy_id; /* 保留：proxy 本身没有 id */

void zero(void* p, unsigned long n) {
    unsigned char* b = static_cast<unsigned char*>(p);
    for (unsigned long i = 0; i < n; ++i) b[i] = 0;
}

int str_len(const char* s) {
    int n = 0;
    while (s[n]) ++n;
    return n;
}

void str_copy(char* d, const char* s, int max) {
    int i = 0;
    for (; i + 1 < max && s[i]; ++i) d[i] = s[i];
    d[i] = 0;
}

bool starts_with(const char* s, const char* p) {
    while (*p) {
        if (*s++ != *p++) return false;
    }
    return true;
}

u64 next_id() { return s_next_id++; }

template <typename T>
T* alloc_in(T* pool) {
    for (int i = 0; i < kMaxNsObjects; ++i) {
        if (pool[i].refs == 0) {
            zero(&pool[i], sizeof(T));
            pool[i].refs = 1;
            pool[i].id = next_id();
            return &pool[i];
        }
    }
    return nullptr;
}

NsBase* alloc_obj(int kind) {
    NsBase* o = nullptr;
    switch (kind) {
        case kUts: o = alloc_in(s_uts); break;
        case kIpc: o = alloc_in(s_ipc); break;
        case kMnt: o = alloc_in(s_mnt); break;
        case kPid: o = alloc_in(s_pid); break;
        case kNet: o = alloc_in(s_net); break;
        case kUser: o = alloc_in(s_user); break;
        case kCgroup: o = alloc_in(s_cgroup); break;
        case kTime: o = alloc_in(s_time); break;
        default: return nullptr;
    }
    if (o) o->kind = kind;
    return o;
}

void obj_ref(NsBase* o) {
    if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_RELAXED);
}

void obj_unref(NsBase* o) {
    if (!o) return;
    if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    /* MNT 命名空间持有 vfs 挂载表；最后一个引用消失时归还表槽。 */
    if (o->kind == kMnt) {
        MntNs* m = static_cast<MntNs*>(o);
        if (m->table) wenkernel_vfs_mounts_release(m->table);
        m->table = nullptr;
    }
    zero(o, sizeof(NsBase));
    o->refs = 0;
}

NsProxy* proxy_alloc() {
    for (int i = 0; i < kMaxNsObjects * 2; ++i) {
        if (s_proxies[i].refs == 0) {
            zero(&s_proxies[i], sizeof(NsProxy));
            s_proxies[i].refs = 1;
            return &s_proxies[i];
        }
    }
    return nullptr;
}

/* 浅复制一份 proxy，并把所有成员各加一次引用。 */
NsProxy* proxy_copy(NsProxy* src) {
    NsProxy* p = proxy_alloc();
    if (!p) return nullptr;
    *p = *src;
    p->refs = 1;
    obj_ref(p->uts);
    obj_ref(p->ipc);
    obj_ref(p->mnt);
    obj_ref(p->pid);
    obj_ref(p->pid_for_children);
    obj_ref(p->net);
    obj_ref(p->user);
    obj_ref(p->cgroup);
    obj_ref(p->time);
    return p;
}

MntNs* new_mnt_ns(MntNs* from) {
    MntNs* m = static_cast<MntNs*>(alloc_obj(kMnt));
    if (!m) return nullptr;
    m->kind = kMnt;
    /* 挂载表克隆失败必须报错，否则新命名空间会静默共用父表。 */
    if (from && from->table) {
        m->table = wenkernel_vfs_mounts_clone(from->table);
        if (!m->table) {
            obj_unref(m);
            return nullptr;
        }
    } else {
        m->table = wenkernel_vfs_default_mounts();
    }
    return m;
}

PidNs* new_pid_ns(PidNs* parent) {
    PidNs* p = static_cast<PidNs*>(alloc_obj(kPid));
    if (!p) return nullptr;
    p->kind = kPid;
    p->parent = parent;
    p->identity = false;
    p->has_init = false;
    p->map_count = 0;
    p->next_local = 1;
    return p;
}

/* 查 global_pid 在 ns 里的局部号；未分配返回 0。identity 直接返回全局号。 */
u64 map_lookup(PidNs* ns, u64 global_pid) {
    if (!ns) return 0;
    if (ns->identity) return global_pid;
    for (u32 i = 0; i < ns->map_count; ++i) {
        if (ns->map[i].used && ns->map[i].global_pid == global_pid) {
            return ns->map[i].local_pid;
        }
    }
    return 0;
}

/* 在 ns 里给 global_pid 分配（或查回）局部号；identity 直接返回全局号。
 * 分配只在任务创建时发生（task_created），这样局部号与创建顺序一致，
 * 不会因为「谁先查询」而漂移，也不会把已退出的 pid 懒分配进表里。 */
u64 map_local(PidNs* ns, u64 global_pid) {
    if (!ns) return global_pid;
    if (ns->identity) return global_pid;
    u64 local = map_lookup(ns, global_pid);
    if (local != 0) return local;
    /* 表满：回收已退出进程的表项（全局 pid 单调不复用，死号不会再被查）。
     * 回收不到就付出 0——任务在该命名空间不可见，但不阻断创建。 */
    u32 slot = ns->map_count;
    if (slot >= kPidMapEntries) {
        for (u32 i = 0; i < ns->map_count; ++i) {
            if (!ns->map[i].used) { slot = i; break; }
            if (!sched::task_find_pid(ns->map[i].global_pid)) { slot = i; break; }
        }
        if (slot >= kPidMapEntries) return 0;
    }
    local = ns->next_local++;
    if (local == 0) local = ns->next_local++;
    ns->map[slot].used = true;
    ns->map[slot].global_pid = global_pid;
    ns->map[slot].local_pid = local;
    if (slot == ns->map_count) ns->map_count++;
    return local;
}

u64 map_global(PidNs* ns, u64 local_pid) {
    if (!ns) return local_pid;
    if (ns->identity) return local_pid;
    for (u32 i = 0; i < ns->map_count; ++i) {
        if (ns->map[i].used && ns->map[i].local_pid == local_pid) {
            return ns->map[i].global_pid;
        }
    }
    return 0;
}

bool is_ancestor(PidNs* ancestor, PidNs* ns) {
    for (PidNs* p = ns; p; p = p->parent) {
        if (p == ancestor) return true;
    }
    return false;
}

PidNs* task_pid_ns(sched::Task* t) {
    if (t && t->nsproxy && t->nsproxy->pid) return t->nsproxy->pid;
    return g_default_proxy.pid;
}

PidNs* viewer_ns() {
    sched::Task* t = sched::current();
    if (t && t->nsproxy && t->nsproxy->pid) return t->nsproxy->pid;
    return g_default_proxy.pid;
}

/* 新对象初始化辅助。 */
UtsNs* new_uts(UtsNs* from) {
    UtsNs* u = static_cast<UtsNs*>(alloc_obj(kUts));
    if (!u) return nullptr;
    u->kind = kUts;
    if (from) {
        str_copy(u->nodename, from->nodename, kUtsNameMax);
        str_copy(u->domainname, from->domainname, kUtsNameMax);
    } else {
        str_copy(u->nodename, "wenkernel", kUtsNameMax);
        str_copy(u->domainname, "(none)", kUtsNameMax);
    }
    return u;
}

UserNs* new_user(UserNs* from, sched::Task* owner) {
    UserNs* u = static_cast<UserNs*>(alloc_obj(kUser));
    if (!u) return nullptr;
    u->kind = kUser;
    if (from) {
        u->has_map = from->has_map;
        u->uid_map_set = from->uid_map_set;
        u->gid_map_set = from->gid_map_set;
        u->setgroups_denied = from->setgroups_denied;
        u->owner_uid = from->owner_uid;
        u->owner_gid = from->owner_gid;
        u->uid_map_count = from->uid_map_count;
        u->gid_map_count = from->gid_map_count;
        for (u32 i = 0; i < from->uid_map_count && i < kUserMapMax; ++i) u->uid_map[i] = from->uid_map[i];
        for (u32 i = 0; i < from->gid_map_count && i < kUserMapMax; ++i) u->gid_map[i] = from->gid_map[i];
    } else {
        u->owner_uid = owner ? owner->euid : 0;
        u->owner_gid = owner ? owner->egid : 0;
    }
    return u;
}

template <typename T>
T* new_empty(int kind) {
    T* o = static_cast<T*>(alloc_obj(kind));
    if (o) o->kind = kind;
    return o;
}

int replace_member(NsProxy* p, int kind, NsBase* obj) {
    switch (kind) {
        case kUts: p->uts = static_cast<UtsNs*>(obj); break;
        case kIpc: p->ipc = static_cast<IpcNs*>(obj); break;
        case kMnt: p->mnt = static_cast<MntNs*>(obj); break;
        case kPid: p->pid = static_cast<PidNs*>(obj); break;
        case kNet: p->net = static_cast<NetNs*>(obj); break;
        case kUser: p->user = static_cast<UserNs*>(obj); break;
        case kCgroup: p->cgroup = static_cast<CgroupNs*>(obj); break;
        case kTime: p->time = static_cast<TimeNs*>(obj); break;
        default: return -22;
    }
    return 0;
}

} // namespace

const char* kind_name(int kind) {
    switch (kind) {
        case kUts: return "uts";
        case kIpc: return "ipc";
        case kMnt: return "mnt";
        case kPid: return "pid";
        case kNet: return "net";
        case kUser: return "user";
        case kCgroup: return "cgroup";
        case kTime: return "time";
        default: return "";
    }
}

int kind_from_name(const char* name, unsigned len) {
    for (int k = 0; k < kKindCount; ++k) {
        const char* n = kind_name(k);
        unsigned i = 0;
        for (; i < len && n[i] && name[i] == n[i]; ++i) {}
        if (i == len && n[i] == 0) return k;
    }
    return -1;
}

void init() {
    if (s_ready) return;
    zero(&g_default_proxy, sizeof(g_default_proxy));
    g_default_proxy.refs = 1;

    UtsNs* u = new_uts(nullptr);
    IpcNs* i = new_empty<IpcNs>(kIpc);
    MntNs* m = static_cast<MntNs*>(alloc_obj(kMnt));
    if (m) {
        m->kind = kMnt;
        m->table = wenkernel_vfs_default_mounts();
    }
    PidNs* pid = static_cast<PidNs*>(alloc_obj(kPid));
    if (pid) {
        pid->kind = kPid;
        pid->identity = true;
        pid->has_init = true;
        pid->next_local = 1;
    }
    NetNs* n = new_empty<NetNs>(kNet);
    UserNs* us = new_empty<UserNs>(kUser);
    CgroupNs* cg = new_empty<CgroupNs>(kCgroup);
    TimeNs* tm = new_empty<TimeNs>(kTime);

    g_default_proxy.uts = u;
    g_default_proxy.ipc = i;
    g_default_proxy.mnt = m;
    g_default_proxy.pid = pid;
    g_default_proxy.pid_for_children = pid;
    g_default_proxy.net = n;
    g_default_proxy.user = us;
    g_default_proxy.cgroup = cg;
    g_default_proxy.time = tm;
    /* 默认对象常驻：proxy 池里的引用都归还后仍保留 1 个引用。
     * pid 同时被 pid 与 pid_for_children 指向，因此加两次。 */
    obj_ref(u); obj_ref(i); obj_ref(m); obj_ref(pid); obj_ref(pid);
    obj_ref(n); obj_ref(us); obj_ref(cg); obj_ref(tm);
    s_ready = true;
}

bool ready() { return s_ready; }

NsProxy* default_proxy() { return &g_default_proxy; }

NsProxy* proxy_ref(NsProxy* p) {
    if (p) __atomic_add_fetch(&p->refs, 1, __ATOMIC_RELAXED);
    return p;
}

void proxy_put(NsProxy* p) {
    if (!p || p == &g_default_proxy) return;
    if (__atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    obj_unref(p->uts);
    obj_unref(p->ipc);
    obj_unref(p->mnt);
    obj_unref(p->pid);
    obj_unref(p->pid_for_children);
    obj_unref(p->net);
    obj_unref(p->user);
    obj_unref(p->cgroup);
    obj_unref(p->time);
    zero(p, sizeof(NsProxy));
}

NsProxy* current_proxy() {
    sched::Task* t = sched::current();
    if (t && t->nsproxy) return t->nsproxy;
    return &g_default_proxy;
}

NsBase* task_ns(sched::Task* t, int kind) {
    NsProxy* p = (t && t->nsproxy) ? t->nsproxy : &g_default_proxy;
    switch (kind) {
        case kUts: return p->uts;
        case kIpc: return p->ipc;
        case kMnt: return p->mnt;
        case kPid: return p->pid;
        case kNet: return p->net;
        case kUser: return p->user;
        case kCgroup: return p->cgroup;
        case kTime: return p->time;
        default: return nullptr;
    }
}

u64 self_local_pid() {
    sched::Task* t = sched::current();
    if (!t) return 0;
    return pid_local(t->pid);
}

u64 parent_local_pid() {
    sched::Task* t = sched::current();
    if (!t || t->parent_pid == 0) return 0;
    return pid_local(t->parent_pid);
}

u64 pid_local(u64 global_pid) {
    if (!s_ready || global_pid == 0) return 0;
    PidNs* viewer = viewer_ns();
    sched::Task* target = sched::task_find_pid(global_pid);
    PidNs* tns = target ? task_pid_ns(target) : viewer;
    if (viewer->identity) {
        /* 默认命名空间可见全部进程，局部号就是全局号。 */
        return global_pid;
    }
    if (!is_ancestor(viewer, tns)) return 0;
    u64 local = 0;
    for (PidNs* p = tns; p; p = p->parent) {
        local = map_lookup(p, global_pid);
        if (local == 0) return 0;
        if (p == viewer) break;
    }
    return local;
}

u64 pid_global(u64 local_pid) {
    if (!s_ready || local_pid == 0) return 0;
    PidNs* v = viewer_ns();
    if (v->identity) return local_pid;
    return map_global(v, local_pid);
}

bool pid_visible(u64 global_pid) {
    if (!s_ready) return true;
    return pid_local(global_pid) != 0;
}

void task_created(sched::Task* child, sched::Task* parent, u64 clone_flags) {
    if (!child) return;
    if (!s_ready) init();
    NsProxy* src = (parent && parent->nsproxy) ? parent->nsproxy : &g_default_proxy;
    NsProxy* p = nullptr;

    /* 父的 pid_for_children 指向一个尚未激活的 PID 命名空间（unshare(CLONE_NEWPID)
     * 或 setns 到 /proc/.../ns/pid 之后）：子任务一落地就进入它，因此不能与父
     * 共享 proxy，必须复制一份。 */
    const bool pending_pid_ns =
        src->pid_for_children != nullptr && src->pid_for_children != src->pid &&
        !src->pid_for_children->dead;

    /* 没有 CLONE_NEW* 时与父共享 proxy（Linux fork 语义）。 */
    if ((clone_flags & NS_CLONE_MASK) == 0 && !pending_pid_ns) {
        p = proxy_ref(src);
    } else {
        p = proxy_copy(src);
        if (!p) return;
        if (clone_flags & CLONE_NEWUTS) {
            UtsNs* n = new_uts(src->uts);
            if (n) { obj_unref(p->uts); p->uts = n; }
        }
        if (clone_flags & CLONE_NEWIPC) {
            IpcNs* n = new_empty<IpcNs>(kIpc);
            if (n) { obj_unref(p->ipc); p->ipc = n; }
        }
        if (clone_flags & CLONE_NEWNS) {
            MntNs* n = new_mnt_ns(src->mnt);
            if (n) { obj_unref(p->mnt); p->mnt = n; }
        }
        if (clone_flags & CLONE_NEWNET) {
            NetNs* n = new_empty<NetNs>(kNet);
            if (n) { obj_unref(p->net); p->net = n; }
        }
        if (clone_flags & CLONE_NEWUSER) {
            UserNs* n = new_user(nullptr, child);
            if (n) { obj_unref(p->user); p->user = n; }
        }
        if (clone_flags & CLONE_NEWCGROUP) {
            CgroupNs* n = new_empty<CgroupNs>(kCgroup);
            if (n) { n->root = src->cgroup ? src->cgroup->root : nullptr;
                     obj_unref(p->cgroup); p->cgroup = n; }
        }
        if (clone_flags & CLONE_NEWTIME) {
            TimeNs* n = new_empty<TimeNs>(kTime);
            if (n) { n->monotonic_offset_ns = 0; n->boottime_offset_ns = 0;
                     obj_unref(p->time); p->time = n; }
        }
        if (clone_flags & CLONE_NEWPID) {
            PidNs* n = new_pid_ns(src->pid);
            if (n) {
                obj_unref(p->pid);
                obj_unref(p->pid_for_children);
                p->pid = n;
                p->pid_for_children = n;
                obj_ref(n); /* pid 与 pid_for_children 各持一份 */
            }
        } else if (pending_pid_ns) {
            /* 激活父的 pid_for_children：本任务成为该命名空间的首个成员。 */
            obj_unref(p->pid);
            p->pid = p->pid_for_children;
            obj_ref(p->pid);
        }
    }

    if (p) {
        child->nsproxy = p;
    }

    /* 生效 PID 命名空间：CLONE_NEWPID 用新建的，否则用 pid_for_children（已由
     * 继承或上面的激活逻辑落到 p->pid）。此刻就要在「当前 ns 到 identity 的
     * 整条祖先链」上分配局部号——懒分配会让 getpid 先返回 0，祖先视图看不到
     * 后代，也可能把已退出 pid 分配进表里。 */
    PidNs* ens = p ? p->pid : g_default_proxy.pid;
    if (ens && !ens->identity) {
        if (!ens->has_init) {
            /* 首个成员固定为 init、局部号 1（map[0] 约定），再补其余表项。 */
            ens->has_init = true;
            ens->map_count = 0;
            ens->map[0].used = true;
            ens->map[0].global_pid = child->pid;
            ens->map[0].local_pid = 1;
            ens->map_count = 1;
            ens->next_local = 2;
        }
        for (PidNs* n = ens; n; n = n->parent) {
            (void)map_local(n, child->pid);
            if (n->identity) break;
        }
    }
}

void task_exit(sched::Task* t) {
    if (!t || !s_ready) return;
    PidNs* ns = task_pid_ns(t);
    if (!ns || ns->identity) return;
    /* 只有 PID 命名空间的 init（局部号 1）退出才触发 Linux 的命名空间终结
     * 语义：标记 dead（后续 fork/clone 不得再进入）并向其余成员投 SIGKILL。 */
    const bool is_init = ns->has_init && ns->map[0].used &&
                         ns->map[0].global_pid == static_cast<u64>(t->pid);
    if (!is_init) return;
    ns->dead = true;
    u32 count = sched::wenkernel_proc_pid_count();
    for (u32 i = 0; i < count; ++i) {
        long pid = sched::wenkernel_proc_pid_at(i);
        if (pid <= 0) continue;
        sched::Task* other = sched::task_find_pid(static_cast<u64>(pid));
        if (!other || other == t) continue;
        if (task_pid_ns(other) == ns) {
            (void)sched::signal_send(other, 9, 0, 1);
        }
    }
}

int unshare_flags(u64 flags) {
    if (flags & ~NS_CLONE_MASK) return -22; /* EINVAL */
    if (flags == 0) return 0;
    if (!s_ready) init();
    sched::Task* t = sched::current();
    if (!t) return -1; /* EPERM */

    NsProxy* src = t->nsproxy ? t->nsproxy : &g_default_proxy;
    NsProxy* p = proxy_copy(src);
    if (!p) return -12; /* ENOMEM */

    /* 任一成员分配失败都必须整体失败：返回 0 却仍共享旧成员会让调用者
     * 误以为已经隔离（后续写入会污染父命名空间）。 */
    auto fail = [p]() {
        proxy_put(p);
        return -12;
    };

    if (flags & CLONE_NEWUTS) {
        UtsNs* n = new_uts(src->uts);
        if (!n) return fail();
        obj_unref(p->uts);
        p->uts = n;
    }
    if (flags & CLONE_NEWIPC) {
        IpcNs* n = new_empty<IpcNs>(kIpc);
        if (!n) return fail();
        obj_unref(p->ipc);
        p->ipc = n;
    }
    if (flags & CLONE_NEWNS) {
        MntNs* n = new_mnt_ns(src->mnt);
        if (!n) return fail();
        obj_unref(p->mnt);
        p->mnt = n;
    }
    if (flags & CLONE_NEWNET) {
        NetNs* n = new_empty<NetNs>(kNet);
        if (!n) return fail();
        obj_unref(p->net);
        p->net = n;
    }
    if (flags & CLONE_NEWUSER) {
        UserNs* n = new_user(nullptr, t);
        if (!n) return fail();
        obj_unref(p->user);
        p->user = n;
    }
    if (flags & CLONE_NEWCGROUP) {
        CgroupNs* n = new_empty<CgroupNs>(kCgroup);
        if (!n) return fail();
        n->root = src->cgroup ? src->cgroup->root : nullptr;
        obj_unref(p->cgroup);
        p->cgroup = n;
    }
    if (flags & CLONE_NEWTIME) {
        TimeNs* n = new_empty<TimeNs>(kTime);
        if (!n) return fail();
        obj_unref(p->time);
        p->time = n;
    }
    if (flags & CLONE_NEWPID) {
        PidNs* n = new_pid_ns(src->pid);
        if (!n) return fail();
        obj_unref(p->pid_for_children);
        p->pid_for_children = n;
    }

    NsProxy* old = t->nsproxy;
    t->nsproxy = p;
    proxy_put(old);
    return 0;
}

int setns(int kind, u64 id) {
    if (kind < 0 || kind >= kKindCount || !s_ready) return -22;
    NsBase* target = nullptr;
    NsBase* pools[kKindCount] = {
        reinterpret_cast<NsBase*>(s_uts), reinterpret_cast<NsBase*>(s_ipc),
        reinterpret_cast<NsBase*>(s_mnt), reinterpret_cast<NsBase*>(s_pid),
        reinterpret_cast<NsBase*>(s_net), reinterpret_cast<NsBase*>(s_user),
        reinterpret_cast<NsBase*>(s_cgroup), reinterpret_cast<NsBase*>(s_time),
    };
    for (int i = 0; i < kMaxNsObjects; ++i) {
        NsBase* o = pools[kind] + i;
        if (o->refs > 0 && o->id == id && o->kind == kind) {
            target = o;
            break;
        }
    }
    if (!target) return -22;

    sched::Task* t = sched::current();
    if (!t) return -1;
    NsProxy* src = t->nsproxy ? t->nsproxy : &g_default_proxy;
    NsProxy* p = proxy_copy(src);
    if (!p) return -12;

    if (kind == kPid) {
        if (static_cast<PidNs*>(target)->dead) {
            proxy_put(p);
            return -22; /* EINVAL：init 已退出的 PID 命名空间不可进入 */
        }
        obj_unref(p->pid_for_children);
        p->pid_for_children = static_cast<PidNs*>(target);
        obj_ref(target);
    } else {
        NsBase** slot = nullptr;
        switch (kind) {
            case kUts: slot = reinterpret_cast<NsBase**>(&p->uts); break;
            case kIpc: slot = reinterpret_cast<NsBase**>(&p->ipc); break;
            case kMnt: slot = reinterpret_cast<NsBase**>(&p->mnt); break;
            case kNet: slot = reinterpret_cast<NsBase**>(&p->net); break;
            case kUser: slot = reinterpret_cast<NsBase**>(&p->user); break;
            case kCgroup: slot = reinterpret_cast<NsBase**>(&p->cgroup); break;
            case kTime: slot = reinterpret_cast<NsBase**>(&p->time); break;
            default: break;
        }
        if (!slot) { proxy_put(p); return -22; }
        obj_unref(*slot);
        *slot = target;
        obj_ref(target);
    }

    NsProxy* old = t->nsproxy;
    t->nsproxy = p;
    proxy_put(old);
    return 0;
}

long link_text(u64 global_pid, int kind, char* buf, unsigned long len) {
    if (!buf || len == 0) return -22;
    sched::Task* t = sched::task_find_pid(global_pid);
    NsBase* o = task_ns(t, kind);
    if (!o) return -2;
    const char* name = kind_name(kind);
    char tmp[64];
    int n = 0;
    for (; name[n] && n < 20; ++n) tmp[n] = name[n];
    tmp[n++] = ':';
    tmp[n++] = '[';
    /* 无符号十进制。 */
    u64 v = o->id;
    char digits[24];
    int d = 0;
    if (v == 0) digits[d++] = '0';
    while (v) { digits[d++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    while (d > 0) tmp[n++] = digits[--d];
    tmp[n++] = ']';
    unsigned long copy = static_cast<unsigned long>(n);
    if (copy > len) copy = len;
    for (unsigned long i = 0; i < copy; ++i) buf[i] = tmp[i];
    return static_cast<long>(copy);
}

long proc_cgroup_text(char* buf, unsigned long len) {
    return static_cast<long>(wenkernel_cgroup_proc_text(buf, len));
}

long uname_field(int field, char* buf, unsigned long len) {
    NsProxy* p = current_proxy();
    const char* s = field == 1 ? p->uts->domainname : p->uts->nodename;
    long n = str_len(s);
    if (static_cast<unsigned long>(n) > len) n = static_cast<long>(len);
    for (long i = 0; i < n; ++i) buf[i] = s[i];
    return n;
}

int lookup_link(const char* path, u64* out_id) {
    if (!path || !out_id || !s_ready) return -1;
    /* 只认 /proc/self/ns/<kind> 与 /proc/<local-pid>/ns/<kind>。 */
    const char* p = path;
    if (p[0] != '/') return -1;
    if (!starts_with(p, "/proc/")) return -1;
    p += 6;
    sched::Task* target = nullptr;
    if (starts_with(p, "self/ns/")) {
        target = sched::current();
        p += 8;
    } else {
        u64 local = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9' && digits < 10) {
            local = local * 10 + static_cast<u64>(*p - '0');
            ++p;
            ++digits;
        }
        if (digits == 0 || !starts_with(p, "/ns/")) return -1;
        p += 4;
        u64 g = pid_global(local);
        if (g == 0) return -1;
        target = sched::task_find_pid(g);
    }
    if (!target) return -1;
    int k = kind_from_name(p, static_cast<unsigned>(str_len(p)));
    if (k < 0) return -1;
    NsBase* o = task_ns(target, k);
    if (!o) return -1;
    *out_id = o->id;
    return k;
}

/* 启动期自测：只覆盖不依赖用户态的路径（恒等 PID 映射、默认挂载表、
 * UTS 写时复制、setns 回填、未知标志位拒绝）。返回 false 表示 FAIL。 */
bool selftest() {
    if (!s_ready) init();
    if (!s_ready) return false;
    sched::Task* t = sched::current();
    if (!t) return false;
    NsProxy* p = current_proxy();
    if (!p || !p->uts || !p->mnt || !p->pid) return false;

    /* 1. 默认 PID 命名空间是恒等映射。 */
    u64 self_g = t->pid;
    if (pid_local(self_g) != self_g || pid_global(self_g) != self_g) return false;

    /* 2. 默认挂载表就是 vfs 的全局表。 */
    if (p->mnt->table != wenkernel_vfs_default_mounts()) return false;

    /* 3. UTS 写时复制：unshare 换到新对象，旧命名空间内容不变。 */
    UtsNs* old_uts = p->uts;
    obj_ref(old_uts);
    u64 old_id = old_uts->id;
    char old_name[kUtsNameMax];
    str_copy(old_name, old_uts->nodename, kUtsNameMax);
    if (unshare_flags(CLONE_NEWUTS) != 0) {
        obj_unref(old_uts);
        return false;
    }
    p = current_proxy();
    bool ok = p->uts != old_uts && p->uts->id != old_id;
    if (ok) {
        const char* nm = "wenkernel-selftest";
        int n = str_len(nm);
        for (int i = 0; i < n; ++i) p->uts->nodename[i] = nm[i];
        p->uts->nodename[n] = 0;
        int i = 0;
        while (ok && (old_name[i] || old_uts->nodename[i])) {
            if (old_name[i] != old_uts->nodename[i]) ok = false;
            ++i;
        }
    }

    /* 4. setns 回到旧 UTS（等价于 /proc/<pid>/ns/uts 的 setns 路径）。 */
    if (ok && setns(kUts, old_id) == 0) {
        p = current_proxy();
        ok = p->uts->id == old_id;
    } else {
        ok = false;
    }
    obj_unref(old_uts);
    if (!ok) return false;

    /* 5. 未知标志位必须被拒绝（-EINVAL），而不是静默忽略。 */
    if (unshare_flags(1ULL << 62) != -22) return false;

    /* 6. 魔链名字表与 lookup_link 的解析一致。 */
    if (kind_from_name("uts", 3) != kUts || kind_from_name("pid", 3) != kPid) return false;
    if (kind_from_name("cgroup", 6) != kCgroup) return false;

    /* 7. PID 命名空间映射表：首个分配得 1、重复查询稳定、下一个递增；
     *    未分配的号查不回来（不允许查询路径懒分配）。 */
    PidNs* child_ns = new_pid_ns(g_default_proxy.pid);
    if (!child_ns) return false;
    bool map_ok = map_local(child_ns, self_g) == 1 &&
                  map_local(child_ns, self_g) == 1 &&
                  map_local(child_ns, self_g + 1) == 2 &&
                  map_lookup(child_ns, self_g) == 1 &&
                  map_lookup(child_ns, self_g + 2) == 0;
    obj_unref(child_ns);
    if (!map_ok) return false;
    return true;
}

/* ---------- M28：USER 命名空间 id 映射 ---------- */

UserNs* task_user_ns(sched::Task* t) {
    if (t && t->nsproxy && t->nsproxy->user) return t->nsproxy->user;
    return g_default_proxy.user;
}

bool parse_u32(const char*& p, const char* end, u32* out) {
    while (p < end && (*p == ' ' || *p == '\t')) ++p;
    if (p >= end || *p < '0' || *p > '9') return false;
    u64 v = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        v = v * 10 + static_cast<u64>(*p - '0');
        if (v > 0xFFFFFFFFULL) return false;
        ++p;
    }
    *out = static_cast<u32>(v);
    return true;
}

unsigned put_u32(char* out, u32 v) {
    char d[12];
    unsigned n = 0;
    if (v == 0) d[n++] = '0';
    while (v) { d[n++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    for (unsigned i = 0; i < n; ++i) out[i] = d[n - 1 - i];
    return n;
}

const UserNs::IdMap* map_table(const UserNs* u, int kind, u32* count) {
    if (kind == 0) { *count = u->uid_map_count; return u->uid_map; }
    *count = u->gid_map_count;
    return u->gid_map;
}

UserNs::IdMap* map_table_mut(UserNs* u, int kind, u32* count) {
    if (kind == 0) { *count = u->uid_map_count; return u->uid_map; }
    *count = u->gid_map_count;
    return u->gid_map;
}

bool range_overlap(u32 a, u32 an, u32 b, u32 bn) {
    u64 ae = static_cast<u64>(a) + an;
    u64 be = static_cast<u64>(b) + bn;
    return !(ae <= b || be <= a);
}

u32 map_to_outside(const UserNs* u, int kind, u32 id) {
    if (!u || !u->has_map) return id;
    u32 n = 0;
    const UserNs::IdMap* m = map_table(u, kind, &n);
    for (u32 i = 0; i < n; ++i) {
        if (id >= m[i].inside && static_cast<u64>(id) - m[i].inside < m[i].count) {
            return m[i].outside + (id - m[i].inside);
        }
    }
    return 65534; /* overflowuid */
}

u32 map_to_inside(const UserNs* u, int kind, u32 id) {
    if (!u || !u->has_map) return id;
    u32 n = 0;
    const UserNs::IdMap* m = map_table(u, kind, &n);
    for (u32 i = 0; i < n; ++i) {
        if (id >= m[i].outside && static_cast<u64>(id) - m[i].outside < m[i].count) {
            return m[i].inside + (id - m[i].outside);
        }
    }
    return 65534;
}

UserNs* user_ns_for_pid(unsigned pid) {
    if (pid == 0) return task_user_ns(sched::current());
    return task_user_ns(sched::task_find_pid(pid));
}

long user_map_text(unsigned pid, int kind, char* buf, unsigned long len) {
    if (!buf || len == 0 || (kind != 0 && kind != 1)) return -22;
    UserNs* u = user_ns_for_pid(pid);
    unsigned long off = 0;
    if (u && u->has_map) {
        u32 n = 0;
        const UserNs::IdMap* m = map_table(u, kind, &n);
        for (u32 i = 0; i < n; ++i) {
            char line[48];
            unsigned k = put_u32(line, m[i].inside);
            line[k++] = ' ';
            k += put_u32(line + k, m[i].outside);
            line[k++] = ' ';
            k += put_u32(line + k, m[i].count);
            line[k++] = '\n';
            if (off + k > len) break;
            for (unsigned j = 0; j < k; ++j) buf[off++] = line[j];
        }
    }
    if (off == 0 && len > 0) buf[0] = 0;
    return static_cast<long>(off);
}

long user_map_write(unsigned pid, int kind, const char* buf, unsigned long len) {
    if (!buf || len == 0 || (kind != 0 && kind != 1)) return -22;
    UserNs* u = user_ns_for_pid(pid);
    if (!u) return -2;
    sched::Task* t = sched::current();
    if (!t) return -1;
    /* root 或命名空间创建者（owner）可写；本内核无 capability 模型。 */
    if (t->euid != 0 && t->euid != u->owner_uid) return -1; /* EPERM */
    if (kind == 0 ? u->uid_map_set : u->gid_map_set) return -1;

    UserNs::IdMap add[kUserMapMax];
    u32 add_count = 0;
    const char* p = buf;
    const char* end = buf + len;
    while (p < end) {
        while (p < end && (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t')) ++p;
        if (p >= end) break;
        u32 inside = 0, outside = 0, count = 0;
        if (!parse_u32(p, end, &inside) || !parse_u32(p, end, &outside) ||
            !parse_u32(p, end, &count)) {
            return -22;
        }
        if (count == 0) return -22;
        if (static_cast<u64>(inside) + count > 0xFFFFFFFFULL ||
            static_cast<u64>(outside) + count > 0xFFFFFFFFULL) {
            return -22;
        }
        if (add_count >= kUserMapMax) return -22;
        u32 existing = 0;
        const UserNs::IdMap* m = map_table(u, kind, &existing);
        for (u32 i = 0; i < existing; ++i) {
            if (range_overlap(inside, count, m[i].inside, m[i].count) ||
                range_overlap(outside, count, m[i].outside, m[i].count)) {
                return -22;
            }
        }
        for (u32 i = 0; i < add_count; ++i) {
            if (range_overlap(inside, count, add[i].inside, add[i].count) ||
                range_overlap(outside, count, add[i].outside, add[i].count)) {
                return -22;
            }
        }
        add[add_count].inside = inside;
        add[add_count].outside = outside;
        add[add_count].count = count;
        ++add_count;
        while (p < end && (*p == ' ' || *p == '\t')) ++p;
        if (p < end && *p != '\n' && *p != '\r') return -22;
    }
    if (add_count == 0) return -22;

    u32 existing = 0;
    UserNs::IdMap* dst = map_table_mut(u, kind, &existing);
    for (u32 i = 0; i < add_count; ++i) dst[existing + i] = add[i];
    if (kind == 0) {
        u->uid_map_count = existing + add_count;
        u->uid_map_set = true;
    } else {
        u->gid_map_count = existing + add_count;
        u->gid_map_set = true;
    }
    u->has_map = true;
    return static_cast<long>(len);
}

long user_setgroups_text(unsigned pid, char* buf, unsigned long len) {
    if (!buf || len == 0) return -22;
    UserNs* u = user_ns_for_pid(pid);
    const char* s = (u && u->setgroups_denied) ? "deny" : "allow";
    unsigned long n = 0;
    while (s[n]) ++n;
    if (n > len) n = len;
    for (unsigned long i = 0; i < n; ++i) buf[i] = s[i];
    return static_cast<long>(n);
}

long user_setgroups_write(unsigned pid, const char* buf, unsigned long len) {
    if (!buf) return -22;
    UserNs* u = user_ns_for_pid(pid);
    if (!u) return -2;
    sched::Task* t = sched::current();
    if (!t) return -1;
    if (t->euid != 0 && t->euid != u->owner_uid) return -1;
    if (u->gid_map_set) return -1;
    /* 只接受 "deny"（Linux 对无特权写入的唯一允许值）；"allow" 兼容保留。 */
    const char* p = buf;
    const char* end = buf + len;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
    if (end - p >= 4 && p[0] == 'd' && p[1] == 'e' && p[2] == 'n' && p[3] == 'y') {
        u->setgroups_denied = true;
        return static_cast<long>(len);
    }
    if (end - p >= 5 && p[0] == 'a' && p[1] == 'l' && p[2] == 'l' && p[3] == 'o' && p[4] == 'w') {
        return static_cast<long>(len);
    }
    return -22;
}

u32 user_id_to_outside(int kind, u32 id) {
    return map_to_outside(task_user_ns(sched::current()), kind, id);
}

u32 user_id_to_inside(int kind, u32 id) {
    return map_to_inside(task_user_ns(sched::current()), kind, id);
}

} // namespace wenkernel::ns

/* ---- Rust/C 桥 ---- */
extern "C" void wenkernel_ns_init() { wenkernel::ns::init(); }

extern "C" int wenkernel_ns_selftest() { return wenkernel::ns::selftest() ? 0 : -1; }

extern "C" long long wenkernel_ns_unshare(unsigned long long flags) {
    return static_cast<long long>(wenkernel::ns::unshare_flags(flags));
}

extern "C" long long wenkernel_ns_setns(int kind, unsigned long long id) {
    return static_cast<long long>(wenkernel::ns::setns(kind, id));
}

extern "C" unsigned long long wenkernel_ns_self_pid() { return wenkernel::ns::self_local_pid(); }
extern "C" unsigned long long wenkernel_ns_ppid() { return wenkernel::ns::parent_local_pid(); }

extern "C" long long wenkernel_ns_pid_local(unsigned long long global_pid) {
    return static_cast<long long>(wenkernel::ns::pid_local(global_pid));
}

extern "C" long long wenkernel_ns_pid_global(unsigned long long local_pid) {
    return static_cast<long long>(wenkernel::ns::pid_global(local_pid));
}

extern "C" long long wenkernel_ns_link_text(unsigned long long global_pid, int kind,
                                        char* buf, unsigned long len) {
    return wenkernel::ns::link_text(global_pid, kind, buf, len);
}

/* M28：/proc/<pid>/{uid_map,gid_map,setgroups} 与 uid 映射转换。 */
extern "C" long long wenkernel_ns_user_map_text(unsigned pid, int kind, char* buf,
                                               unsigned long len) {
    return wenkernel::ns::user_map_text(pid, kind, buf, len);
}

extern "C" long long wenkernel_ns_user_map_write(unsigned pid, int kind, const char* buf,
                                                unsigned long len) {
    return wenkernel::ns::user_map_write(pid, kind, buf, len);
}

extern "C" long long wenkernel_ns_user_setgroups_write(unsigned pid, const char* buf,
                                                      unsigned long len) {
    return wenkernel::ns::user_setgroups_write(pid, buf, len);
}

extern "C" long long wenkernel_ns_user_setgroups_text(unsigned pid, char* buf,
                                                      unsigned long len) {
    return wenkernel::ns::user_setgroups_text(pid, buf, len);
}

extern "C" unsigned wenkernel_ns_id_to_outside(int kind, unsigned id) {
    return wenkernel::ns::user_id_to_outside(kind, id);
}

extern "C" unsigned wenkernel_ns_id_to_inside(int kind, unsigned id) {
    return wenkernel::ns::user_id_to_inside(kind, id);
}

extern "C" long long wenkernel_ns_proc_cgroup_text(char* buf, unsigned long len) {
    return wenkernel::ns::proc_cgroup_text(buf, len);
}

extern "C" long long wenkernel_ns_uname_field(int field, char* buf, unsigned long len) {
    return wenkernel::ns::uname_field(field, buf, len);
}

extern "C" long long wenkernel_ns_sethostname(const char* name, unsigned long len) {
    if (!name || len == 0 || len >= 65) return -22;
    wenkernel::ns::NsProxy* p = wenkernel::ns::current_proxy();
    for (unsigned long i = 0; i < len; ++i) p->uts->nodename[i] = name[i];
    p->uts->nodename[len] = 0;
    return 0;
}

extern "C" long long wenkernel_ns_setdomainname(const char* name, unsigned long len) {
    if (!name || len == 0 || len >= 65) return -22;
    wenkernel::ns::NsProxy* p = wenkernel::ns::current_proxy();
    for (unsigned long i = 0; i < len; ++i) p->uts->domainname[i] = name[i];
    p->uts->domainname[len] = 0;
    return 0;
}

/* vfs.cpp 在每次路径解析/挂载操作时调用：当前任务的挂载表。 */
extern "C" void* wenkernel_ns_current_mount_table() {
    if (!wenkernel::ns::ready()) return nullptr;
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t && t->nsproxy && t->nsproxy->mnt) return t->nsproxy->mnt->table;
    return nullptr;
}

/* M28：/proc/<pid>/mountinfo 用，取目标任务的挂载表（pid==0 表示当前任务）。 */
extern "C" void* wenkernel_ns_task_mount_table(unsigned long long pid) {
    if (!wenkernel::ns::ready()) return nullptr;
    wenkernel::sched::Task* t = pid ? wenkernel::sched::task_find_pid(pid)
                                    : wenkernel::sched::current();
    if (t && t->nsproxy && t->nsproxy->mnt) return t->nsproxy->mnt->table;
    return nullptr;
}

/* vfs.cpp 在解析 /proc/.../ns/<kind> 魔链时调用。 */
extern "C" int wenkernel_ns_lookup_link(const char* path, unsigned long long* out_id) {
    return wenkernel::ns::lookup_link(path, out_id);
}


