/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/cgroup/cgroup.h"

#include "kernel/fs/pagecache.h"
#include "kernel/lib/klog.h"
#include "kernel/mm/swap.h"
#include "kernel/ns/ns.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"

/* 时钟频率（kernel/time 的 C 桥）。linkage-specification 不能写在函数体内。 */
extern "C" unsigned long long wenkernel_timer_frequency(void);

namespace wenkernel::cgroup {

namespace {

Cgroup g_nodes[kMaxNodes];
Hierarchy g_hier[kMaxHierarchies];
bool s_ready = false;

int str_len(const char* s) { int n = 0; while (s[n]) ++n; return n; }
void str_copy(char* d, const char* s, int max) {
    int i = 0;
    for (; i + 1 < max && s[i]; ++i) d[i] = s[i];
    d[i] = 0;
}
bool str_eq(const char* a, const char* b) {
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == *b;
}
void mem_zero(void* p, unsigned long n) {
    unsigned char* b = static_cast<unsigned char*>(p);
    for (unsigned long i = 0; i < n; ++i) b[i] = 0;
}

/* ---- 小文本构造器（buf 满即截断，返回写入长度） ---- */
struct Out {
    char* b;
    unsigned long cap;
    unsigned long n;
    void ch(char c) { if (n + 1 < cap) b[n++] = c; }
    void str(const char* s) { while (*s) ch(*s++); }
    void u64dec(u64 v) {
        char d[24]; int k = 0;
        if (v == 0) d[k++] = '0';
        while (v) { d[k++] = static_cast<char>('0' + (v % 10)); v /= 10; }
        while (k) ch(d[--k]);
    }
    void i64dec(long long v) {
        if (v < 0) { ch('-'); u64dec(static_cast<u64>(-v)); }
        else u64dec(static_cast<u64>(v));
    }
    long done() { return static_cast<long>(n); }
};

const char* const kV2Names[] = {
    "cgroup.procs", "cgroup.threads", "cgroup.controllers", "cgroup.subtree_control",
    "cgroup.type", "cgroup.events", "cgroup.stat", "cgroup.freeze", "cgroup.kill",
    "cgroup.max.depth", "cgroup.max.descendants",
    "cpu.weight", "cpu.max", "cpu.stat", "cpu.pressure",
    "memory.max", "memory.current", "memory.peak", "memory.events", "memory.stat",
    "memory.pressure",
    "pids.max", "pids.current", "pids.events",
    "cpuset.cpus", "cpuset.mems", "cpuset.cpus.effective", "cpuset.mems.effective",
    "io.max", "io.stat", "io.pressure",
};
constexpr unsigned kV2Count = sizeof(kV2Names) / sizeof(kV2Names[0]);

const char* const kV1CpuNames[] = {
    "tasks", "cgroup.procs", "cpu.shares", "cpu.cfs_quota_us", "cpu.cfs_period_us", "cpu.stat",
};
const char* const kV1MemNames[] = {
    "tasks", "cgroup.procs", "memory.limit_in_bytes", "memory.usage_in_bytes",
    "memory.max_usage_in_bytes", "memory.failcnt", "memory.stat",
};
const char* const kV1PidNames[] = {
    "tasks", "cgroup.procs", "pids.max", "pids.current", "pids.events",
};
const char* const kV1CpusetNames[] = {
    "tasks", "cgroup.procs", "cpuset.cpus", "cpuset.mems",
};

const char* const* v1_names(int kind, unsigned* count) {
    switch (kind) {
        case 1: *count = sizeof(kV1CpuNames) / sizeof(kV1CpuNames[0]); return kV1CpuNames;
        case 2: *count = sizeof(kV1MemNames) / sizeof(kV1MemNames[0]); return kV1MemNames;
        case 3: *count = sizeof(kV1PidNames) / sizeof(kV1PidNames[0]); return kV1PidNames;
        case 4: *count = sizeof(kV1CpusetNames) / sizeof(kV1CpusetNames[0]); return kV1CpusetNames;
        default: *count = 0; return nullptr;
    }
}

/* 默认值。 */
void node_defaults(Cgroup* c, int slot, const char* name) {
    mem_zero(c, sizeof(*c));
    c->used = true;
    c->slot = slot;
    str_copy(c->name, name, kNameMax);
    c->cpu_weight = 100;
    c->cpu_period_us = 100000;
    c->cpu_period_ticks = 0;
    c->cpu_max_quota_us = 0;
    c->mem_max = 0;
    c->pids_max = -1;
    c->cpuset_cpus = 1;
    c->cpuset_mems = 1;
}

Cgroup* alloc_node(int slot, const char* name) {
    for (int i = 0; i < kMaxNodes; ++i) {
        if (!g_nodes[i].used) {
            node_defaults(&g_nodes[i], slot, name);
            g_nodes[i].index = static_cast<u32>(i);
            return &g_nodes[i];
        }
    }
    return nullptr;
}

Hierarchy* hier_for_slot(int slot) {
    for (int i = 0; i < kMaxHierarchies; ++i) {
        if (g_hier[i].used && g_hier[i].slot == slot) return &g_hier[i];
    }
    return nullptr;
}

Cgroup* task_node(sched::Task* t, int slot) {
    if (t && t->cg[slot]) return static_cast<Cgroup*>(t->cg[slot]);
    Hierarchy* h = hier_for_slot(slot);
    return h ? h->root : nullptr;
}

int v1_kind_from_name(const char* name, unsigned len) {
    struct { const char* n; int k; } tab[] = {
        {"cpu", 1}, {"cpuacct", 1}, {"memory", 2}, {"pids", 3}, {"cpuset", 4},
    };
    for (auto& e : tab) {
        unsigned i = 0;
        for (; i < len && e.n[i] && name[i] == e.n[i]; ++i) {}
        if (i == len && e.n[i] == 0) return e.k;
    }
    return 0;
}

int slot_of_kind(int kind) {
    switch (kind) {
        case 1: return kSlotCpu;
        case 2: return kSlotMemory;
        case 3: return kSlotPids;
        case 4: return kSlotCpuset;
        default: return -1;
    }
}

/* 遍历所有存活任务。 */
template <typename Fn>
void for_each_task(Fn fn) {
    u32 count = sched::wenkernel_proc_pid_count();
    for (u32 i = 0; i < count; ++i) {
        long pid = sched::wenkernel_proc_pid_at(i);
        if (pid <= 0) continue;
        sched::Task* t = sched::task_find_pid(static_cast<u64>(pid));
        if (t) fn(t);
    }
}

bool in_subtree(Cgroup* node, Cgroup* root) {
    for (Cgroup* c = node; c; c = c->parent) {
        if (c == root) return true;
    }
    return false;
}

void apply_freeze(Cgroup* root) {
    const bool frozen = root->frozen;
    for_each_task([&](sched::Task* t) {
        Cgroup* c = task_node(t, root->slot);
        if (c && in_subtree(c, root)) t->cg_frozen = frozen;
    });
}

} // namespace

/* ---- 初始化 ---- */

void init() {
    if (s_ready) return;
    mem_zero(g_nodes, sizeof(g_nodes));    mem_zero(g_hier, sizeof(g_hier));

    Hierarchy* v2 = &g_hier[0];
    v2->used = true;
    v2->version = 2;
    v2->kind = -1;
    v2->slot = kSlotV2;
    v2->id = 0;
    v2->root = alloc_node(kSlotV2, "/");
    s_ready = true;
}

Hierarchy* hierarchy_from_sb(void* fs_data) {
    return static_cast<Hierarchy*>(fs_data);
}

Cgroup* node_at(u64 index) {
    if (index >= kMaxNodes || !g_nodes[index].used) return nullptr;
    return &g_nodes[index];
}

u64 node_index(const Cgroup* c) { return c ? c->index : 0; }

/* ---- 层级 ---- */

Hierarchy* ensure_hierarchy(int version, const char* controllers) {
    if (!s_ready) init();
    if (version == 2) return &g_hier[0];

    int kind = 0;
    if (controllers) {
        const char* p = controllers;
        while (*p) {
            while (*p == ',' || *p == ' ') ++p;
            const char* s = p;
            while (*p && *p != ',' && *p != ' ') ++p;
            if (p > s) {
                int k = v1_kind_from_name(s, static_cast<unsigned>(p - s));
                if (k) { kind = k; break; }
            }
        }
    }
    if (kind == 0) kind = 1;

    for (int i = 0; i < kMaxHierarchies; ++i) {
        if (g_hier[i].used && g_hier[i].version == 1 && g_hier[i].kind == kind) {
            return &g_hier[i];
        }
    }
    for (int i = 0; i < kMaxHierarchies; ++i) {
        if (!g_hier[i].used) {
            Hierarchy* h = &g_hier[i];
            h->used = true;
            h->version = 1;
            h->kind = kind;
            h->slot = slot_of_kind(kind);
            h->id = 1u + static_cast<u32>(kind);
            h->root = alloc_node(h->slot, "/");
            if (!h->root) { h->used = false; return nullptr; }
            /* 已存在的任务默认挂到新层级根。 */
            for_each_task([&](sched::Task* t) {
                if (!t->cg[h->slot]) {
                    t->cg[h->slot] = h->root;
                    h->root->procs++;
                }
            });
            return h;
        }
    }
    return nullptr;
}

Cgroup* create_child(Hierarchy* h, Cgroup* parent, const char* name) {
    if (!h || !parent || !name || !name[0]) return nullptr;
    const int n = str_len(name);
    if (n >= kNameMax) return nullptr;
    if (parent->nchildren >= kMaxChildren) return nullptr;
    for (int i = 0; i < parent->nchildren; ++i) {
        Cgroup* c = node_at(parent->children[i]);
        if (c && str_eq(c->name, name)) return nullptr;
    }
    Cgroup* c = alloc_node(h->slot, name);
    if (!c) return nullptr;
    c->parent = parent;
    c->cpu_weight = parent->cpu_weight;
    c->cpu_max_quota_us = parent->cpu_max_quota_us;
    c->cpu_period_us = parent->cpu_period_us;
    c->mem_max = parent->mem_max;
    c->pids_max = parent->pids_max;
    c->cpuset_cpus = parent->cpuset_cpus;
    c->cpuset_mems = parent->cpuset_mems;
    c->frozen = parent->frozen;
    parent->children[parent->nchildren++] = static_cast<u16>(c->index);
    return c;
}

int remove_child(Hierarchy* h, Cgroup* c) {
    if (!h || !c || c == h->root) return -22;
    if (c->nchildren != 0 || c->procs != 0) return -16; /* EBUSY */
    Cgroup* p = c->parent;
    if (!p) return -22;
    for (int i = 0; i < p->nchildren; ++i) {
        if (p->children[i] == c->index) {
            for (int j = i; j + 1 < p->nchildren; ++j) p->children[j] = p->children[j + 1];
            p->nchildren--;
            c->used = false;
            return 0;
        }
    }
    return -2;
}

/* ---- 任务生命周期 ---- */

void task_created(sched::Task* t) {
    if (!s_ready || !t) return;
    sched::Task* parent = t->tg_leader ? t->tg_leader : t->parent;
    for (int i = 0; i < kMaxHierarchies; ++i) {
        Hierarchy* h = &g_hier[i];
        if (!h->used) continue;
        Cgroup* c = nullptr;
        if (parent && parent->cg[h->slot]) c = static_cast<Cgroup*>(parent->cg[h->slot]);
        if (!c) c = h->root;
        t->cg[h->slot] = c;
        c->procs++;
        t->cg_frozen = c->frozen;
        /* 冻结中的 cgroup 里新建任务会被 pick_next 直接跳过（永不运行），
         * 症状是「进程 fork 成功但子进程毫无输出」，这条日志是唯一线索。 */
        if (c->frozen) {
            klog_printf(KLOG_ERROR, "cgroup", "task %d created in frozen cgroup %s (will never run)",
                        static_cast<int>(t->pid), c->name);
        }
    }
}

void task_exit(sched::Task* t) {
    if (!s_ready || !t) return;
    for (int i = 0; i < kMaxHierarchies; ++i) {
        Hierarchy* h = &g_hier[i];
        if (!h->used) continue;
        Cgroup* c = static_cast<Cgroup*>(t->cg[h->slot]);
        if (c && c->procs > 0) c->procs--;
        t->cg[h->slot] = nullptr;
    }
    if (t->cg_mem_bytes && g_hier[0].used) {
        Cgroup* c = static_cast<Cgroup*>(t->cg[kSlotV2]);
        if (!c) c = g_hier[0].root;
        if (c->mem_current >= t->cg_mem_bytes) c->mem_current -= t->cg_mem_bytes;
        else c->mem_current = 0;
        t->cg_mem_bytes = 0;
    }
}

/* 契约（与 rust/wenkernel-sys/src/syscall.rs 的 cgroup_fork_allowed 一致）：
 * 返回 0 = 允许 fork；返回负 errno（-EAGAIN） = 拒绝。
 * 曾写成 bool 语义（1=允许 / 0=拒绝），而 Rust 侧按 `== 0` 判定允许，
 * 两边相反 → 所有 fork/vfork/clone 恒被拦成 -EAGAIN，用户态 busybox init
 * 只看到 "can't fork"。改语义前先同步 Rust 侧判定。 */
int can_fork() {
    if (!s_ready) return 0;
    sched::Task* t = sched::current();
    for (int i = 0; i < kMaxHierarchies; ++i) {
        Hierarchy* h = &g_hier[i];
        if (!h->used || h->slot != kSlotPids) continue;
        Cgroup* c = task_node(t, kSlotPids);
        if (c && c->pids_max >= 0 && static_cast<long>(c->procs) >= c->pids_max) {
            klog_printf(KLOG_DEBUG, "cgroup", "fork denied by v1 pids.max (node=%s procs=%d max=%d)",
                        c->name, static_cast<int>(c->procs), static_cast<int>(c->pids_max));
            return -11; /* -EAGAIN */
        }
    }
    /* v2 的 pids 控制器。 */
    if (g_hier[0].used) {
        Cgroup* c = task_node(t, kSlotV2);
        if (c && c->pids_max >= 0 && static_cast<long>(c->procs) >= c->pids_max) {
            klog_printf(KLOG_DEBUG, "cgroup", "fork denied by v2 pids.max (node=%s procs=%d max=%d)",
                        c->name, static_cast<int>(c->procs), static_cast<int>(c->pids_max));
            return -11; /* -EAGAIN */
        }
    }
    return 0;
}

/* ---- 内存记账 ---- */

/* 找到一个「当前超限」的 cgroup（无则 nullptr）。 */
Cgroup* over_limit(u64 bytes) {
    sched::Task* t = sched::current();
    int slots[2] = {kSlotV2, kSlotMemory};
    for (int s = 0; s < 2; ++s) {
        Hierarchy* h = hier_for_slot(slots[s]);
        if (!h) continue;
        Cgroup* c = task_node(t, slots[s]);
        if (c && c->mem_max && c->mem_current + bytes > c->mem_max) return c;
    }
    return nullptr;
}

/* M16.1：内存压力联动的分配检查。
 *
 * 超限时先尝试回收（页缓存是纯可回收的，匿名页按 kswapd 的路径换出），
 * 回收后再判一次；仍然超限才拒分配并记账 failcnt。回收是**全局**的：
 * 本内核没有 per-cgroup 页链表，做不到精准回收越限组的页（偏差见
 * docs/memory.md）。只在压力点上回收，正常分配零额外开销。 */
int mem_check(u64 bytes) {
    if (!s_ready || bytes == 0) return 0;
    Cgroup* c = over_limit(bytes);
    if (!c) return 0;
    /* 第一轮：丢页缓存（最便宜，且不影响任何进程的数据）。 */
    (void)wenkernel::pcache::shrink(256);
    c = over_limit(bytes);
    if (c) {
        /* 第二轮：换出匿名页（kswapd 的同一入口，任务上下文、允许停等 IO）。 */
        (void)wenkernel::mm::swap_reclaim(64);
        c = over_limit(bytes);
    }
    if (!c) return 0;
    c->mem_failcnt++;
    c->mem_events_max++;
    return -12; /* ENOMEM */
}

int mem_charge(u64 bytes) {
    if (!s_ready || bytes == 0) return 0;
    sched::Task* t = sched::current();
    int slots[2] = {kSlotV2, kSlotMemory};
    for (int s = 0; s < 2; ++s) {
        if (!hier_for_slot(slots[s])) continue;
        Cgroup* c = task_node(t, slots[s]);
        if (!c) continue;
        c->mem_current += bytes;
        if (c->mem_current > c->mem_peak) c->mem_peak = c->mem_current;
    }
    if (t) t->cg_mem_bytes += bytes;
    return 0;
}

void mem_uncharge(u64 bytes) {
    if (!s_ready || bytes == 0) return;
    sched::Task* t = sched::current();
    int slots[2] = {kSlotV2, kSlotMemory};
    for (int s = 0; s < 2; ++s) {
        if (!hier_for_slot(slots[s])) continue;
        Cgroup* c = task_node(t, slots[s]);
        if (!c) continue;
        c->mem_current = c->mem_current >= bytes ? c->mem_current - bytes : 0;
    }
    if (t) t->cg_mem_bytes = t->cg_mem_bytes >= bytes ? t->cg_mem_bytes - bytes : 0;
}

/* ---- CPU ---- */

void sched_tick(sched::Task* t) {
    if (!s_ready || !t) return;
    int slots[2] = {kSlotV2, kSlotCpu};
    for (int s = 0; s < 2; ++s) {
        Hierarchy* h = hier_for_slot(slots[s]);
        if (!h) continue;
        Cgroup* c = task_node(t, slots[s]);
        if (!c) continue;
        c->cpu_ticks_period++;
        c->cpu_ticks_total++;
        if (c->cpu_max_quota_us && c->cpu_period_ticks
            && c->cpu_ticks_period > c->cpu_period_ticks) {
            t->cg_throttled = true;
            c->cpu_nr_throttled++;
        }
    }
}

void timer_tick() {
    if (!s_ready) return;
    for (int i = 0; i < kMaxNodes; ++i) {
        Cgroup* c = &g_nodes[i];
        if (!c->used || c->cpu_max_quota_us == 0) continue;
        if (c->cpu_period_ticks == 0) {
            u64 hz = wenkernel_timer_frequency();
            if (hz == 0) hz = 100;
            c->cpu_period_ticks = (c->cpu_period_us * hz) / 1000000ULL;
            if (c->cpu_period_ticks == 0) c->cpu_period_ticks = 1;
        }
        c->cpu_ticks_period++;
        if (c->cpu_ticks_period >= c->cpu_period_ticks) {
            c->cpu_ticks_period = 0;
            c->cpu_nr_periods++;
            for_each_task([&](sched::Task* t) {
                if (static_cast<Cgroup*>(t->cg[c->slot]) == c) t->cg_throttled = false;
            });
        }
    }
}

/* ---- cgroupfs 文件接口 ---- */

unsigned file_count(const Hierarchy* h) {
    if (!h) return 0;
    if (h->version == 2) return kV2Count;
    unsigned n = 0;
    v1_names(h->kind, &n);
    return n;
}

const char* file_name(const Hierarchy* h, unsigned slot) {
    if (!h) return nullptr;
    if (h->version == 2) {
        if (slot >= kV2Count) return nullptr;
        return kV2Names[slot];
    }
    unsigned n = 0;
    const char* const* names = v1_names(h->kind, &n);
    return slot < n ? names[slot] : nullptr;
}

u32 file_mode(const Hierarchy* h, unsigned slot) {
    const char* n = file_name(h, slot);
    if (!n) return 0;
    if (str_eq(n, "cgroup.procs") || str_eq(n, "cgroup.threads")
        || str_eq(n, "cgroup.subtree_control") || str_eq(n, "cgroup.freeze")
        || str_eq(n, "cgroup.kill") || str_eq(n, "tasks")) {
        return 0644;
    }
    if (str_eq(n, "cpu.weight") || str_eq(n, "cpu.max") || str_eq(n, "memory.max")
        || str_eq(n, "pids.max") || str_eq(n, "cpuset.cpus") || str_eq(n, "cpuset.mems")
        || str_eq(n, "cpu.shares") || str_eq(n, "cpu.cfs_quota_us")
        || str_eq(n, "cpu.cfs_period_us") || str_eq(n, "memory.limit_in_bytes")
        || str_eq(n, "io.max")) {
        return 0644;
    }
    return 0444;
}

/* 路径文本：/a/b。 */
static void build_path(Cgroup* c, char* out, unsigned long cap) {
    const char* parts[16];
    int n = 0;
    for (Cgroup* p = c; p && n < 16; p = p->parent) parts[n++] = p->name;
    unsigned long k = 0;
    if (n == 0) { if (cap > 1) { out[0] = '/'; k = 1; } }
    for (int i = n - 1; i >= 0; --i) {
        if (i != n - 1 || parts[i][0] != '/') {
            if (k + 1 < cap) out[k++] = '/';
        }
        const char* s = parts[i];
        if (i == n - 1 && s[0] == '/') s = "";
        for (; *s && k + 1 < cap; ++s) out[k++] = *s;
    }
    if (k == 0 && cap > 1) out[k++] = '/';
    out[k] = 0;
}

/* 解析十进制；"max" 返回 max_sentinel。 */
static bool parse_u64(const char* s, unsigned long len, u64* out) {
    unsigned long i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\n' || s[i] == '\t')) ++i;
    if (i >= len) return false;
    u64 v = 0;
    bool any = false;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        v = v * 10 + static_cast<u64>(s[i] - '0');
        ++i;
        any = true;
    }
    if (!any) return false;
    *out = v;
    return true;
}

static bool is_max(const char* s, unsigned long len) {
    while (len && (*s == ' ' || *s == '\n')) { ++s; --len; }
    return len >= 3 && s[0] == 'm' && s[1] == 'a' && s[2] == 'x';
}

/* v2：populated 语义覆盖整个子树（含后代 cgroup 的进程）。 */
bool subtree_populated(const Hierarchy* h, const Cgroup* c) {
    (void)h;
    if (!c) return false;
    if (c->procs != 0) return true;
    for (u16 i = 0; i < c->nchildren; ++i) {
        u16 idx = c->children[i];
        if (idx < kMaxNodes && g_nodes[idx].used && subtree_populated(h, &g_nodes[idx])) {
            return true;
        }
    }
    return false;
}

long file_read(const Hierarchy* h, Cgroup* c, unsigned slot, char* buf, unsigned long len) {
    if (!h || !c || !buf || len == 0) return -22;
    Out o{buf, len, 0};
    const char* n = file_name(h, slot);
    if (!n) return -2;

    if (str_eq(n, "cgroup.procs") || str_eq(n, "cgroup.threads") || str_eq(n, "tasks")) {
        for_each_task([&](sched::Task* t) {
            if (static_cast<Cgroup*>(t->cg[h->slot]) != c) return;
            u64 local = ns::pid_local(t->pid);
            if (local == 0) local = t->pid;
            o.u64dec(local);
            o.ch('\n');
        });
        return o.done();
    }
    if (str_eq(n, "cgroup.controllers")) {
        /* v2 委托：非根 cgroup 只暴露父 cgroup 已通过 subtree_control
         * 下放的控制器（systemd 靠这个判断能委托什么）。 */
        u32 avail = c->parent ? c->parent->subtree_mask : 0x1F;
        if (avail & 1) o.str("cpuset ");
        if (avail & 2) o.str("cpu ");
        if (avail & 4) o.str("io ");
        if (avail & 8) o.str("memory ");
        if (avail & 16) o.str("pids ");
        o.ch('\n');
        return o.done();
    }
    if (str_eq(n, "cgroup.subtree_control")) {
        if (c->subtree_mask & 1) o.str("cpuset ");
        if (c->subtree_mask & 2) o.str("cpu ");
        if (c->subtree_mask & 4) o.str("io ");
        if (c->subtree_mask & 8) o.str("memory ");
        if (c->subtree_mask & 16) o.str("pids ");
        o.ch('\n');
        return o.done();
    }
    if (str_eq(n, "cgroup.type")) { o.str("domain\n"); return o.done(); }
    if (str_eq(n, "cgroup.events")) {
        /* v2：populated 反映整个子树是否有进程，不只是本 cgroup。 */
        o.str("populated "); o.u64dec(subtree_populated(h, c) ? 1 : 0);
        o.str("\nfrozen "); o.u64dec(c->frozen ? 1 : 0);
        o.ch('\n');
        return o.done();
    }
    if (str_eq(n, "cgroup.stat")) {
        o.str("nr_descendants "); o.u64dec(c->nchildren);
        o.str("\nnr_dying_descendants 0\n");
        return o.done();
    }
    if (str_eq(n, "cgroup.freeze")) { o.u64dec(c->frozen ? 1 : 0); o.ch('\n'); return o.done(); }
    if (str_eq(n, "cgroup.kill")) { o.ch('0'); o.ch('\n'); return o.done(); }
    if (str_eq(n, "cgroup.max.depth")) { o.str("8\n"); return o.done(); }
    if (str_eq(n, "cgroup.max.descendants")) { o.str("4096\n"); return o.done(); }

    if (str_eq(n, "cpu.weight")) { o.u64dec(c->cpu_weight); o.ch('\n'); return o.done(); }
    if (str_eq(n, "cpu.max") || str_eq(n, "cpu.cfs_quota_us")) {
        if (c->cpu_max_quota_us == 0) o.str("max");
        else o.u64dec(c->cpu_max_quota_us);
        if (str_eq(n, "cpu.max")) { o.ch(' '); o.u64dec(c->cpu_period_us); }
        o.ch('\n');
        return o.done();
    }
    if (str_eq(n, "cpu.cfs_period_us")) { o.u64dec(c->cpu_period_us); o.ch('\n'); return o.done(); }
    if (str_eq(n, "cpu.shares")) {
        /* v1 shares 与 v2 weight 的比例换算：1024 shares ≈ 100 weight。 */
        o.u64dec(c->cpu_weight * 1024 / 100); o.ch('\n'); return o.done();
    }
    if (str_eq(n, "cpu.stat")) {
        u64 hz = wenkernel_timer_frequency(); if (hz == 0) hz = 100;
        o.str("usage_usec "); o.u64dec(c->cpu_ticks_total * 1000000ULL / hz);
        o.str("\nuser_usec "); o.u64dec(c->cpu_ticks_total * 1000000ULL / hz);
        o.str("\nsystem_usec 0\nnr_periods "); o.u64dec(c->cpu_nr_periods);
        o.str("\nnr_throttled "); o.u64dec(c->cpu_nr_throttled);
        o.str("\nthrottled_usec 0\n");
        return o.done();
    }
    if (str_eq(n, "cpu.pressure") || str_eq(n, "memory.pressure") || str_eq(n, "io.pressure")) {
        o.str("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
        o.str("full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
        return o.done();
    }

    if (str_eq(n, "memory.max") || str_eq(n, "memory.limit_in_bytes")) {
        if (c->mem_max == 0) o.str("max");
        else o.u64dec(c->mem_max);
        o.ch('\n');
        return o.done();
    }
    if (str_eq(n, "memory.current") || str_eq(n, "memory.usage_in_bytes")) {
        o.u64dec(c->mem_current); o.ch('\n'); return o.done();
    }
    if (str_eq(n, "memory.peak") || str_eq(n, "memory.max_usage_in_bytes")) {
        o.u64dec(c->mem_peak); o.ch('\n'); return o.done();
    }
    if (str_eq(n, "memory.failcnt")) { o.u64dec(c->mem_failcnt); o.ch('\n'); return o.done(); }
    if (str_eq(n, "memory.events")) {
        o.str("low 0\nhigh 0\nmax "); o.u64dec(c->mem_events_max);
        o.str("\noom 0\noom_kill 0\n");
        return o.done();
    }
    if (str_eq(n, "memory.stat")) {
        o.str("anon "); o.u64dec(c->mem_current);
        o.str("\nfile 0\nkernel 0\nslab 0\n");
        return o.done();
    }

    if (str_eq(n, "pids.max")) {
        if (c->pids_max < 0) o.str("max");
        else o.i64dec(c->pids_max);
        o.ch('\n');
        return o.done();
    }
    if (str_eq(n, "pids.current")) { o.u64dec(c->procs); o.ch('\n'); return o.done(); }
    if (str_eq(n, "pids.events")) {
        o.str("max "); o.u64dec(c->pids_events_max); o.ch('\n');
        return o.done();
    }

    if (str_eq(n, "cpuset.cpus") || str_eq(n, "cpuset.cpus.effective")) {
        o.u64dec(c->cpuset_cpus); o.ch('\n'); return o.done();
    }
    if (str_eq(n, "cpuset.mems") || str_eq(n, "cpuset.mems.effective")) {
        o.u64dec(c->cpuset_mems); o.ch('\n'); return o.done();
    }
    if (str_eq(n, "io.max")) { o.str("max\n"); return o.done(); }
    if (str_eq(n, "io.stat")) { return 0; }
    return -2;
}

long file_write(Hierarchy* h, Cgroup* c, unsigned slot, const char* buf, unsigned long len) {
    if (!h || !c || !buf) return -22;
    const char* n = file_name(h, slot);
    if (!n) return -2;
    u64 v = 0;

    if (str_eq(n, "cgroup.procs") || str_eq(n, "cgroup.threads") || str_eq(n, "tasks")) {
        unsigned long i = 0;
        u64 local = 0;
        bool any = false;
        while (i <= len) {
            if (i == len || buf[i] == '\n' || buf[i] == ' ' || buf[i] == '\t') {
                if (any) {
                    u64 g = ns::pid_global(local);
                    if (g == 0) g = local;
                    sched::Task* t = sched::task_find_pid(g);
                    if (t) {
                        Cgroup* old = static_cast<Cgroup*>(t->cg[h->slot]);
                        if (old && old->procs > 0) old->procs--;
                        t->cg[h->slot] = c;
                        c->procs++;
                        t->cg_frozen = c->frozen;
                    }
                    local = 0;
                    any = false;
                }
            } else if (buf[i] >= '0' && buf[i] <= '9') {
                local = local * 10 + static_cast<u64>(buf[i] - '0');
                any = true;
            } else {
                local = 0;
                any = false;
            }
            ++i;
        }
        return static_cast<long>(len);
    }
    if (str_eq(n, "cgroup.subtree_control")) {
        /* v2 约束：启用控制器前先解析出 enabling 位。
         * - no-internal-process：非根 cgroup 里有进程时不能启用控制器（EBUSY）
         * - 委托：只能启用父 cgroup 已下放的控制器（EPERM） */
        u32 enabling = 0;
        for (unsigned long i = 0; i < len; ++i) {
            if (buf[i] != '+') continue;
            unsigned long j = i + 1;
            while (j < len && (buf[j] == ' ' || buf[j] == '\n' || buf[j] == '\t')) ++j;
            unsigned long k = j;
            while (k < len && buf[k] != ' ' && buf[k] != '\n' && buf[k] != '\t') ++k;
            if (k - j == 6 && buf[j] == 'c' && buf[j+1] == 'p' && buf[j+2] == 'u') enabling |= 2;
            else if (k - j == 6 && buf[j] == 'm' && buf[j+1] == 'e') enabling |= 8;
            else if (k - j == 4 && buf[j] == 'p' && buf[j+1] == 'i') enabling |= 16;
            else if (k - j == 6 && buf[j] == 'c' && buf[j+1] == 'p' && buf[j+3] == 's') enabling |= 1;
            else if (k - j == 2 && buf[j] == 'i' && buf[j+1] == 'o') enabling |= 4;
            i = k;
        }
        if (enabling && c->parent) {
            if (c->procs != 0) return -16; /* EBUSY：no internal process */
            if (enabling & ~c->parent->subtree_mask) return -1; /* EPERM：未委托 */
        }
        for (unsigned long i = 0; i < len; ++i) {
            int bit = 0;
            if (buf[i] == '+') bit = 1;
            else if (buf[i] == '-') bit = 0;
            else continue;
            unsigned long j = i + 1;
            while (j < len && (buf[j] == ' ' || buf[j] == '\n' || buf[j] == '\t')) ++j;
            unsigned long k = j;
            while (k < len && buf[k] != ' ' && buf[k] != '\n' && buf[k] != '\t') ++k;
            u64 mask = 0;
            if (k - j == 6 && buf[j] == 'c' && buf[j+1] == 'p' && buf[j+2] == 'u') mask = 2;
            else if (k - j == 6 && buf[j] == 'm' && buf[j+1] == 'e') mask = 8;
            else if (k - j == 4 && buf[j] == 'p' && buf[j+1] == 'i') mask = 16;
            else if (k - j == 6 && buf[j] == 'c' && buf[j+1] == 'p' && buf[j+3] == 's') mask = 1;
            else if (k - j == 2 && buf[j] == 'i' && buf[j+1] == 'o') mask = 4;
            if (mask) {
                if (bit) c->subtree_mask |= mask;
                else c->subtree_mask &= ~mask;
            }
            i = k;
        }
        return static_cast<long>(len);
    }
    if (str_eq(n, "cgroup.freeze")) {
        if (parse_u64(buf, len, &v)) {
            c->frozen = v != 0;
            apply_freeze(c);
        }
        return static_cast<long>(len);
    }
    if (str_eq(n, "cgroup.kill")) {
        if (parse_u64(buf, len, &v) && v) {
            for_each_task([&](sched::Task* t) {
                Cgroup* tc = static_cast<Cgroup*>(t->cg[h->slot]);
                if (tc && in_subtree(tc, c)) (void)sched::signal_send(t, 9, 0, 1);
            });
        }
        return static_cast<long>(len);
    }
    if (str_eq(n, "cpu.weight") || str_eq(n, "cpu.shares")) {
        if (parse_u64(buf, len, &v)) {
            if (str_eq(n, "cpu.shares")) v = v ? (v * 100 / 1024) : 1;
            if (v == 0) v = 1;
            if (v > 10000) v = 10000;
            c->cpu_weight = v;
            /* 把权重应用到该节点当前成员（EEVDF 直接使用 Task.weight）。 */
            for_each_task([&](sched::Task* t) {
                if (static_cast<Cgroup*>(t->cg[h->slot]) != c) return;
                t->weight = v;
                t->inv_weight = (1024ULL << 20) / v;
            });
        }
        return static_cast<long>(len);
    }
    if (str_eq(n, "cpu.max") || str_eq(n, "cpu.cfs_quota_us")) {
        if (str_eq(n, "cpu.cfs_quota_us")) {
            if (is_max(buf, len)) c->cpu_max_quota_us = 0;
            else if (parse_u64(buf, len, &v)) c->cpu_max_quota_us = v;
            c->cpu_period_ticks = 0;
            return static_cast<long>(len);
        }
        /* "quota period" */
        unsigned long i = 0;
        while (i < len && (buf[i] == ' ' || buf[i] == '\t')) ++i;
        if (is_max(buf + i, len - i)) {
            c->cpu_max_quota_us = 0;
        } else if (parse_u64(buf + i, len - i, &v)) {
            c->cpu_max_quota_us = v;
        }
        while (i < len && buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\n') ++i;
        while (i < len && (buf[i] == ' ' || buf[i] == '\t')) ++i;
        if (i < len && parse_u64(buf + i, len - i, &v) && v) {
            c->cpu_period_us = v;
            c->cpu_period_ticks = 0;
        }
        for_each_task([&](sched::Task* t) {
            if (static_cast<Cgroup*>(t->cg[h->slot]) == c) t->cg_throttled = false;
        });
        return static_cast<long>(len);
    }
    if (str_eq(n, "cpu.cfs_period_us")) {
        if (parse_u64(buf, len, &v) && v) {
            c->cpu_period_us = v;
            c->cpu_period_ticks = 0;
        }
        return static_cast<long>(len);
    }
    if (str_eq(n, "memory.max") || str_eq(n, "memory.limit_in_bytes")) {
        if (is_max(buf, len)) c->mem_max = 0;
        else if (parse_u64(buf, len, &v)) c->mem_max = v;
        return static_cast<long>(len);
    }
    if (str_eq(n, "pids.max")) {
        if (is_max(buf, len)) c->pids_max = -1;
        else if (parse_u64(buf, len, &v)) c->pids_max = static_cast<long>(v);
        return static_cast<long>(len);
    }
    if (str_eq(n, "cpuset.cpus")) {
        if (parse_u64(buf, len, &v)) c->cpuset_cpus = v;
        return static_cast<long>(len);
    }
    if (str_eq(n, "cpuset.mems")) {
        if (parse_u64(buf, len, &v)) c->cpuset_mems = v;
        return static_cast<long>(len);
    }
    if (str_eq(n, "io.max")) return static_cast<long>(len);
    return -13; /* EACCES：只读文件 */
}

/* ---- /proc/<pid>/cgroup ---- */

long long proc_text_pid(unsigned pid, char* buf, unsigned long len) {
    if (!buf || len == 0) return -22;
    sched::Task* t = sched::task_find_pid(pid);
    Out o{buf, len, 0};
    if (g_hier[0].used) {
        Cgroup* c = task_node(t, kSlotV2);
        char path[128];
        if (c) build_path(c, path, sizeof(path));
        else { path[0] = '/'; path[1] = 0; }
        o.str("0::"); o.str(path); o.ch('\n');
    }
    for (int i = 1; i < kMaxHierarchies; ++i) {
        Hierarchy* h = &g_hier[i];
        if (!h->used) continue;
        Cgroup* c = task_node(t, h->slot);
        char path[128];
        if (c) build_path(c, path, sizeof(path));
        else { path[0] = '/'; path[1] = 0; }
        o.i64dec(h->id);
        o.ch(':');
        const char* nm = h->kind == 1 ? "cpu" : h->kind == 2 ? "memory"
                        : h->kind == 3 ? "pids" : "cpuset";
        o.str(nm);
        o.ch(':');
        o.str(path);
        o.ch('\n');
    }
    return o.done();
}

/* ---- 自测 ---- */

#if WENKERNEL_SELFTEST
bool selftest() {
    if (!s_ready) return false;
    Hierarchy* h = &g_hier[0];
    Cgroup* root = h->root;
    if (!root) return false;
    Cgroup* child = create_child(h, root, "selftest");
    if (!child) return false;
    char buf[256];
    long n = file_write(h, child, 11 /* cpu.weight */, "250\n", 4);
    if (n <= 0) return false;
    n = file_read(h, child, 11, buf, sizeof(buf));
    if (n <= 0) return false;
    u64 w = 0;
    if (!parse_u64(buf, static_cast<unsigned long>(n), &w) || w != 250) return false;
    n = file_write(h, child, 21 /* pids.max */, "4\n", 2);
    if (n <= 0) return false;
    n = file_read(h, child, 22 /* pids.current */, buf, sizeof(buf));
    if (n <= 0) return false;
    n = file_write(h, child, 15 /* memory.max */, "1048576\n", 8);
    if (n <= 0) return false;
    n = file_read(h, child, 16 /* memory.current */, buf, sizeof(buf));
    if (n <= 0) return false;
    n = file_write(h, child, 7 /* cgroup.freeze */, "1\n", 2);
    if (n <= 0) return false;
    child->frozen = false;
    /* 契约回归守卫：pids.max 用尽时 can_fork() 必须返非 0（-EAGAIN），
     * 有配额时必须返 0。曾因 C++ 侧按 bool（1=允许）而 Rust 侧按
     * `== 0` 判定允许，两侧相反，导致所有 fork/vfork/clone 恒被拦。
     * 这里直接调 can_fork 而不靠 fork 触发，故能独立覆盖该契约。
     * 拒绝路径的 `fork denied by ...` 是 DEBUG 级，正常启动不会出现。 */
    {
        const long saved_max = root->pids_max;
        root->pids_max = 0; /* 0 配额 → 必拒 */
        const int denied = can_fork();
        root->pids_max = saved_max;
        if (denied == 0) return false; /* 该拒却放行 */
        if (can_fork() != 0) return false; /* 该放行却拒 */
    }
    if (remove_child(h, child) != 0) return false;
    return true;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::cgroup

/* ---- 桥 ---- */

extern "C" void wenkernel_cgroup_init() { wenkernel::cgroup::init(); }

#if WENKERNEL_SELFTEST
extern "C" int wenkernel_cgroup_selftest() {
    return wenkernel::cgroup::selftest() ? 0 : -1;
}
#endif /* WENKERNEL_SELFTEST */

extern "C" int wenkernel_cgroup_can_fork() { return wenkernel::cgroup::can_fork(); }
extern "C" void wenkernel_cgroup_timer_tick() { wenkernel::cgroup::timer_tick(); }
extern "C" void wenkernel_cgroup_sched_tick(void* task) {
    wenkernel::cgroup::sched_tick(static_cast<wenkernel::sched::Task*>(task));
}
extern "C" int wenkernel_cgroup_mem_check(unsigned long long bytes) {
    return wenkernel::cgroup::mem_check(bytes);
}
extern "C" int wenkernel_cgroup_mem_charge(unsigned long long bytes) {
    return wenkernel::cgroup::mem_charge(bytes);
}
extern "C" void wenkernel_cgroup_mem_uncharge(unsigned long long bytes) {
    wenkernel::cgroup::mem_uncharge(bytes);
}
extern "C" void wenkernel_cgroup_task_created(void* task) {
    wenkernel::cgroup::task_created(static_cast<wenkernel::sched::Task*>(task));
}
extern "C" void wenkernel_cgroup_task_exit(void* task) {
    wenkernel::cgroup::task_exit(static_cast<wenkernel::sched::Task*>(task));
}
extern "C" long long wenkernel_cgroup_proc_text(char* buf, unsigned long len) {
    unsigned pid = 0;
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t) pid = static_cast<unsigned>(t->pid);
    return wenkernel::cgroup::proc_text_pid(pid, buf, len);
}
extern "C" long long wenkernel_cgroup_proc_text_pid(unsigned pid, char* buf, unsigned long len) {
    return wenkernel::cgroup::proc_text_pid(pid, buf, len);
}


