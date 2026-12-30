/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_CGROUP_CGROUP_H
#define WENKERNEL_KERNEL_CGROUP_CGROUP_H

/*
 * M12.2：cgroup v2 统一层级 + cgroup v1 每控制器层级。
 *
 * 控制器：
 *   cpu    —— cpu.weight/cpu.shares 映射到 EEVDF 权重；cpu.max/cpu.cfs_quota_us
 *             以 tick 配额节流（pick_next 跳过 cg_throttled 任务）。
 *   memory —— 按用户映射长度记账（mmap/brk）；memory.max 超限拒绝映射。
 *   pids   —— fork/clone 前检查 pids.max（syscall 层返回 -EAGAIN）。
 *   cpuset —— 保存掩码；本内核调度器没有 CPU 亲和性，仅作配置面（偏差已记）。
 *
 * v1 每个控制器一棵独立层级（挂载 -o cpu / memory / pids / cpuset 时按需创建），
 * v2 是单一层级。Task.cg[] 按层级槽位保存归属节点。
 */

namespace wenkernel::sched { struct Task; }

namespace wenkernel::cgroup {

using u64 = unsigned long long;
using u32 = unsigned int;
using u16 = unsigned short;

constexpr int kMaxNodes = 512;
constexpr int kMaxChildren = 64;
constexpr int kMaxHierarchies = 5;
constexpr int kNameMax = 64;

/* Task.cg[] 槽位。 */
enum Slot {
    kSlotV2 = 0,
    kSlotCpu = 1,
    kSlotMemory = 2,
    kSlotPids = 3,
    kSlotCpuset = 4,
};

struct Cgroup;

struct Hierarchy {
    bool used;
    int version;   /* 1 或 2 */
    int kind;      /* v2: -1；v1: 1=cpu 2=memory 3=pids 4=cpuset */
    int slot;      /* Task.cg[] 下标 */
    u32 id;        /* v1 层级 id（/proc/<pid>/cgroup 首列） */
    Cgroup* root;
};

struct Cgroup {
    bool used;
    u32 index;          /* 节点池下标（cgroupfs 的 inode 编码） */
    int slot;           /* 所属层级的 Task.cg 槽位 */
    Cgroup* parent;
    u16 nchildren;
    u16 children[kMaxChildren];
    char name[kNameMax];
    u32 procs;          /* cgroup.procs 中的任务数 */
    /* cpu */
    u64 cpu_weight;
    u64 cpu_max_quota_us; /* 0 = unlimited */
    u64 cpu_period_us;
    u64 cpu_period_ticks;
    u64 cpu_ticks_period;
    u64 cpu_ticks_total;
    u64 cpu_nr_periods;
    u64 cpu_nr_throttled;
    u32 subtree_mask;
    /* memory（字节） */
    u64 mem_max;        /* 0 = unlimited（Linux 的 "max" 也落到 0） */
    u64 mem_current;
    u64 mem_peak;
    u64 mem_failcnt;
    u64 mem_events_max;
    /* pids */
    long pids_max;      /* -1 = max */
    u64 pids_events_max;
    /* cpuset */
    u64 cpuset_cpus;
    u64 cpuset_mems;
    bool frozen;
};

void init();
bool selftest();

/* 生命周期/记账（task.cpp 与 sched.cpp 调用）。 */
void task_created(sched::Task* t);
void task_exit(sched::Task* t);
/* 0 = 允许 fork；负 errno（-EAGAIN） = pids.max 已满。Rust 侧按 `== 0`
 * 判定允许，两侧语义必须一致（详见 cgroup.cpp 中该函数的注释）。 */
int can_fork();
int mem_check(u64 bytes);
int mem_charge(u64 bytes);
void mem_uncharge(u64 bytes);
void sched_tick(sched::Task* t);
void timer_tick();

/* cgroupfs 后端接口。 */
Hierarchy* hierarchy_from_sb(void* fs_data);
Hierarchy* ensure_hierarchy(int version, const char* controllers);
Cgroup* create_child(Hierarchy* h, Cgroup* parent, const char* name);
int remove_child(Hierarchy* h, Cgroup* c);
Cgroup* node_at(u64 index);
u64 node_index(const Cgroup* c);
unsigned file_count(const Hierarchy* h);
const char* file_name(const Hierarchy* h, unsigned slot);
u32 file_mode(const Hierarchy* h, unsigned slot);
long file_read(const Hierarchy* h, Cgroup* c, unsigned slot, char* buf, unsigned long len);
long file_write(Hierarchy* h, Cgroup* c, unsigned slot, const char* buf, unsigned long len);

/* 创建超级块：version=2 或 1；controllers 为逗号分隔的控制器名（v1 用）。 */
void* make_sb(int version, const char* controllers);

} // namespace wenkernel::cgroup

/* ---- Rust/syscall 桥 ---- */
extern "C" {
void wenkernel_cgroup_init();
int wenkernel_cgroup_selftest();
int wenkernel_cgroup_can_fork();
int wenkernel_cgroup_mem_check(unsigned long long bytes);
int wenkernel_cgroup_mem_charge(unsigned long long bytes);
void wenkernel_cgroup_mem_uncharge(unsigned long long bytes);
void wenkernel_cgroup_task_created(void* task);
void wenkernel_cgroup_task_exit(void* task);
long long wenkernel_cgroup_proc_text(char* buf, unsigned long len);
long long wenkernel_cgroup_proc_text_pid(unsigned pid, char* buf, unsigned long len);
void* wenkernel_cgroup_make_sb(int version, const char* controllers);
}

#endif /* WENKERNEL_KERNEL_CGROUP_CGROUP_H */

