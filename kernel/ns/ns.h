/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_NS_NS_H
#define WENKERNEL_KERNEL_NS_NS_H

/*
 * M12.1：Linux 命名空间（UTS/IPC/MNT/PID/NET/USER/CGROUP/TIME）。
 *
 * 设计要点：
 *  - 每个任务通过 Task.nsproxy 指向一份 NsProxy；fork/clone 共享并加引用，
 *    unshare(CLONE_NEW*) 走写时复制（只换被请求的成员），setns 需要 fd。
 *  - 命名空间对象本身带类型与全局 id（/proc/<pid>/ns/<kind> 的
 *    "kind:[id]" 魔链内容就是它），引用计数归零后回收到静态池。
 *  - 全内核只有默认命名空间在启动时创建；默认 PID 命名空间是恒等映射
 *    （局部 pid == 全局 pid），因此未使用命名空间的路径行为完全不变。
 *
 * 偏差（docs/namespaces.md 有完整表）：
 *  - NET 命名空间只有标签，网络栈仍全局共享。
 *  - IPC 命名空间只有标签（SysV IPC 未实现）。
 *  - USER 命名空间记录 uid/gid 映射，但内核没有 capability 强制。
 *  - TIME 命名空间保存单调时钟偏移，clock_gettime 由 Rust 侧可选应用。
 */

namespace wenkernel::sched { struct Task; }

namespace wenkernel::ns {

using u64 = unsigned long long;
using i64 = long long;
using u32 = unsigned int;

/* Linux clone(2) 命名空间标志（x86_64）。CLONE_NEWTIME 只由 clone3 使用，
 * 这里保留常量供 unshare 校验。 */
constexpr u64 CLONE_NEWTIME  = 0x00000080;
constexpr u64 CLONE_NEWNS    = 0x00020000;
constexpr u64 CLONE_NEWCGROUP = 0x02000000;
constexpr u64 CLONE_NEWUTS   = 0x04000000;
constexpr u64 CLONE_NEWIPC   = 0x08000000;
constexpr u64 CLONE_NEWUSER  = 0x10000000;
constexpr u64 CLONE_NEWPID   = 0x20000000;
constexpr u64 CLONE_NEWNET   = 0x40000000;

constexpr u64 NS_CLONE_MASK =
    CLONE_NEWTIME | CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS |
    CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;

/* /proc/<pid>/ns 下的 8 种魔链，顺序即目录 readdir 顺序。 */
enum NsKind : int {
    kUts = 0,
    kIpc = 1,
    kMnt = 2,
    kPid = 3,
    kNet = 4,
    kUser = 5,
    kCgroup = 6,
    kTime = 7,
    kKindCount = 8,
};

const char* kind_name(int kind);
int kind_from_name(const char* name, unsigned len);

/* 所有命名空间对象的公共头。kind 必须与对象实际类型一致。 */
struct NsBase {
    int kind;
    int refs;
    u64 id;
};

constexpr int kMaxNsObjects = 24;
constexpr int kPidMapEntries = 128;
constexpr int kUtsNameMax = 65;      /* 含结尾 0，Linux 上限 */
constexpr int kUserMapMax = 8;

struct UtsNs : NsBase {
    char nodename[kUtsNameMax];
    char domainname[kUtsNameMax];
};

struct IpcNs : NsBase {};

struct MntNs : NsBase {
    void* table; /* 由 vfs.cpp 管理的挂载表（superblock 共享） */
};

struct PidNs : NsBase {
    PidNs* parent;
    bool identity;   /* 默认命名空间：local == global，不建表 */
    bool has_init;
    bool dead;       /* init 已退出：不再允许新任务进入该 PID 命名空间 */
    u32 map_count;
    u64 next_local;
    struct Map {
        bool used;
        u64 global_pid;
        u64 local_pid;
    } map[kPidMapEntries];
};

struct NetNs : NsBase {};

struct UserNs : NsBase {
    bool has_map;                 /* 任一映射写入后为 true */
    bool uid_map_set;             /* uid_map 只允许写一次 */
    bool gid_map_set;
    bool setgroups_denied;        /* setgroups(2) 是否已禁止 */
    u32 owner_uid;
    u32 owner_gid;
    u32 uid_map_count;
    u32 gid_map_count;
    struct IdMap {
        u32 inside;
        u32 outside;
        u32 count;
    } uid_map[kUserMapMax], gid_map[kUserMapMax];
};

struct CgroupNs : NsBase {
    void* root; /* Cgroup*，cgroupfs 的可见根 */
};

struct TimeNs : NsBase {
    i64 monotonic_offset_ns;
    i64 boottime_offset_ns;
};

struct NsProxy {
    int refs;
    UtsNs* uts;
    IpcNs* ipc;
    MntNs* mnt;
    PidNs* pid;              /* 任务自身所在的 PID 命名空间 */
    PidNs* pid_for_children; /* 下一次 fork/clone 子任务的 PID 命名空间 */
    NetNs* net;
    UserNs* user;
    CgroupNs* cgroup;
    TimeNs* time;
};

/* 启动时创建默认命名空间（kmain 在任务创建前调用；重复调用无副作用）。 */
void init();
bool ready();

NsProxy* default_proxy();
NsProxy* proxy_ref(NsProxy* p);
void proxy_put(NsProxy* p);

/* 当前任务（或默认）的 proxy。 */
NsProxy* current_proxy();

/* 取某个任务所在的命名空间对象（不存在时返回 nullptr）。 */
NsBase* task_ns(sched::Task* t, int kind);

/* 内核侧 PID 视图。global 是 Task.pid；local 是调用者 PID 命名空间里的号。 */
u64 self_local_pid();
u64 parent_local_pid();
u64 pid_local(u64 global_pid);
u64 pid_global(u64 local_pid);
bool pid_visible(u64 global_pid);

/* fork/clone 子任务落地时调用（创建/继承 proxy，处理 CLONE_NEW*）。 */
void task_created(sched::Task* child, sched::Task* parent, u64 clone_flags);
/* 任务退出：init 退出时标记 PID 命名空间 dead 并尽力向其余成员投 SIGKILL。 */
void task_exit(sched::Task* t);

/* unshare(2) / setns(2)；返回 0 或 -errno。 */
int unshare_flags(u64 flags);
int setns(int kind, u64 id);

/* /proc 文本接口。 */
long link_text(u64 global_pid, int kind, char* buf, unsigned long len);
long proc_cgroup_text(char* buf, unsigned long len);
long uname_field(int field, char* buf, unsigned long len); /* 0=nodename 1=domain */

/* M28：USER 命名空间映射。kind: 0=uid, 1=gid。
 * 读写按目标 pid（0 表示当前任务）的 USER 命名空间；写要求 euid==0 且只写一次。 */
long user_map_text(unsigned pid, int kind, char* buf, unsigned long len);
long user_map_write(unsigned pid, int kind, const char* buf, unsigned long len);
long user_setgroups_text(unsigned pid, char* buf, unsigned long len);
long user_setgroups_write(unsigned pid, const char* buf, unsigned long len);
/* 内核 id <-> 调用者 USER 命名空间 id；无映射时恒等。越界映射为 65534。 */
u32 user_id_to_outside(int kind, u32 id);
u32 user_id_to_inside(int kind, u32 id);

/* vfs_open 的魔链解析：path 命中 /proc/.../ns/<kind> 时返回 kind 并填 id。 */
int lookup_link(const char* path, u64* out_id);

/* 启动期自测（kernel/init/kmain.cpp 的自测线程调用）。 */
bool selftest();

} // namespace wenkernel::ns

#endif /* WENKERNEL_KERNEL_NS_NS_H */

