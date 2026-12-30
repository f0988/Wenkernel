/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * M13：/proc/<pid> 的「完整」面——maps / smaps / statm / wchan / syscall /
 * schedstat / limits / io / task/<tid> 的内核侧实现。
 *
 * 设计要点：
 *  - maps/smaps/statm 由**页表遍历**实时合成（arch/x86_64/mm/pagetable.h 的
 *    pagetable_walk_user_in）。本内核没有 VMA 链表：用户地址空间由 execve
 *    加载段、brk 与 mmap 游标共同决定，页表才是唯一真源。代价是拿不到
 *    每个 region 的文件名（pathname 列留空，只有 [heap] 能按 brk 区间标注）。
 *  - 文本用 klog_vformat 拼（内核无 libc），逐行追加进调用方缓冲。
 *  - 每个桥只做只读访问：拿到的 Task* 可能正在退出，因此不 deref 可能为
 *    空的 mm/fdtab，全部走 task.cpp 提供的只读访问器。
 */
#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/sched/task.h"
#include "kernel/time/timer.h"
#include "arch/x86_64/mm/pagetable.h"

#include <stdarg.h>

namespace {

using wenkernel::sched::Task;
using wenkernel::sched::TaskState;

/* 输出缓冲累加器：超界只标记 overflow，不再写；调用方最后判 overflow。 */
struct Out {
    char* p;
    unsigned long cap;
    unsigned long n;
    bool overflow;

    void raw(const char* s, unsigned long m) {
        if (overflow || n + m > cap) {
            overflow = true;
            return;
        }
        for (unsigned long i = 0; i < m; ++i) {
            p[n + i] = s[i];
        }
        n += m;
    }

    void fmt(const char* f, ...) {
        if (overflow) {
            return;
        }
        char tmp[192];
        va_list ap;
        va_start(ap, f);
        const unsigned long m = klog_vformat(tmp, sizeof(tmp), f, ap);
        va_end(ap);
        if (m >= sizeof(tmp)) { /* 单行被截断：按坏行处理 */
            overflow = true;
            return;
        }
        raw(tmp, m);
    }
};

/* ---- 页表遍历：把连续且权限相同的 4 KiB 页合并成 region ---- */

struct Region {
    uint64_t start;
    uint64_t end;
    bool write;
    bool exec;
};

struct MapScan {
    Region cur;
    bool have;
    uint64_t total_pages;
    uint64_t exec_pages;
    uint64_t write_pages;
    uint64_t heap_pages;
    uint64_t heap_lo;
    uint64_t heap_hi;
};

/* 与 Linux maps 一致的权限串 rwxp（本内核无共享映射，末位恒 p）。 */
void perms_str(const Region& r, char out[5]) {
    out[0] = 'r';
    out[1] = r.write ? 'w' : '-';
    out[2] = r.exec ? 'x' : '-';
    out[3] = 'p';
    out[4] = '\0';
}

/* 输出一个 region（maps 一行；smaps 追加该 region 的明细行）。 */
void region_emit(Out& out, const MapScan& sc, const Region& r, bool smaps) {
    char perms[5];
    perms_str(r, perms);
    const uint64_t kb = ((r.end - r.start) / 4096ull) * 4ull;
    const char* name = "";
    if (sc.heap_hi > sc.heap_lo && r.start < sc.heap_hi && r.end > sc.heap_lo) {
        name = "[heap]";
    }
    out.fmt("%016llx-%016llx %s 00000000 00:00 0 %s\n", (unsigned long long)r.start,
            (unsigned long long)r.end, perms, name);
    if (!smaps) {
        return;
    }
    out.fmt("Size:           %llu kB\n", (unsigned long long)kb);
    out.fmt("KernelPageSize: 4 kB\n");
    out.fmt("MMUPageSize:    4 kB\n");
    out.fmt("Rss:            %llu kB\n", (unsigned long long)kb);
    out.fmt("Pss:            %llu kB\n", (unsigned long long)kb);
    out.fmt("Shared_Clean:   0 kB\n");
    out.fmt("Shared_Dirty:   0 kB\n");
    if (r.write) {
        out.fmt("Private_Clean:  0 kB\n");
        out.fmt("Private_Dirty:  %llu kB\n", (unsigned long long)kb);
    } else {
        out.fmt("Private_Clean:  %llu kB\n", (unsigned long long)kb);
        out.fmt("Private_Dirty:  0 kB\n");
    }
    out.fmt("VmFlags: rd%s%s ms\n", r.write ? " wr" : "", r.exec ? " ex" : "");
}

struct WalkCtx {
    Out* out;
    MapScan* sc;
    bool smaps;
};

/* pagetable_walk_user_in 的逐页回调：按 VA 升序到达。 */
bool visit_page(void* ctx, uint64_t va, uint64_t* pte) {
    WalkCtx* c = static_cast<WalkCtx*>(ctx);
    MapScan& sc = *c->sc;
    const uint64_t f = *pte;
    if ((f & wenkernel::arch::PTE_PRESENT) == 0 || (f & wenkernel::arch::PTE_USER) == 0) {
        return true; /* 换出项与内核页不计入 */
    }
    const bool write = (f & wenkernel::arch::PTE_WRITE) != 0;
    const bool exec = (f & wenkernel::arch::PTE_NX) == 0;

    sc.total_pages++;
    if (exec) sc.exec_pages++;
    if (write) sc.write_pages++;
    if (sc.heap_hi > sc.heap_lo && va >= sc.heap_lo && va < sc.heap_hi) sc.heap_pages++;

    if (sc.have && sc.cur.end == va && sc.cur.write == write && sc.cur.exec == exec) {
        sc.cur.end = va + wenkernel::arch::PAGE_SIZE;
        return true;
    }
    if (sc.have) {
        region_emit(*c->out, sc, sc.cur, c->smaps);
        if (c->out->overflow) {
            return false;
        }
    }
    sc.cur.start = va;
    sc.cur.end = va + wenkernel::arch::PAGE_SIZE;
    sc.cur.write = write;
    sc.cur.exec = exec;
    sc.have = true;
    return true;
}

/* 取任务与它的根页表（内核线程返回 root=0）。 */
bool task_root(unsigned pid, Task** out_task, uint64_t* out_root) {
    Task* t = wenkernel::sched::task_find_pid(pid);
    if (t == nullptr) {
        return false;
    }
    *out_task = t;
    *out_root = wenkernel::sched::task_mm_key(t);
    return true;
}

/* maps/smaps 共用主体。成功返回写入字节数。 */
long maps_common(unsigned pid, char* buf, unsigned long len, bool smaps) {
    if (buf == nullptr || len == 0) {
        return -WENKERNEL_EINVAL;
    }
    Task* t = nullptr;
    uint64_t root = 0;
    if (!task_root(pid, &t, &root)) {
        return -WENKERNEL_ESRCH;
    }
    Out out{buf, len, 0, false};
    if (root == 0) {
        return 0; /* 内核线程没有用户映射 */
    }
    MapScan sc{};
    sc.heap_lo = t->user_brk_start;
    sc.heap_hi = t->user_brk;
    WalkCtx wc{&out, &sc, smaps};
    (void)wenkernel::arch::pagetable_walk_user_in(root, &wc, visit_page);
    if (sc.have) {
        region_emit(out, sc, sc.cur, smaps);
    }
    if (out.overflow) {
        return -WENKERNEL_ENOSPC;
    }
    return (long)out.n;
}

} // namespace

extern "C" long wenkernel_proc_task_maps(unsigned pid, char* buf, unsigned long len, int smaps) {
    return maps_common(pid, buf, len, smaps != 0);
}

extern "C" long wenkernel_proc_task_statm(unsigned pid, unsigned long long* size,
                                      unsigned long long* resident, unsigned long long* shared,
                                      unsigned long long* text, unsigned long long* lib,
                                      unsigned long long* data, unsigned long long* dt) {
    Task* t = nullptr;
    uint64_t root = 0;
    if (!task_root(pid, &t, &root)) {
        return -WENKERNEL_ESRCH;
    }
    MapScan sc{};
    Out sink{nullptr, 0, 0, true}; /* statm 只要计数，不输出文本 */
    WalkCtx wc{&sink, &sc, false};
    if (root != 0) {
        (void)wenkernel::arch::pagetable_walk_user_in(root, &wc, visit_page);
    }
    if (size) *size = sc.total_pages;
    if (resident) *resident = sc.total_pages; /* 无换出记账：等于 size */
    if (shared) *shared = 0;                  /* 无共享映射 */
    if (text) *text = sc.exec_pages;
    if (lib) *lib = 0;                        /* 无 DSO 区间记账 */
    if (data) *data = sc.write_pages;
    if (dt) *dt = 0;
    return 0;
}

/* wchan：本内核不记录每次阻塞的具体内核函数，用「阻塞类别」近似；
 * 运行中按 Linux 返回 "0"。 */
extern "C" long wenkernel_proc_task_wchan(unsigned pid, char* buf, unsigned long len) {
    if (buf == nullptr || len == 0) {
        return -WENKERNEL_EINVAL;
    }
    Task* t = wenkernel::sched::task_find_pid(pid);
    if (t == nullptr) {
        return -WENKERNEL_ESRCH;
    }
    const char* w = "0";
    if (t->state == TaskState::Blocked) {
        if (t->futex_waiting) {
            w = "futex_wait";
        } else if (t->sig_stopped) {
            w = "do_signal_stop";
        } else {
            w = "wait_woken";
        }
    }
    Out out{buf, len, 0, false};
    out.fmt("%s\n", w);
    if (out.overflow) return -WENKERNEL_ENOSPC;
    return (long)out.n;
}

/* syscall：Linux 在任务不在系统调用中时输出 "running" 或
 * "-1 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0"。本内核不保存每任务的现场寄存器
 * 快照，因此运行中的任务报 "running"，其余报 -1 行（偏差已记文档）。 */
extern "C" long wenkernel_proc_task_syscall(unsigned pid, char* buf, unsigned long len) {
    if (buf == nullptr || len == 0) {
        return -WENKERNEL_EINVAL;
    }
    Task* t = wenkernel::sched::task_find_pid(pid);
    if (t == nullptr) {
        return -WENKERNEL_ESRCH;
    }
    Out out{buf, len, 0, false};
    if (t->on_cpu) {
        out.fmt("running\n");
    } else {
        out.fmt("-1 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n");
    }
    if (out.overflow) return -WENKERNEL_ENOSPC;
    return (long)out.n;
}

/* schedstat：runtime（ns，按滴答换算）、runqueue 等待（无记账，0）、
 * 时间片数（无记账，0）。 */
extern "C" long wenkernel_proc_task_schedstat(unsigned pid, unsigned long long* runtime_ns,
                                          unsigned long long* wait_ns,
                                          unsigned long long* slices) {
    Task* t = wenkernel::sched::task_find_pid(pid);
    if (t == nullptr) {
        return -WENKERNEL_ESRCH;
    }
    const unsigned long long hz = wenkernel::time::timer_frequency();
    const unsigned long long ns_per_tick = hz ? (1000000000ull / hz) : 1000000ull;
    if (runtime_ns) *runtime_ns = t->cpu_ticks * ns_per_tick;
    if (wait_ns) *wait_ns = 0;
    if (slices) *slices = 0;
    return 0;
}

/* io：rchar/wchar 按「read/write 搬动的字节数」计（含管道与 socket），
 * syscr/syscw 是调用次数；rbytes/wbytes 在本内核等同 rchar/wchar
 * （VFS 不区分是否真的打到块设备，偏差已记）。 */
extern "C" long wenkernel_proc_task_io(unsigned pid, unsigned long long* rchar,
                                   unsigned long long* wchar, unsigned long long* syscr,
                                   unsigned long long* syscw, unsigned long long* rbytes,
                                   unsigned long long* wbytes) {
    Task* t = wenkernel::sched::task_find_pid(pid);
    if (t == nullptr) {
        return -WENKERNEL_ESRCH;
    }
    if (rchar) *rchar = t->io_rchar;
    if (wchar) *wchar = t->io_wchar;
    if (syscr) *syscr = t->io_rsys;
    if (syscw) *syscw = t->io_wsys;
    if (rbytes) *rbytes = t->io_rbytes;
    if (wbytes) *wbytes = t->io_wbytes;
    return 0;
}

/* limits：本内核只有 fd 数量一道真实上限（FdTable.fds[TASK_FD_MAX]）与任务数上限
 * （MAX_TASKS=64），其余资源没有配额，按 Linux 的「无限制」表示。栈大小
 * 按用户栈的 8 MiB 约定报告。行格式与 Linux 一致：
 *   Limit                     Soft Limit           Hard Limit           Units */
extern "C" long wenkernel_proc_task_limits(unsigned pid, char* buf, unsigned long len) {
    if (buf == nullptr || len == 0) {
        return -WENKERNEL_EINVAL;
    }
    Task* t = wenkernel::sched::task_find_pid(pid);
    if (t == nullptr) {
        return -WENKERNEL_ESRCH;
    }
    const unsigned long long inf = ~0ull;
    const unsigned long long fdmax = (unsigned long long)wenkernel::sched::TASK_FD_MAX;
    const unsigned long long stack = 8ull * 1024ull * 1024ull;
    Out out{buf, len, 0, false};
    out.fmt("Limit                     Soft Limit           Hard Limit           Units\n");
    out.fmt("Max cpu time              %-20llu %-20llu seconds\n", inf, inf);
    out.fmt("Max file size             %-20llu %-20llu bytes\n", inf, inf);
    out.fmt("Max data size             %-20llu %-20llu bytes\n", inf, inf);
    out.fmt("Max stack size            %-20llu %-20llu bytes\n", stack, stack);
    out.fmt("Max core file size        %-20llu %-20llu bytes\n", 0ull, 0ull);
    out.fmt("Max resident set          %-20llu %-20llu bytes\n", inf, inf);
    out.fmt("Max processes             %-20llu %-20llu processes\n", 64ull, 64ull);
    out.fmt("Max open files            %-20llu %-20llu files\n", fdmax, fdmax);
    out.fmt("Max locked memory         %-20llu %-20llu bytes\n", inf, inf);
    out.fmt("Max address space         %-20llu %-20llu bytes\n", inf, inf);
    out.fmt("Max file locks            %-20llu %-20llu locks\n", inf, inf);
    out.fmt("Max pending signals       %-20llu %-20llu signals\n", 64ull, 64ull);
    out.fmt("Max msgqueue size         %-20llu %-20llu bytes\n", inf, inf);
    out.fmt("Max nice priority         %-20llu %-20llu\n", 0ull, 0ull);
    out.fmt("Max realtime priority     %-20llu %-20llu\n", 0ull, 0ull);
    out.fmt("Max realtime timeout      %-20llu %-20llu us\n", inf, inf);
    if (out.overflow) return -WENKERNEL_ENOSPC;
    return (long)out.n;
}

/* task/<tid> 目录的枚举：同线程组的第 index 个任务。 */
extern "C" long wenkernel_proc_task_thread_nth(unsigned pid, unsigned index, long* out_tid) {
    return (long)wenkernel::sched::task_thread_nth(pid, index, out_tid);
}

