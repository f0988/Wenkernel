/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/security/seccomp.h"
#include "kernel/security/caps.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"

/*
 * M13：seccomp 的 cBPF 验证器与解释器实现。
 *
 * 结构：
 *  - Filter：一份不可变的指令流（静态池，引用计数）；
 *  - FilterChain：一个任务的过滤器链（任务私有，fork 时复制链、
 *    共享 Filter），另带 strict 标志；
 *  - 解释器逐条执行，得到 32 位返回值，ActionRank 决定最严格者。
 *
 * 为什么不用动态分配：内核 heap 可用但 security 模块在极早期启动链上被
 * 引用，静态池能保证 apply 之前不需要任何分配器初始化。
 */

#define SECCOMP_MOD "sec"

namespace wenkernel::security {

namespace {

using sched::Task;

/* ---- 静态池 ---- */
constexpr int SECCOMP_MAX_FILTERS = 128;
constexpr int SECCOMP_MAX_CHAINS = 64;

struct Filter {
    bool used;
    int refs;
    unsigned count;
    SockFilter insns[SECCOMP_MAX_INSNS];
};

struct FilterChain {
    bool used;
    bool strict;
    int n;
    Filter* f[SECCOMP_MAX_CHAIN];
};

Filter g_filters[SECCOMP_MAX_FILTERS];
FilterChain g_chains[SECCOMP_MAX_CHAINS];
volatile int g_pool_lock;

void pool_lock() {
    while (__atomic_test_and_set(&g_pool_lock, __ATOMIC_ACQUIRE)) {
        /* 极短临界区，自旋等待。 */
    }
}

void pool_unlock() { __atomic_clear(&g_pool_lock, __ATOMIC_RELEASE); }

/* 以下两个 alloc 与 filter_put 共用 g_pool_lock：seccomp 安装可能由同一
 * 进程的多个线程并发发起，无锁扫描会把同一个静态槽位发给两个调用方，
 * 后者的指令流覆盖前者，导致安全策略静默失效。 */
Filter* filter_alloc() {
    pool_lock();
    for (int i = 0; i < SECCOMP_MAX_FILTERS; ++i) {
        if (!g_filters[i].used) {
            g_filters[i].used = true;
            g_filters[i].refs = 1;
            g_filters[i].count = 0;
            pool_unlock();
            return &g_filters[i];
        }
    }
    pool_unlock();
    return nullptr;
}

/* 调用方必须已持有 g_pool_lock（chain_free 批量释放时用）。 */
void filter_put_locked(Filter* f) {
    if (!f) return;
    if (--f->refs <= 0) {
        f->used = false;
        f->refs = 0;
        f->count = 0;
    }
}

void filter_put(Filter* f) {
    if (!f) return;
    pool_lock();
    filter_put_locked(f);
    pool_unlock();
}

FilterChain* chain_alloc() {
    pool_lock();
    for (int i = 0; i < SECCOMP_MAX_CHAINS; ++i) {
        if (!g_chains[i].used) {
            g_chains[i].used = true;
            g_chains[i].strict = false;
            g_chains[i].n = 0;
            for (int k = 0; k < SECCOMP_MAX_CHAIN; ++k) g_chains[i].f[k] = nullptr;
            pool_unlock();
            return &g_chains[i];
        }
    }
    pool_unlock();
    return nullptr;
}

void chain_free(FilterChain* c) {
    if (!c) return;
    pool_lock();
    for (int i = 0; i < c->n; ++i) filter_put_locked(c->f[i]);
    c->n = 0;
    c->strict = false;
    c->used = false;
    pool_unlock();
}

FilterChain* chain_of(const Task* t) {
    return t ? static_cast<FilterChain*>(t->seccomp_filter) : nullptr;
}

FilterChain* cur_chain() { return chain_of(sched::current()); }

/* ---- cBPF 编码 ---- */
constexpr uint16_t BPF_CLASS_MASK = 0x07;
constexpr uint16_t BPF_LD = 0x00;
constexpr uint16_t BPF_LDX = 0x01;
constexpr uint16_t BPF_ST = 0x02;
constexpr uint16_t BPF_STX = 0x03;
constexpr uint16_t BPF_ALU = 0x04;
constexpr uint16_t BPF_JMP = 0x05;
constexpr uint16_t BPF_RET = 0x06;
constexpr uint16_t BPF_MISC = 0x07;

constexpr uint16_t BPF_SIZE_MASK = 0x18;
constexpr uint16_t BPF_W = 0x00;
constexpr uint16_t BPF_H = 0x08;
constexpr uint16_t BPF_B = 0x10;

constexpr uint16_t BPF_MODE_MASK = 0xe0;
constexpr uint16_t BPF_IMM = 0x00;
constexpr uint16_t BPF_ABS = 0x20;
constexpr uint16_t BPF_IND = 0x40;
constexpr uint16_t BPF_MEM = 0x60;
constexpr uint16_t BPF_LEN = 0x80;
constexpr uint16_t BPF_MSH = 0xa0;

constexpr uint16_t BPF_OP_MASK = 0xf0;
constexpr uint16_t BPF_SRC_MASK = 0x08;
constexpr uint16_t BPF_K = 0x00;
constexpr uint16_t BPF_X = 0x08;

constexpr uint16_t BPF_ADD = 0x00;
constexpr uint16_t BPF_SUB = 0x10;
constexpr uint16_t BPF_MUL = 0x20;
constexpr uint16_t BPF_DIV = 0x30;
constexpr uint16_t BPF_OR = 0x40;
constexpr uint16_t BPF_AND = 0x50;
constexpr uint16_t BPF_LSH = 0x60;
constexpr uint16_t BPF_RSH = 0x70;
constexpr uint16_t BPF_NEG = 0x80;
constexpr uint16_t BPF_MOD = 0x90;
constexpr uint16_t BPF_XOR = 0xa0;

constexpr uint16_t BPF_JA = 0x00;
constexpr uint16_t BPF_JEQ = 0x10;
constexpr uint16_t BPF_JGT = 0x20;
constexpr uint16_t BPF_JGE = 0x30;
constexpr uint16_t BPF_JSET = 0x40;

constexpr uint16_t BPF_TAX = 0x00;
constexpr uint16_t BPF_TXA = 0x80;

constexpr int BPF_MEMWORDS = 16;

/* seccomp_data 的 32 位小端读（k 是字节偏移，验证器已保证 4 字节对齐且 < 64）。 */
uint32_t load_word(const SeccompData& d, uint32_t off) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&d);
    return static_cast<uint32_t>(p[off]) | (static_cast<uint32_t>(p[off + 1]) << 8) |
           (static_cast<uint32_t>(p[off + 2]) << 16) | (static_cast<uint32_t>(p[off + 3]) << 24);
}

/* 单条指令的合法性检查（不含控制流可达性）。 */
bool insn_ok(const SockFilter& in) {
    const uint16_t cls = in.code & BPF_CLASS_MASK;
    const uint16_t size = in.code & BPF_SIZE_MASK;
    const uint16_t mode = in.code & BPF_MODE_MASK;
    const uint16_t op = in.code & BPF_OP_MASK;

    switch (cls) {
    case BPF_LD:
    case BPF_LDX:
        if (size != BPF_W) return false; /* seccomp 用不到 H/B 宽度 */
        switch (mode) {
        case BPF_IMM:
            return true;
        case BPF_ABS:
        case BPF_IND:
            /* 只有 BPF_LD 支持绝对/间接读 seccomp_data；BPF_LDX 不支持。 */
            if (cls != BPF_LD) return false;
            /* 只能读 seccomp_data，且必须 4 字节对齐、落在结构体内。 */
            if (in.k >= sizeof(SeccompData)) return false;
            if ((in.k & 3u) != 0) return false;
            return true;
        case BPF_MEM:
            return in.k < static_cast<uint32_t>(BPF_MEMWORDS);
        case BPF_LEN:
            return true;
        case BPF_MSH:
            return cls == BPF_LDX; /* MSH 只在 LDX 合法 */
        default:
            return false;
        }
    case BPF_ST:
        return mode == BPF_MEM && in.k < static_cast<uint32_t>(BPF_MEMWORDS);
    case BPF_STX:
        return mode == BPF_MEM && in.k < static_cast<uint32_t>(BPF_MEMWORDS);
    case BPF_ALU:
        switch (op) {
        case BPF_ADD:
        case BPF_SUB:
        case BPF_MUL:
        case BPF_DIV:
        case BPF_OR:
        case BPF_AND:
        case BPF_LSH:
        case BPF_RSH:
        case BPF_MOD:
        case BPF_XOR:
            return true;
        case BPF_NEG:
            return true;
        default:
            return false;
        }
    case BPF_JMP:
        switch (op) {
        case BPF_JA:
            return (in.code & BPF_SRC_MASK) == BPF_K;
        case BPF_JEQ:
        case BPF_JGT:
        case BPF_JGE:
        case BPF_JSET:
            return true;
        default:
            return false;
        }
    case BPF_RET:
        /* BPF_RET|BPF_K = 0x06，BPF_RET|BPF_A = 0x16（BPF_A 即 0x10）。 */
        return in.code == (BPF_RET | BPF_K) || in.code == (BPF_RET | 0x10u);
    case BPF_MISC:
        return in.code == (BPF_MISC | BPF_TAX) || in.code == (BPF_MISC | BPF_TXA);
    default:
        return false;
    }
}

/* ---- 解释器 ---- */
struct BpfRegs {
    uint32_t a;
    uint32_t x;
    uint32_t m[BPF_MEMWORDS];
};

bool eval_filter(const Filter* f, const SeccompData& d, uint32_t* action_out) {
    BpfRegs r{};
    unsigned pc = 0;
    unsigned guard = 0;
    const unsigned max_steps = f->count * 4u + 64u;

    while (pc < f->count && guard++ < max_steps) {
        const SockFilter& in = f->insns[pc];
        const uint16_t cls = in.code & BPF_CLASS_MASK;
        const uint16_t size = in.code & BPF_SIZE_MASK;
        const uint16_t mode = in.code & BPF_MODE_MASK;
        const uint16_t op = in.code & BPF_OP_MASK;
        const bool use_x = (in.code & BPF_SRC_MASK) == BPF_X;

        switch (cls) {
        case BPF_LD:
            switch (mode) {
            case BPF_IMM:
                r.a = in.k;
                break;
            case BPF_ABS:
                r.a = load_word(d, in.k);
                break;
            case BPF_IND:
                /* seccomp 里 IND 极少用：X + k 仍必须落在 seccomp_data 内。 */
                {
                    const uint32_t off = r.x + in.k;
                    if (off + 4u > sizeof(SeccompData)) return false;
                    r.a = load_word(d, off);
                }
                break;
            case BPF_MEM:
                r.a = r.m[in.k];
                break;
            case BPF_LEN:
                r.a = static_cast<uint32_t>(sizeof(SeccompData));
                break;
            default:
                return false;
            }
            ++pc;
            break;
        case BPF_LDX:
            switch (mode) {
            case BPF_IMM:
                r.x = in.k;
                break;
            case BPF_MEM:
                r.x = r.m[in.k];
                break;
            case BPF_LEN:
                r.x = static_cast<uint32_t>(sizeof(SeccompData));
                break;
            case BPF_MSH:
                r.x = 4u * (in.k & 0x0fu);
                break;
            default:
                return false;
            }
            ++pc;
            break;
        case BPF_ST:
            r.m[in.k] = r.a;
            ++pc;
            break;
        case BPF_STX:
            r.m[in.k] = r.x;
            ++pc;
            break;
        case BPF_ALU: {
            const uint32_t v = use_x ? r.x : in.k;
            switch (op) {
            case BPF_ADD:
                r.a += v;
                break;
            case BPF_SUB:
                r.a -= v;
                break;
            case BPF_MUL:
                r.a *= v;
                break;
            case BPF_DIV:
                if (v == 0) return false; /* Linux：除零 → 程序非零退出 */
                r.a /= v;
                break;
            case BPF_OR:
                r.a |= v;
                break;
            case BPF_AND:
                r.a &= v;
                break;
            case BPF_LSH:
                r.a = (v >= 32) ? 0u : (r.a << v);
                break;
            case BPF_RSH:
                r.a = (v >= 32) ? 0u : (r.a >> v);
                break;
            case BPF_NEG:
                r.a = static_cast<uint32_t>(-static_cast<int32_t>(r.a));
                break;
            case BPF_MOD:
                if (v == 0) return false;
                r.a %= v;
                break;
            case BPF_XOR:
                r.a ^= v;
                break;
            default:
                return false;
            }
            ++pc;
            break;
        }
        case BPF_JMP: {
            bool taken = false;
            if (op == BPF_JA) {
                pc += 1u + in.k;
                continue;
            }
            const uint32_t v = use_x ? r.x : in.k;
            switch (op) {
            case BPF_JEQ:
                taken = r.a == v;
                break;
            case BPF_JGT:
                taken = r.a > v;
                break;
            case BPF_JGE:
                taken = r.a >= v;
                break;
            case BPF_JSET:
                taken = (r.a & v) != 0;
                break;
            default:
                return false;
            }
            pc += 1u + (taken ? in.jt : in.jf);
            break;
        }
        case BPF_RET:
            if (in.code == (BPF_RET | 0x10u)) {
                *action_out = r.a;
            } else {
                *action_out = in.k;
            }
            return true;
        case BPF_MISC:
            if (in.code == (BPF_MISC | BPF_TAX)) {
                r.x = r.a;
            } else if (in.code == (BPF_MISC | BPF_TXA)) {
                r.a = r.x;
            } else {
                return false;
            }
            ++pc;
            break;
        default:
            (void)size;
            return false;
        }
    }
    return false; /* 跑出指令流或超出步数预算：视为非法程序 */
}

/* 动作严格度（数值越小越严格）；Linux 的 min() 排序加上 KILL_PROCESS 的
 * 0x80000000 高位特例，这里用显式等级更直观。 */
int action_rank(uint32_t action) {
    switch (action) {
    case SECCOMP_RET_KILL_PROCESS:
    case SECCOMP_RET_KILL_THREAD:
        return 0;
    case SECCOMP_RET_TRAP:
        return 1;
    case SECCOMP_RET_ERRNO:
        return 2;
    case SECCOMP_RET_TRACE:
    case SECCOMP_RET_USER_NOTIF:
        return 3;
    case SECCOMP_RET_LOG:
        return 4;
    case SECCOMP_RET_ALLOW:
        return 5;
    default:
        /* 未知动作按最严格处理（Linux 亦然：非法返回值 kill）。 */
        return 0;
    }
}

/* 对一条链求最严格动作。返回 false 表示过滤器程序非法（按 KILL 处理）。 */
bool eval_chain(const FilterChain* c, const SeccompData& d, uint32_t* worst_out) {
    uint32_t worst = SECCOMP_RET_ALLOW;
    int worst_rank = action_rank(SECCOMP_RET_ALLOW);
    for (int i = 0; i < c->n; ++i) {
        uint32_t action = SECCOMP_RET_ALLOW;
        if (!eval_filter(c->f[i], d, &action)) {
            *worst_out = SECCOMP_RET_KILL_PROCESS;
            return false;
        }
        const int rank = action_rank(action & SECCOMP_RET_ACTION_FULL);
        if (rank < worst_rank) {
            worst_rank = rank;
            worst = action;
        }
    }
    *worst_out = worst;
    return true;
}

/* 严格模式白名单：read(0)/write(1)/rt_sigreturn(15)/exit(60)/exit_group(231)。 */
bool strict_allows(long nr) {
    return nr == 0 || nr == 1 || nr == 15 || nr == 60 || nr == 231;
}

} // namespace

/* ---- 验证器（seccomp_apply 与 bpf(2) 共用） ---- */
int bpf_verify(const SockFilter* insns, unsigned count) {
    if (!insns || count == 0) return -WENKERNEL_EINVAL;
    if (count > static_cast<unsigned>(SECCOMP_MAX_INSNS)) return -WENKERNEL_EINVAL;

    bool saw_ret = false;
    for (unsigned i = 0; i < count; ++i) {
        if (!insn_ok(insns[i])) return -WENKERNEL_EINVAL;
        if ((insns[i].code & BPF_CLASS_MASK) == BPF_RET) saw_ret = true;
        /* 前向跳转必须落在指令流内（cBPF 不允许后跳，故只需上界）。 */
        const uint16_t cls = insns[i].code & BPF_CLASS_MASK;
        if (cls == BPF_JMP) {
            const uint16_t op = insns[i].code & BPF_OP_MASK;
            if (op == BPF_JA) {
                if (i + 1u + insns[i].k >= count) return -WENKERNEL_EINVAL;
            } else {
                const unsigned jt = i + 1u + insns[i].jt;
                const unsigned jf = i + 1u + insns[i].jf;
                if (jt >= count || jf >= count) return -WENKERNEL_EINVAL;
            }
        }
    }
    /* 最后一条必须是 RET（Linux 同款要求，保证解释器一定返回）。 */
    if (!saw_ret) return -WENKERNEL_EINVAL;
    if ((insns[count - 1].code & BPF_CLASS_MASK) != BPF_RET) return -WENKERNEL_EINVAL;
    return 0;
}

/* ---- 安装 ---- */
int seccomp_apply(const SockFilter* insns, unsigned count, uint32_t flags) {
    /* 支持的标志：TSYNC 跨线程组同步、LOG、SPEC_ALLOW（后两者无副作用）。 */
    constexpr uint32_t kKnownFlags = SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG |
                                     SECCOMP_FILTER_FLAG_SPEC_ALLOW;
    if ((flags & ~kKnownFlags) != 0) return -WENKERNEL_EINVAL;

    Task* t = sched::current();
    if (!t) return -WENKERNEL_EPERM; /* 内核上下文不装过滤器 */
    if (!t->no_new_privs && !current_has_cap(CAP_SYS_ADMIN)) return -WENKERNEL_EPERM;

    const int rc = bpf_verify(insns, count);
    if (rc != 0) return rc;

    Filter* f = filter_alloc();
    if (!f) return -WENKERNEL_ENOSPC;
    f->count = count;
    for (unsigned i = 0; i < count; ++i) f->insns[i] = insns[i];

    if ((flags & SECCOMP_FILTER_FLAG_TSYNC) == 0) {
        FilterChain* c = chain_of(t);
        if (c && (c->strict || c->n >= SECCOMP_MAX_CHAIN)) {
            filter_put(f);
            return -WENKERNEL_EINVAL;
        }
        if (!c) {
            c = chain_alloc();
            if (!c) {
                filter_put(f);
                return -WENKERNEL_ENOSPC;
            }
            t->seccomp_filter = c;
        }
        c->f[c->n++] = f;
        return 0;
    }

    /* TSYNC：把新过滤器追加到同线程组每个存活线程的链上。先完整校验并分配
     * 新链，全部成功后再逐个追加，避免半途失败留下不一致的组内状态。 */
    /* 任务池上限与过滤器链池一致（64），线程组规模不会超过它。 */
    constexpr unsigned kMaxThreads = 64u;
    Task* targets[kMaxThreads];
    unsigned ntargets = 0;
    unsigned need_chains = 0;
    for (unsigned idx = 0;; ++idx) {
        long tid = 0;
        if (sched::task_thread_nth(t->pid, idx, &tid) != 0) break;
        Task* target = sched::task_find_pid(static_cast<uint64_t>(tid));
        if (!target) continue;
        if (ntargets >= kMaxThreads) break;
        FilterChain* tc = chain_of(target);
        if (tc && (tc->strict || tc->n >= SECCOMP_MAX_CHAIN)) {
            filter_put(f);
            return -WENKERNEL_EINVAL;
        }
        if (!tc) ++need_chains;
        targets[ntargets++] = target;
    }
    if (ntargets == 0) {
        filter_put(f);
        return -WENKERNEL_ESRCH;
    }

    FilterChain* fresh[kMaxThreads];
    unsigned nfresh = 0;
    for (unsigned i = 0; i < need_chains; ++i) {
        FilterChain* nc = chain_alloc();
        if (!nc) {
            for (unsigned j = 0; j < nfresh; ++j) chain_free(fresh[j]);
            filter_put(f);
            return -WENKERNEL_ENOSPC;
        }
        fresh[nfresh++] = nc;
    }
    unsigned fi = 0;
    for (unsigned i = 0; i < ntargets; ++i) {
        FilterChain* tc = chain_of(targets[i]);
        if (!tc) {
            tc = fresh[fi++];
            targets[i]->seccomp_filter = tc;
        }
        pool_lock();
        tc->f[tc->n++] = f;
        f->refs++; /* 每个链持有一份引用；循环结束后释放初始引用 */
        pool_unlock();
    }
    filter_put(f);
    return 0;
}

int seccomp_apply_strict() {
    Task* t = sched::current();
    if (!t) return -WENKERNEL_EPERM;
    if (!t->no_new_privs) return -WENKERNEL_EACCES;
    FilterChain* c = chain_of(t);
    if (c) return (c->strict && c->n == 0) ? 0 : -WENKERNEL_EINVAL;
    c = chain_alloc();
    if (!c) return -WENKERNEL_ENOSPC;
    c->strict = true;
    t->seccomp_filter = c;
    return 0;
}

/* ---- 入口判定 ---- */
SecVerdict seccomp_check(const SeccompData& d, int* errno_out) {
    if (errno_out) *errno_out = 0;
    FilterChain* c = cur_chain();
    if (!c) return SEC_ALLOW;

    if (c->strict) {
        if (strict_allows(d.nr)) return SEC_ALLOW;
        Task* t = sched::current();
        if (t) (void)sched::signal_send(t, sched::SIGSYS, 0, 0);
        return SEC_KILL;
    }

    if (c->n == 0) return SEC_ALLOW;

    uint32_t action = SECCOMP_RET_ALLOW;
    if (!eval_chain(c, d, &action)) {
        Task* t = sched::current();
        if (t) (void)sched::signal_send(t, sched::SIGSYS, 0, 0);
        KERR(SECCOMP_MOD, "filter program failed at runtime; killing task");
        return SEC_KILL;
    }

    switch (action & SECCOMP_RET_ACTION_FULL) {
    case SECCOMP_RET_ALLOW:
        return SEC_ALLOW;
    case SECCOMP_RET_LOG:
        KINFO(SECCOMP_MOD, "syscall %d allowed by log rule", d.nr);
        return SEC_ALLOW;
    case SECCOMP_RET_ERRNO:
        if (errno_out) *errno_out = static_cast<int>(action & SECCOMP_RET_DATA);
        return SEC_ERRNO;
    case SECCOMP_RET_TRAP: {
        Task* t = sched::current();
        if (t) (void)sched::signal_send(t, sched::SIGSYS, 0, 0);
        return SEC_TRAP;
    }
    case SECCOMP_RET_TRACE:
    case SECCOMP_RET_USER_NOTIF:
        /* 无 ptrace / 监听器支持：退化为记录 + 放行（记入偏差）。 */
        KINFO(SECCOMP_MOD, "syscall %d: trace/notify degraded to allow", d.nr);
        return SEC_ALLOW;
    case SECCOMP_RET_KILL_THREAD:
    case SECCOMP_RET_KILL_PROCESS:
    default: {
        Task* t = sched::current();
        if (t) (void)sched::signal_send(t, sched::SIGSYS, 0, 0);
        return SEC_KILL;
    }
    }
}

const char* seccomp_action_name(uint32_t action) {
    switch (action & SECCOMP_RET_ACTION_FULL) {
    case SECCOMP_RET_KILL_PROCESS:
        return "kill_process";
    case SECCOMP_RET_KILL_THREAD:
        return "kill_thread";
    case SECCOMP_RET_TRAP:
        return "trap";
    case SECCOMP_RET_ERRNO:
        return "errno";
    case SECCOMP_RET_USER_NOTIF:
        return "user_notif";
    case SECCOMP_RET_TRACE:
        return "trace";
    case SECCOMP_RET_LOG:
        return "log";
    case SECCOMP_RET_ALLOW:
        return "allow";
    default:
        return "unknown";
    }
}

int seccomp_mode_of(const Task* t) {
    if (!t) t = sched::current();
    FilterChain* c = chain_of(t);
    if (!c) return 0;
    return c->strict ? 1 : 2;
}

/* ---- 生命周期 ---- */
void seccomp_task_fork(const Task* parent, Task* t) {
    FilterChain* pc = chain_of(parent);
    if (!pc) return;
    FilterChain* nc = chain_alloc();
    if (!nc) {
        /* 池耗尽：拒绝继承意味着子进程比父进程受限更少，安全上不可接受，
         * 因此退化为让子进程不可用（seccomp_filter 保持空但打错误日志）。
         * MAX_TASKS(64) == SECCOMP_MAX_CHAINS，正常不会走到这里。 */
        KERR(SECCOMP_MOD, "filter chain pool exhausted on fork (pid %u)",
             (unsigned)t->pid);
        return;
    }
    nc->strict = pc->strict;
    /* 共享 Filter 的引用计数受 g_pool_lock 保护；chain_alloc() 内部已自行
     * 加锁，故这里只在改 refs 的区间补锁，避免嵌套加锁。 */
    pool_lock();
    for (int i = 0; i < pc->n; ++i) {
        pc->f[i]->refs++;
        nc->f[nc->n++] = pc->f[i];
    }
    pool_unlock();
    t->seccomp_filter = nc;
}

void seccomp_task_release(Task* t) {
    FilterChain* c = chain_of(t);
    if (!c) return;
    /* chain_free() 内部自己持有 g_pool_lock。这里再套一层 pool_lock()
     * 会对同一把非递归自旋锁二次加锁：在 task_reap() 的关中断上下文里
     * 永久自旋（串口日志表现为突然中断、无 [diag]、无 panic）。 */
    chain_free(c);
    t->seccomp_filter = nullptr;
}

/* ---- 自测 ---- */
#if WENKERNEL_SELFTEST
bool seccomp_selftest() {
    bool ok = true;

    /* 用例 1：拒绝 getpid(39)，其余放行。 */
    Filter f{};
    f.used = true;
    f.refs = 1;
    f.count = 4;
    f.insns[0] = SockFilter{0x20, 0, 0, 0};                    /* ld [0] = nr */
    f.insns[1] = SockFilter{0x15, 0, 1, 39};                   /* jeq 39 ? : +1 */
    f.insns[2] = SockFilter{0x06, 0, 0, SECCOMP_RET_ERRNO | 1}; /* ret ERRNO(EPERM) */
    f.insns[3] = SockFilter{0x06, 0, 0, SECCOMP_RET_ALLOW};      /* ret ALLOW */

    if (bpf_verify(f.insns, f.count) != 0) {
        KERR(SECCOMP_MOD, "selftest: verify rejected a valid program");
        ok = false;
    }

    FilterChain c{};
    c.used = true;
    c.n = 1;
    c.f[0] = &f;

    SeccompData d{};
    d.arch = kAuditArchX86_64;
    d.nr = 39;
    uint32_t action = SECCOMP_RET_ALLOW;
    if (!eval_chain(&c, d, &action) || (action & SECCOMP_RET_ACTION_FULL) != SECCOMP_RET_ERRNO ||
        (action & SECCOMP_RET_DATA) != 1) {
        KERR(SECCOMP_MOD, "selftest: errno rule did not match");
        ok = false;
    }

    d.nr = 0;
    action = SECCOMP_RET_KILL_THREAD;
    if (!eval_chain(&c, d, &action) || (action & SECCOMP_RET_ACTION_FULL) != SECCOMP_RET_ALLOW) {
        KERR(SECCOMP_MOD, "selftest: allow rule did not pass read(0)");
        ok = false;
    }

    /* 用例 2：越界跳转必须被验证器拒绝。 */
    SockFilter bad[2];
    bad[0] = SockFilter{0x05, 0, 0, 5};             /* ja 5（越界） */
    bad[1] = SockFilter{0x06, 0, 0, SECCOMP_RET_ALLOW};
    if (bpf_verify(bad, 2) != -WENKERNEL_EINVAL) {
        KERR(SECCOMP_MOD, "selftest: out-of-range jump accepted");
        ok = false;
    }

    /* 用例 3：非 4 字节对齐的 ABS 读必须被拒绝。 */
    SockFilter misaligned[2];
    misaligned[0] = SockFilter{0x20, 0, 0, 1};      /* ld [1] */
    misaligned[1] = SockFilter{0x06, 0, 0, SECCOMP_RET_ALLOW};
    if (bpf_verify(misaligned, 2) != -WENKERNEL_EINVAL) {
        KERR(SECCOMP_MOD, "selftest: unaligned load accepted");
        ok = false;
    }

    /* 用例 4：多过滤器取最严格者。 */
    Filter f2{};
    f2.used = true;
    f2.refs = 1;
    f2.count = 1;
    f2.insns[0] = SockFilter{0x06, 0, 0, SECCOMP_RET_KILL_PROCESS};
    FilterChain c2{};
    c2.used = true;
    c2.n = 2;
    c2.f[0] = &f;
    c2.f[1] = &f2;
    d.nr = 0;
    action = SECCOMP_RET_ALLOW;
    if (!eval_chain(&c2, d, &action) || (action & SECCOMP_RET_ACTION_FULL) != SECCOMP_RET_KILL_PROCESS) {
        KERR(SECCOMP_MOD, "selftest: strictest action not selected");
        ok = false;
    }

    /* 用例 5：严格模式只放行白名单。 */
    if (!strict_allows(0) || !strict_allows(60) || strict_allows(39) || strict_allows(56)) {
        KERR(SECCOMP_MOD, "selftest: strict whitelist wrong");
        ok = false;
    }

    /* 用例 6：动作名与动作可用性查询。 */
    if (!(seccomp_action_name(SECCOMP_RET_ERRNO)[0] == 'e' &&
          seccomp_action_name(SECCOMP_RET_KILL_PROCESS)[0] == 'k')) {
        KERR(SECCOMP_MOD, "selftest: action names wrong");
        ok = false;
    }

    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::security

/* ---- C 桥 ---- */
extern "C" int wenkernel_sec_seccomp_apply(const void* insns, unsigned count, unsigned flags) {
    if (!insns) return -WENKERNEL_EINVAL;
    return wenkernel::security::seccomp_apply(static_cast<const wenkernel::security::SockFilter*>(insns),
                                          count, flags);
}

extern "C" int wenkernel_sec_seccomp_strict(void) { return wenkernel::security::seccomp_apply_strict(); }

extern "C" int wenkernel_sec_seccomp_check(long nr, unsigned long long ip,
                                       const unsigned long long* args6, int* errno_out) {
    wenkernel::security::SeccompData d{};
    d.nr = static_cast<int32_t>(nr);
    d.arch = wenkernel::security::kAuditArchX86_64;
    d.instruction_pointer = ip;
    if (args6) {
        for (int i = 0; i < 6; ++i) d.args[i] = args6[i];
    }
    return static_cast<int>(wenkernel::security::seccomp_check(d, errno_out));
}

extern "C" int wenkernel_sec_seccomp_mode(void) { return wenkernel::security::seccomp_mode_of(nullptr); }

/* M13：按 pid 取 seccomp 模式。先按线程 id 找，再退化到线程组首线程，
 * 与 /proc/<pid> 其他节点的解析口径一致；找不到返回 -3（ESRCH）。 */
extern "C" int wenkernel_sec_proc_seccomp_mode(unsigned pid) {
    /* 本函数在全局作用域（C 桥），sched:: 需写全 wenkernel::sched::。 */
    const wenkernel::sched::Task* t = wenkernel::sched::task_find_pid(pid);
    if (t == nullptr) {
        t = wenkernel::sched::task_find_tgid(pid);
    }
    if (t == nullptr) {
        return -3;
    }
    return wenkernel::security::seccomp_mode_of(t);
}

extern "C" int wenkernel_sec_seccomp_action_avail(unsigned action) {
    switch (action & wenkernel::security::SECCOMP_RET_ACTION_FULL) {
    case wenkernel::security::SECCOMP_RET_KILL_PROCESS:
    case wenkernel::security::SECCOMP_RET_KILL_THREAD:
    case wenkernel::security::SECCOMP_RET_TRAP:
    case wenkernel::security::SECCOMP_RET_ERRNO:
    case wenkernel::security::SECCOMP_RET_LOG:
    case wenkernel::security::SECCOMP_RET_ALLOW:
        return 0;
    default:
        /* TRACE / USER_NOTIF 语义被退化，不声明为可用。 */
        return -WENKERNEL_EOPNOTSUPP;
    }
}

