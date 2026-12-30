/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/fpu/fpu.h"

#include "arch/x86_64/cpu/cpu.h"
#include "arch/x86_64/cpu/cpuid.h"
#include "config/serial.h"
#include "kernel/sched/sched.h"

namespace wenkernel::arch::fpu {

extern "C" {
void fpu_save_area(void* area);
void fpu_restore_area(const void* area);
void fpu_init_area(void* area);
void fpu_reset_live();
void fpu_set_test(unsigned long long tag);
unsigned long long fpu_check_test(unsigned long long tag);
}

namespace {

constexpr unsigned FXSAVE_SIZE = 512;
constexpr unsigned CTX_ROUNDS = 50;

bool g_initialized = false;
bool g_available = false;
/* M11.1：SMP——内核借用 FPU 期间的 live 备份与中断标志改为 per-CPU
 * （fpu.h:15 预留的迁移点）。g_errors 是诊断计数，允许良性竞争。 */
bool g_kernel_active[kMaxCpus] = {};
unsigned long long g_kernel_flags[kMaxCpus] = {};
alignas(16) unsigned char g_kernel_backup[kMaxCpus][FXSAVE_SIZE];
unsigned long long g_errors = 0;

int g_ctx_done = 0;
int g_ctx_ok = 0;

inline unsigned long long read_cr0() {
    unsigned long long v;
    __asm__ volatile("mov %%cr0, %0" : "=r"(v));
    return v;
}
inline void write_cr0(unsigned long long v) {
    __asm__ volatile("mov %0, %%cr0" : : "r"(v) : "memory");
}
inline unsigned long long read_cr4() {
    unsigned long long v;
    __asm__ volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}
inline void write_cr4(unsigned long long v) {
    __asm__ volatile("mov %0, %%cr4" : : "r"(v) : "memory");
}
inline unsigned long long irq_save_disable() {
    unsigned long long flags;
    __asm__ volatile("pushfq; cli; popq %0" : "=r"(flags) : : "memory");
    return flags;
}
inline void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    } else {
        __asm__ volatile("cli" ::: "memory");
    }
}

void copy_bytes(void* dst, const void* src, unsigned n) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    const unsigned char* s = static_cast<const unsigned char*>(src);
    for (unsigned i = 0; i < n; ++i) {
        d[i] = s[i];
    }
}

void zero_bytes(void* dst, unsigned n) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    for (unsigned i = 0; i < n; ++i) {
        d[i] = 0;
    }
}

bool aligned(const void* p) {
    return (reinterpret_cast<unsigned long long>(p) & 15ULL) == 0;
}

void ctx_thread(void* arg) {
    const unsigned tag = static_cast<unsigned>(
        reinterpret_cast<unsigned long long>(arg));
    fpu_set_test(static_cast<unsigned long long>(tag));
    bool ok = true;
    for (unsigned i = 0; i < CTX_ROUNDS; ++i) {
        sched::sched_yield();
        if (fpu_check_test(static_cast<unsigned long long>(tag)) == 0) {
            ok = false;
            break;
        }
    }
    if (ok) {
        /* 两线程可能被抢占在自增中途，用原子加避免丢失计数。 */
        __atomic_add_fetch(&g_ctx_ok, 1, __ATOMIC_SEQ_CST);
    }
    __atomic_add_fetch(&g_ctx_done, 1, __ATOMIC_SEQ_CST);
}

} // namespace

bool init() {
    if (g_initialized) {
        return g_available;
    }
    g_initialized = true;

    const CpuidResult max_leaf = cpuid(0);
    if (max_leaf.eax < 1) {
        g_available = false;
        serial_puts_line("[fpu] CPUID leaf 1 unavailable; FPU context disabled");
        return false;
    }

    const CpuidResult f = cpuid(1);
    const bool has_fpu = (f.edx & (1u << 0)) != 0;
    const bool has_fxsr = (f.edx & (1u << 24)) != 0;
    const bool has_sse = (f.edx & (1u << 25)) != 0;
    if (!has_fpu || !has_fxsr || !has_sse) {
        /* 清 CR4.OSFXSR/OSXMMEXCPT，置 CR0.EM：用户态任何 FPU/SSE 指令 #UD。 */
        unsigned long long cr0 = read_cr0();
        cr0 |= (1ULL << 2);  /* EM */
        cr0 &= ~(1ULL << 3); /* TS */
        write_cr0(cr0);
        unsigned long long cr4 = read_cr4();
        cr4 &= ~((1ULL << 9) | (1ULL << 10));
        write_cr4(cr4);
        g_available = false;
        serial_write_str("[fpu] CPUID x87=");
        serial_write_dec(has_fpu ? 1 : 0);
        serial_write_str(" fxsr=");
        serial_write_dec(has_fxsr ? 1 : 0);
        serial_write_str(" sse=");
        serial_write_dec(has_sse ? 1 : 0);
        serial_puts_line(" -> FPU context disabled");
        return false;
    }

    unsigned long long cr0 = read_cr0();
    cr0 &= ~((1ULL << 2) | (1ULL << 3)); /* EM=0, TS=0 */
    cr0 |= (1ULL << 1) | (1ULL << 5);    /* MP=1, NE=1 */
    write_cr0(cr0);

    unsigned long long cr4 = read_cr4();
    cr4 |= (1ULL << 9) | (1ULL << 10); /* OSFXSR | OSXMMEXCPT */
    write_cr4(cr4);

    /* 不用 OSXSAVE/XCR0：AVX 指令保持 #UD，避免未保存的 YMM 状态泄漏。 */
    fpu_reset_live();
    g_available = true;
    serial_puts_line("[fpu] x87+SSE2 context enabled (FXSAVE64, 512 bytes/task)");
    return true;
}

bool available() { return g_available; }

bool init_task(sched::Task* t) {
    if (t == nullptr) {
        return false;
    }
    zero_bytes(t->fpu_state, FXSAVE_SIZE);
    if (!g_available) {
        return false;
    }
    const unsigned long long flags = irq_save_disable();
    alignas(16) unsigned char live[FXSAVE_SIZE];
    fpu_save_area(live);
    fpu_init_area(t->fpu_state);
    fpu_restore_area(live);
    irq_restore(flags);
    return true;
}

bool save_task(sched::Task* t) {
    if (!g_available || t == nullptr || !aligned(t->fpu_state)) {
        if (g_available) {
            g_errors++;
        }
        return false;
    }
    fpu_save_area(t->fpu_state);
    return true;
}

bool restore_task(sched::Task* t) {
    if (!g_available || t == nullptr || !aligned(t->fpu_state)) {
        if (g_available) {
            g_errors++;
        }
        return false;
    }
    fpu_restore_area(t->fpu_state);
    return true;
}

bool save_live() {
    return save_task(sched::current());
}

bool save_to(void* area) {
    if (!g_available || area == nullptr || !aligned(area)) {
        if (g_available) {
            g_errors++;
        }
        return false;
    }
    fpu_save_area(area);
    return true;
}

bool restore_from(const void* area) {
    if (!g_available || area == nullptr || !aligned(area)) {
        if (g_available) {
            g_errors++;
        }
        return false;
    }
    fpu_restore_area(area);
    return true;
}

bool inherit_state(sched::Task* parent, sched::Task* child) {
    if (!g_available || parent == nullptr || child == nullptr) {
        return false;
    }
    if (!save_task(parent)) {
        return false;
    }
    copy_bytes(child->fpu_state, parent->fpu_state, FXSAVE_SIZE);
    return true;
}

void switch_tasks(sched::Task* prev, sched::Task* next) {
    if (!g_available) {
        return;
    }
    if (g_kernel_active[cpu_index()]) {
        /* kernel_begin() 已关中断，正常路径不应到达；记录后跳过以免覆盖临时状态。 */
        g_errors++;
        return;
    }
    if (prev != nullptr) {
        (void)save_task(prev);
    }
    if (next != nullptr) {
        (void)restore_task(next);
    }
}

bool kernel_begin() {
    const unsigned k = cpu_index();
    if (!g_available || g_kernel_active[k]) {
        return false;
    }
    g_kernel_flags[k] = irq_save_disable();
    fpu_save_area(g_kernel_backup[k]);
    fpu_reset_live();
    g_kernel_active[k] = true;
    return true;
}

void kernel_end() {
    const unsigned k = cpu_index();
    if (!g_kernel_active[k]) {
        return;
    }
    fpu_restore_area(g_kernel_backup[k]);
    g_kernel_active[k] = false;
    irq_restore(g_kernel_flags[k]);
}

void fpu_ap_init() {
    /* AP 复位默认 CR0.EM=0/TS=0/MP=0、CR4.OSFXSR=0——FXSAVE 会 #UD。
     * 只恢复控制位与干净状态；可用性探测由 BSP 一次性完成。 */
    unsigned long long cr0 = read_cr0();
    cr0 &= ~0x6ULL; /* 清 EM(bit2)/TS(bit3) */
    cr0 |= 0x22ULL;  /* 置 MP(bit1)/NE(bit5) */
    write_cr0(cr0);
    unsigned long long cr4 = read_cr4();
    cr4 |= 0x600ULL; /* OSFXSR(bit9)/OSXMMEXCPT(bit10) */
    write_cr4(cr4);
    __asm__ volatile("fninit" ::: "memory");
}

void reset_live() {
    if (!g_available) {
        return;
    }
    const unsigned long long flags = irq_save_disable();
    fpu_reset_live();
    irq_restore(flags);
}

bool selftest() {
    if (!g_available) {
        return true; /* 无 FPU 时策略是禁用，自测视为通过（由日志标注 disabled）。 */
    }

    const unsigned long long flags = irq_save_disable();
    alignas(16) unsigned char saved[FXSAVE_SIZE];
    alignas(16) unsigned char area[FXSAVE_SIZE];
    fpu_save_area(saved);

    bool ok = true;

    /* 默认状态：FCW=0x037F，MXCSR=0x1F80。 */
    fpu_init_area(area);
    const unsigned fcw = static_cast<unsigned>(area[0]) |
                         (static_cast<unsigned>(area[1]) << 8);
    const unsigned mxcsr = static_cast<unsigned>(area[24]) |
                           (static_cast<unsigned>(area[25]) << 8) |
                           (static_cast<unsigned>(area[26]) << 16) |
                           (static_cast<unsigned>(area[27]) << 24);
    ok = ok && fcw == 0x037F && mxcsr == 0x1F80;

    /* 标记设置/检查。 */
    fpu_set_test(0x1234ULL);
    ok = ok && fpu_check_test(0x1234ULL) != 0;
    ok = ok && fpu_check_test(0x1235ULL) == 0;

    /* FXSAVE/FXRSTOR 往返。 */
    fpu_set_test(0x5A5AULL);
    fpu_save_area(area);
    fpu_reset_live();
    fpu_restore_area(area);
    ok = ok && fpu_check_test(0x5A5AULL) != 0;

    /* 内核使用区必须备份/恢复 live 状态：区内改写 live，结束后恢复原标记。 */
    fpu_set_test(0xA5A5ULL);
    if (!kernel_begin()) {
        ok = false;
    } else {
        fpu_set_test(0x1111ULL);
        ok = ok && fpu_check_test(0x1111ULL) != 0;
        kernel_end();
        ok = ok && fpu_check_test(0xA5A5ULL) != 0;
    }

    fpu_restore_area(saved);
    irq_restore(flags);
    return ok;
}

bool context_selftest_start() {
    if (!g_available) {
        return false;
    }
    g_ctx_done = 0;
    g_ctx_ok = 0;
    if (sched::task_create_kernel(ctx_thread,
                                  reinterpret_cast<void*>(0x1111ULL),
                                  "fpu-A", 0) == nullptr) {
        return false;
    }
    if (sched::task_create_kernel(ctx_thread,
                                  reinterpret_cast<void*>(0x2222ULL),
                                  "fpu-B", 0) == nullptr) {
        return false;
    }
    return true;
}

int context_selftest_result() {
    if (!g_available) {
        return 1;
    }
    if (__atomic_load_n(&g_ctx_done, __ATOMIC_SEQ_CST) < 2) {
        return -1;
    }
    return __atomic_load_n(&g_ctx_ok, __ATOMIC_SEQ_CST) == 2 ? 1 : 0;
}

unsigned long long errors() { return g_errors; }

} // namespace wenkernel::arch::fpu

