/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/sched/acct.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/task.h"
#include "kernel/security/caps.h"
#include "kernel/time/timer.h"

/*
 * M19: process accounting.
 *
 * The record written on every user process exit is the Linux acct_v3 layout
 * (64 bytes, no padding):
 *
 *   0  ac_flag      u8    ACCT_FLAG_*
 *   1  ac_version   u8    3 (ACCT_BYTEORDER = 0 on little endian)
 *   2  ac_tty       u16
 *   4  ac_exitcode  u32
 *   8  ac_uid       u32
 *  12  ac_gid       u32
 *  16  ac_pid       u32
 *  20  ac_ppid      u32
 *  24  ac_btime     u32   seconds since 1970
 *  28  ac_etime     u32   encode_float(ticks)
 *  32  ac_utime     u16   encode_comp_t(ticks)
 *  34  ac_stime     u16
 *  36  ac_mem       u16   encode_comp_t(KB)
 *  38  ac_io        u16   unused (modern Linux leaves it 0)
 *  40  ac_rw        u16   unused
 *  42  ac_minflt    u16
 *  44  ac_majflt    u16
 *  46  ac_swaps     u16
 *  48  ac_comm[16]
 *
 * Deviations from Linux (documented in docs/refactor_plan.md M19):
 *   - utime is the whole cpu_ticks counter, stime is always 0: the timer tick
 *     path does not tell us whether the interrupted context was ring3.
 *   - ac_tty is always 0: Task has no controlling-terminal device field.
 *   - ac_io / ac_rw are 0, as in current Linux.
 *   - highwater/lowwater/frequency are stored and reported but there is no
 *     statfs bridge, so the "pause accounting on a full disk" policy cannot
 *     be enforced; writes simply fail and increment the drop counter.
 */

extern "C" long long wenkernel_rtc_boot_epoch(void);

namespace wenkernel::sched {

namespace {

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;

constexpr int kAcctRecSize = 64;
constexpr unsigned kAcctHz = 100; /* Linux AHZ used by comp_t accounting */
constexpr u8 kAcctVersion = 3;
constexpr int kAcctPathMax = 256;

char g_path[kAcctPathMax];
bool g_enabled = false;
int g_highwater = 4;
int g_lowwater = 2;
int g_frequency = 30;

u64 g_records_written = 0;
u64 g_records_failed = 0;

u64 irq_save_disable() {
    u64 flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
    return flags;
}

void irq_restore(u64 flags) {
    if (flags & 0x200ULL) {
        __asm__ volatile("sti" ::: "memory");
    }
}

u64 timer_hz() {
    u64 hz = wenkernel::time::timer_frequency();
    return hz ? hz : 100ULL;
}

u64 monotonic_ns() {
    return wenkernel::time::timer_ticks() * 1000000000ULL / timer_hz();
}

u64 realtime_sec() {
    long long epoch = wenkernel_rtc_boot_epoch();
    if (epoch < 0) {
        epoch = 0;
    }
    return static_cast<u64>(epoch) + wenkernel::time::timer_ticks() / timer_hz();
}

/* Linux kernel/acct.c:encode_comp_t(): 13-bit mantissa + 3-bit base-8 exponent. */
u16 encode_comp_t(u64 value) {
    constexpr unsigned kMantSize = 13;
    constexpr unsigned kExpSize = 3;
    constexpr u64 kMaxFract = (1ULL << kMantSize) - 1ULL;

    unsigned exp = 0;
    u64 rnd = 0;
    while (value > kMaxFract) {
        rnd = value & (1ULL << (kExpSize - 1));
        value >>= kExpSize;
        ++exp;
    }
    if (rnd) {
        ++value;
        if (value > kMaxFract) {
            value >>= kExpSize;
            ++exp;
        }
    }
    if (exp > 7) {
        exp = 7;
        value = kMaxFract;
    }
    return static_cast<u16>((exp << kMantSize) | value);
}

/* Linux kernel/acct.c:encode_float(): IEEE-like 32-bit float for ac_etime. */
u32 encode_float(u64 value) {
    if (value == 0) {
        return 0;
    }
    int exp = 190;
    while ((value & (1ULL << 63)) == 0) {
        value <<= 1;
        --exp;
    }
    u32 u = static_cast<u32>((value >> 40) & 0x7fffffULL);
    return u | (static_cast<u32>(exp) << 23);
}

void put16(u8* p, u16 v) {
    p[0] = static_cast<u8>(v & 0xFF);
    p[1] = static_cast<u8>((v >> 8) & 0xFF);
}

void put32(u8* p, u32 v) {
    p[0] = static_cast<u8>(v & 0xFF);
    p[1] = static_cast<u8>((v >> 8) & 0xFF);
    p[2] = static_cast<u8>((v >> 16) & 0xFF);
    p[3] = static_cast<u8>((v >> 24) & 0xFF);
}

void zero_record(u8* rec) {
    for (int i = 0; i < kAcctRecSize; ++i) {
        rec[i] = 0;
    }
}

/* ac_comm: basename of the executable, at most 15 chars + NUL. */
void fill_comm(const Task* t, u8* out) {
    const char* src = t->exe;
    if (src[0] == 0) {
        src = t->name;
    } else {
        for (const char* p = src; *p; ++p) {
            if (*p == '/') {
                src = p + 1;
            }
        }
    }
    int n = 0;
    while (src[n] && n < 15) {
        out[n] = static_cast<u8>(src[n]);
        ++n;
    }
    out[n] = 0;
}

void build_record(const Task* t, int64_t exit_code, u8* rec) {
    zero_record(rec);

    u8 flag = t->acct_flag;
    if (t->euid != t->uid || t->egid != t->gid) {
        flag |= ACCT_FLAG_SU;
    }
    if (t->exit_signal != 0) {
        flag |= ACCT_FLAG_XSIG;
    }
    rec[0] = flag;
    rec[1] = kAcctVersion;
    put16(rec + 2, 0); /* ac_tty: no controlling tty is recorded */
    put32(rec + 4, static_cast<u32>(exit_code));
    put32(rec + 8, static_cast<u32>(t->uid));
    put32(rec + 12, static_cast<u32>(t->gid));
    put32(rec + 16, static_cast<u32>(t->pid));
    put32(rec + 20, static_cast<u32>(t->parent_pid));

    const u64 hz = timer_hz();
    u64 elapsed_ticks = 0;
    if (t->acct_start_ns != 0) {
        const u64 now = monotonic_ns();
        if (now > t->acct_start_ns) {
            elapsed_ticks = (now - t->acct_start_ns) * kAcctHz / 1000000000ULL;
        }
    }
    const u64 elapsed_sec = elapsed_ticks / kAcctHz;
    const u64 now_sec = realtime_sec();
    const u32 btime = now_sec > elapsed_sec ? static_cast<u32>(now_sec - elapsed_sec) : 0;
    put32(rec + 24, btime);
    put32(rec + 28, encode_float(elapsed_ticks));

    put16(rec + 32, encode_comp_t(t->cpu_ticks * kAcctHz / hz)); /* utime */
    put16(rec + 34, 0);                                          /* stime */
    u64 size_pages = 0;
    unsigned long long resident = 0, shared = 0, text = 0, lib = 0, data = 0, dt = 0;
    if (wenkernel_proc_task_statm(static_cast<unsigned>(t->pid), &size_pages, &resident,
                                  &shared, &text, &lib, &data, &dt) == 0) {
        /* statm reports pages; ac_mem is KiB. */
        put16(rec + 36, encode_comp_t(size_pages * 4ULL));
    }
    put16(rec + 38, 0); /* ac_io */
    put16(rec + 40, 0); /* ac_rw */
    put16(rec + 42, encode_comp_t(t->acct_minflt));
    put16(rec + 44, encode_comp_t(t->acct_majflt));
    put16(rec + 46, 0); /* ac_swaps */
    fill_comm(t, rec + 48);
}

bool write_record(const char* path, const u8* rec) {
    int fd = -1;
    const int rc = wenkernel::vfs::vfs_open(
        path, WENKERNEL_O_WRONLY | WENKERNEL_O_APPEND | WENKERNEL_O_CREAT, &fd);
    if (rc != 0) {
        return false;
    }
    const int64_t n = wenkernel::vfs::vfs_write(fd, rec, kAcctRecSize);
    wenkernel::vfs::vfs_close(fd);
    return n == kAcctRecSize;
}

} // namespace

void acct_task_forked(Task* t) {
    if (!t) {
        return;
    }
    t->acct_start_ns = monotonic_ns();
    t->acct_flag = ACCT_FLAG_FORK;
    t->acct_minflt = 0;
    t->acct_majflt = 0;
}

void acct_task_exec(Task* t) {
    if (!t) {
        return;
    }
    t->acct_flag &= static_cast<u8>(~ACCT_FLAG_FORK);
}

void acct_note_fault(bool major) {
    Task* t = current();
    if (!t) {
        return;
    }
    if (major) {
        if (t->acct_minflt > 0) {
            --t->acct_minflt;
        }
        ++t->acct_majflt;
    } else {
        ++t->acct_minflt;
    }
}

void acct_task_exit(Task* t, int64_t exit_code) {
    if (!t || t->is_thread || !t->is_user) {
        return;
    }

    char path[kAcctPathMax];
    u64 flags = irq_save_disable();
    if (!g_enabled) {
        irq_restore(flags);
        return;
    }
    memcpy(path, g_path, kAcctPathMax);
    irq_restore(flags);

    u8 rec[kAcctRecSize];
    build_record(t, exit_code, rec);

    /* task_exit_code() entered with interrupts disabled; the file write may
     * block (disk I/O), so let it run interruptible and disable again after. */
    __asm__ volatile("sti" ::: "memory");
    const bool ok = write_record(path, rec);
    flags = irq_save_disable();
    if (ok) {
        ++g_records_written;
    } else {
        ++g_records_failed;
    }
    (void)flags; /* leave interrupts disabled for task_exit_code() */
}

#if WENKERNEL_SELFTEST
bool acct_selftest() {
    const char* path = "/acct-selftest.log";
    wenkernel::vfs::vfs_unlink(path);

    bool ok = true;

    /* Parameter round-trip. */
    int old_h = 0, old_l = 0, old_f = 0;
    if (wenkernel_acct_get_params(&old_h, &old_l, &old_f) != 0) {
        return false;
    }
    if (wenkernel_acct_set_params(7, 3, 21) != 0) {
        ok = false;
    }
    int h = 0, l = 0, f = 0;
    if (wenkernel_acct_get_params(&h, &l, &f) != 0 || h != 7 || l != 3 || f != 21) {
        ok = false;
    }
    wenkernel_acct_set_params(old_h, old_l, old_f);

    /* Enable, append one synthetic record, disable, read it back. */
    if (wenkernel_acct_enable(path) != 0) {
        return false;
    }
    u8 rec[kAcctRecSize];
    zero_record(rec);
    rec[0] = ACCT_FLAG_FORK;
    rec[1] = kAcctVersion;
    put32(rec + 4, 0x1234);
    put32(rec + 8, 1000);
    put32(rec + 12, 1000);
    put32(rec + 16, 4242);
    put32(rec + 20, 1);
    put32(rec + 24, 1700000000);
    const char comm[] = "acct-self";
    for (int i = 0; comm[i]; ++i) {
        rec[48 + i] = static_cast<u8>(comm[i]);
    }
    if (!write_record(path, rec)) {
        ok = false;
    }
    wenkernel_acct_enable(nullptr);

    wenkernel_vfs_attr attr;
    if (wenkernel::vfs::vfs_stat(path, &attr) != 0 || attr.size != kAcctRecSize) {
        ok = false;
    }
    int fd = -1;
    if (wenkernel::vfs::vfs_open(path, WENKERNEL_O_RDONLY, &fd) == 0) {
        u8 back[kAcctRecSize];
        if (wenkernel::vfs::vfs_read(fd, back, kAcctRecSize) != kAcctRecSize) {
            ok = false;
        } else {
            if (back[1] != kAcctVersion) {
                ok = false;
            }
            if (back[4] != 0x34 || back[5] != 0x12) {
                ok = false;
            }
            for (int i = 0; comm[i]; ++i) {
                if (back[48 + i] != static_cast<u8>(comm[i])) {
                    ok = false;
                    break;
                }
            }
        }
        wenkernel::vfs::vfs_close(fd);
    } else {
        ok = false;
    }
    wenkernel::vfs::vfs_unlink(path);
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::sched

extern "C" {

long wenkernel_acct_enable(const char* path) {
    using namespace wenkernel::sched;

    if (!wenkernel::security::current_has_cap(wenkernel::security::CAP_SYS_PACCT)) {
        return -WENKERNEL_EPERM;
    }

    if (path == nullptr) {
        const u64 flags = irq_save_disable();
        g_enabled = false;
        g_path[0] = 0;
        irq_restore(flags);
        return 0;
    }

    int len = 0;
    while (path[len]) {
        if (len >= kAcctPathMax - 1) {
            return -WENKERNEL_ENAMETOOLONG;
        }
        ++len;
    }
    if (len == 0) {
        return -WENKERNEL_ENOENT;
    }

    /* Linux requires a regular file (returns -EACCES otherwise). */
    wenkernel_vfs_attr attr;
    if (wenkernel::vfs::vfs_stat(path, &attr) == 0 && attr.type != WENKERNEL_NODE_FILE) {
        return -WENKERNEL_EACCES;
    }

    int fd = -1;
    const int rc = wenkernel::vfs::vfs_open(
        path, WENKERNEL_O_WRONLY | WENKERNEL_O_APPEND | WENKERNEL_O_CREAT, &fd);
    if (rc != 0) {
        return rc;
    }
    wenkernel::vfs::vfs_close(fd);

    const u64 flags = irq_save_disable();
    memcpy(g_path, path, static_cast<unsigned long>(len) + 1);
    g_enabled = true;
    irq_restore(flags);
    return 0;
}

int wenkernel_acct_get_params(int* highwater, int* lowwater, int* frequency) {
    using namespace wenkernel::sched;
    if (!highwater || !lowwater || !frequency) {
        return -WENKERNEL_EINVAL;
    }
    const u64 flags = irq_save_disable();
    *highwater = g_highwater;
    *lowwater = g_lowwater;
    *frequency = g_frequency;
    irq_restore(flags);
    return 0;
}

int wenkernel_acct_set_params(int highwater, int lowwater, int frequency) {
    using namespace wenkernel::sched;
    const u64 flags = irq_save_disable();
    g_highwater = highwater;
    g_lowwater = lowwater;
    g_frequency = frequency;
    irq_restore(flags);
    return 0;
}

} // extern "C"
