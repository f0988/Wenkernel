/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/lib/backtrace.h"

#include "kernel/sched/task.h"

extern "C" {
extern char kernel_start[];
extern char kernel_end[];
void serial_write_str(const char* s);
void serial_write_hex(unsigned long long value);
void serial_write_dec(unsigned long long value);
}

namespace wenkernel::lib {
namespace {

constexpr int kMaxFrames = 64;
constexpr unsigned long long kTaskStackSize = 16384ULL;

bool in_kernel(unsigned long long addr, unsigned long long lo, unsigned long long hi) {
    return addr >= lo && addr < hi;
}

struct FrameSet {
    unsigned long long addrs[kMaxFrames];
    int count;

    bool add(unsigned long long addr) {
        for (int i = 0; i < count; ++i) {
            if (addrs[i] == addr) {
                return false;
            }
        }
        if (count >= kMaxFrames) {
            return false;
        }
        addrs[count++] = addr;
        return true;
    }
};

void print_frame(const char* tag, unsigned long long addr, bool kernel) {
    serial_write_str("    ");
    serial_write_str(tag);
    serial_write_hex(addr);
    if (!kernel) {
        serial_write_str("  (outside kernel)");
    }
    serial_write_str("\r\n");
}

} // namespace

void backtrace_from(unsigned long long rbp, unsigned long long rip) {
    unsigned long long lo = (unsigned long long)kernel_start;
    unsigned long long hi = (unsigned long long)kernel_end;

    serial_write_str("  backtrace:\r\n");
    serial_write_str("    [0] ");
    serial_write_hex(rip);
    serial_write_str("\r\n");

    for (int depth = 1; depth < 16 && rbp != 0; ++depth) {
        if (rbp & 0x7ULL) {
            break;
        }
        unsigned long long* frame = (unsigned long long*)rbp;
        unsigned long long next = frame[0];
        unsigned long long ret = frame[1];

        serial_write_str("    [");
        serial_write_dec((unsigned long long)depth);
        serial_write_str("] ");
        serial_write_hex(ret);
        if (!in_kernel(ret, lo, hi)) {
            serial_write_str("  (outside kernel)");
        }
        serial_write_str("\r\n");

        if (next <= rbp) {
            break;
        }
        rbp = next;
    }
}

void backtrace_scan(unsigned long long rsp, unsigned long long rbp,
                    unsigned long long rip) {
    const unsigned long long lo = (unsigned long long)kernel_start;
    const unsigned long long hi = (unsigned long long)kernel_end;

    FrameSet seen;
    seen.count = 0;

    serial_write_str("  backtrace:\r\n");
    serial_write_str("    [0] ");
    serial_write_hex(rip);
    if (!in_kernel(rip, lo, hi)) {
        serial_write_str("  (outside kernel)");
    }
    serial_write_str("\r\n");
    seen.add(rip);

    wenkernel::sched::Task* task = wenkernel::sched::current();
    unsigned long long stack_lo = lo;
    unsigned long long stack_hi = hi;
    if (task && task->kstack_top) {
        stack_hi = task->kstack_top;
        stack_lo = stack_hi - kTaskStackSize;
    }

    int depth = 1;
    unsigned long long frame = rbp;
    while (depth < 16 && frame != 0) {
        if ((frame & 0x7ULL) != 0 || frame < stack_lo || frame + 16ULL > stack_hi) {
            break;
        }
        unsigned long long next = *(const volatile unsigned long long*)frame;
        unsigned long long ret = *(const volatile unsigned long long*)(frame + 8ULL);
        if (seen.add(ret)) {
            serial_write_str("    [");
            serial_write_dec((unsigned long long)depth);
            serial_write_str("] ");
            serial_write_hex(ret);
            if (!in_kernel(ret, lo, hi)) {
                serial_write_str("  (outside kernel)");
            }
            serial_write_str("\r\n");
            ++depth;
        }
        if (next <= frame) {
            break;
        }
        frame = next;
    }

    unsigned long long top = 0;
    if (task && task->kstack_top) {
        if (rsp >= stack_lo && rsp < stack_hi) {
            top = stack_hi;
        }
    } else if (rsp >= lo && rsp < hi) {
        top = rsp + 4096ULL;
        if (top > hi) {
            top = hi;
        }
    }

    if (top > rsp) {
        serial_write_str("  stack scan:\r\n");
        for (unsigned long long p = (rsp + 7ULL) & ~7ULL; p + 8ULL <= top; p += 8ULL) {
            unsigned long long value = *(const volatile unsigned long long*)p;
            if (!in_kernel(value, lo, hi)) {
                continue;
            }
            if (seen.add(value)) {
                print_frame("[scan] ", value, true);
                if (seen.count >= kMaxFrames) {
                    break;
                }
            }
        }
    }
}

} // namespace wenkernel::lib


