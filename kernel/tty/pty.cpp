/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/tty/pty.h"

#include "config/serial.h"
#include "kernel/fs/vfs.h"
#include "kernel/fs/poll_wq.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"


namespace wenkernel::pty {
namespace detail {

constexpr unsigned LINE_CAP = 256;
constexpr unsigned READY_CAP = 4096;
constexpr unsigned OUT_CAP = 4096;

/* termios 位（与 tty.cpp 一致）。 */
constexpr unsigned T_OPOST = 0x1;
constexpr unsigned T_ONLCR = 0x4;
constexpr unsigned T_ISIG = 0x1;
constexpr unsigned T_ICANON = 0x2;
constexpr unsigned T_ECHO = 0x8;
constexpr unsigned T_ICRNL = 0x100;
constexpr unsigned T_TOSTOP = 0x100;

constexpr unsigned long kPollIn = 0x01;
constexpr unsigned long kPollOut = 0x04;
constexpr unsigned long kPollErr = 0x08;
constexpr unsigned long kPollHup = 0x10;

struct Pty {
    bool used;
    bool locked;       /* TIOCSPTLCK：锁定后拒绝 slave open */
    int master_refs;
    int slave_refs;
    bool slave_seen;   /* slave 曾被打开过（决定 master 读是否 EOF） */

    /* slave -> master */
    unsigned char out[OUT_CAP];
    unsigned out_head;
    unsigned out_tail;
    unsigned out_count;

    /* master -> slave：行规程 */
    unsigned char line[LINE_CAP];
    unsigned line_len;
    bool line_overflow;

    unsigned char ready[READY_CAP];
    unsigned rhead;
    unsigned rtail;
    unsigned rcount;
    bool eof_pending;
    bool overrun;

    unsigned t_iflag;
    unsigned t_oflag;
    unsigned t_cflag;
    unsigned t_lflag;
    unsigned t_line;
    unsigned char t_cc[32];

    /* TIOCGWINSZ/TIOCSWINSZ：终端模拟器窗口尺寸（struct winsize 的 4 个 u16）。 */
    unsigned short ws_row;
    unsigned short ws_col;
    unsigned short ws_xpixel;
    unsigned short ws_ypixel;

    unsigned long long fg_pgrp;
    unsigned long long ctty_sid;

    unsigned long long bytes_in;
    unsigned long long bytes_out;
    unsigned long long line_overflows;

    sched::WaitQueue master_readers;
    sched::WaitQueue slave_readers;
    sched::WaitQueue slave_writers;
};

Pty g_ptys[kMaxPtys];
bool g_ready = false;

inline void irq_off() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_on() { __asm__ volatile("sti" ::: "memory"); }

void termios_default(Pty& p) {
    p.t_iflag = T_ICRNL;
    p.t_oflag = T_OPOST | T_ONLCR;
    p.t_cflag = 0xB0; /* CREAD | CS8 */
    p.t_lflag = T_ISIG | T_ICANON | T_ECHO;
    p.t_line = 0;
    for (unsigned i = 0; i < 32; ++i) {
        p.t_cc[i] = 0;
    }
    p.t_cc[0] = 3;   /* VINTR */
    p.t_cc[1] = 28;  /* VQUIT */
    p.t_cc[2] = 127; /* VERASE */
    p.t_cc[3] = 21;  /* VKILL */
    p.t_cc[4] = 4;   /* VEOF */
    p.t_cc[5] = 0;   /* VTIME */
    p.t_cc[6] = 1;   /* VMIN */
    p.t_cc[10] = 26; /* VSUSP */
    p.ws_row = 24;
    p.ws_col = 80;
    p.ws_xpixel = 0;
    p.ws_ypixel = 0;
}

void reset(Pty& p) {
    unsigned char* raw = reinterpret_cast<unsigned char*>(&p);
    for (unsigned i = 0; i < sizeof(Pty); ++i) {
        raw[i] = 0;
    }
    termios_default(p);
}

/* ---- slave -> master 输出环 ---- */

void out_push(Pty& p, unsigned char c) {
    if (OUT_CAP - p.out_count < 1) {
        return; /* master 不读就丢弃，与真实串口行为一致 */
    }
    p.out[p.out_tail] = c;
    p.out_tail = (p.out_tail + 1) % OUT_CAP;
    p.out_count++;
    p.bytes_out++;
}

void out_write(Pty& p, const unsigned char* s, unsigned n) {
    for (unsigned i = 0; i < n; ++i) {
        out_push(p, s[i]);
    }
}

void wake_master(Pty& p) {
    sched::wait_queue_wake_all(&p.master_readers);
    wenkernel_poll_signal(); /* M23：slave 有新输出 -> master 可读 */
}
void wake_slave(Pty& p) {
    sched::wait_queue_wake_all(&p.slave_readers);
    wenkernel_poll_signal(); /* M23：master 有新输入 -> slave 可读 */
}

/* 回显：写进 master 读取队列（终端模拟器负责显示）。 */
void echo_bytes(Pty& p, const char* s, unsigned n) {
    if ((p.t_lflag & T_ECHO) == 0) {
        return;
    }
    out_write(p, reinterpret_cast<const unsigned char*>(s), n);
    wake_master(p);
}

/* ---- master -> slave 行规程 ---- */

void reset_line(Pty& p) {
    p.line_len = 0;
    p.line_overflow = false;
}

/* append_newline：普通 Enter 提交时补 '\n'；VEOF(Ctrl-D) 在行尾提交时
 * **不**补——Linux 里 `cat` 遇到行中 ^D 读到的那一行不带换行。 */
void commit_line(Pty& p, bool append_newline) {
    if (p.line_overflow) {
        p.line_overflows++;
        reset_line(p);
        return;
    }
    const unsigned need = p.line_len + (append_newline ? 1u : 0u);
    if (READY_CAP - p.rcount < need) {
        p.overrun = true;
        reset_line(p);
        wake_slave(p);
        return;
    }
    for (unsigned i = 0; i < p.line_len; ++i) {
        p.ready[p.rtail] = p.line[i];
        p.rtail = (p.rtail + 1) % READY_CAP;
        p.rcount++;
    }
    if (append_newline) {
        p.ready[p.rtail] = '\n';
        p.rtail = (p.rtail + 1) % READY_CAP;
        p.rcount++;
    }
    reset_line(p);
    wake_slave(p);
}

void push_raw(Pty& p, unsigned char c) {
    if (READY_CAP - p.rcount < 1) {
        p.overrun = true;
        wake_slave(p);
        return;
    }
    p.ready[p.rtail] = c;
    p.rtail = (p.rtail + 1) % READY_CAP;
    p.rcount++;
    wake_slave(p);
}

/*
 * 把一个字节喂进 slave 行规程。与 console 的 input_byte_locked 同构，
 * 但**不做 ESC 序列吞咽**——pty 的 master 端是终端模拟器，转义序列
 * 必须原样到达 slave 的应用（方向键、CPR 响应）。
 */
void input_byte(Pty& p, unsigned char c) {
    p.bytes_in++;
    const bool canon = (p.t_lflag & T_ICANON) != 0;

    if ((p.t_lflag & T_ISIG) != 0) {
        if (p.t_cc[0] != 0 && c == p.t_cc[0]) { /* VINTR -> SIGINT */
            if (p.fg_pgrp != 0) {
                reset_line(p);
                echo_bytes(p, "^C\r\n", 4);
                (void)sched::task_signal_pgrp(p.fg_pgrp, 2 /* SIGINT */, 0);
                return;
            }
            if (canon) {
                reset_line(p);
                echo_bytes(p, "^C\r\n", 4);
                return;
            }
        } else if (p.fg_pgrp != 0 && p.t_cc[1] != 0 && c == p.t_cc[1]) {
            reset_line(p);
            echo_bytes(p, "^\\\r\n", 4);
            (void)sched::task_signal_pgrp(p.fg_pgrp, 3 /* SIGQUIT */, 0);
            return;
        } else if (p.fg_pgrp != 0 && p.t_cc[10] != 0 && c == p.t_cc[10]) {
            reset_line(p);
            echo_bytes(p, "^Z\r\n", 4);
            (void)sched::task_signal_pgrp(p.fg_pgrp, 20 /* SIGTSTP */, 0);
            return;
        }
    }

    if (!canon) {
        unsigned char d = c;
        if (d == '\r' && (p.t_iflag & T_ICRNL) != 0) {
            d = '\n';
        }
        echo_bytes(p, reinterpret_cast<const char*>(&d), 1);
        push_raw(p, d);
        return;
    }

    if (c == '\r' || c == '\n') {
        commit_line(p, true);
        echo_bytes(p, "\r\n", 2);
        return;
    }
    /* VERASE(cc[2]) / VKILL(cc[3]) / VEOF(cc[4]) 都从 termios 取，
     * 这样 `stty erase ^H` / `stty eof ^D` 才能生效。默认 0 表示该控制
     * 字符被禁用（Linux 语义），但为兼容默认配置这里保留内置默认值。 */
    const unsigned char verase = p.t_cc[2] != 0 ? p.t_cc[2] : 0x7F;
    const unsigned char vkill = p.t_cc[3] != 0 ? p.t_cc[3] : 0x15;
    const unsigned char veof = p.t_cc[4] != 0 ? p.t_cc[4] : 0x04;
    if (c == verase || c == 0x08) { /* 0x08 = BS，终端常见退格键 */
        if (p.line_len > 0) {
            p.line_len--;
            p.line_overflow = false;
            echo_bytes(p, "\b \b", 3);
        }
        return;
    }
    if (c == vkill) {
        while (p.line_len > 0) {
            p.line_len--;
            echo_bytes(p, "\b \b", 3);
        }
        p.line_overflow = false;
        return;
    }
    if (c == veof) {
        if (p.line_len == 0) {
            /* 行首 ^D：提交一个长度 0 的读（EOF）。 */
            p.eof_pending = true;
            wake_slave(p);
        } else {
            /* 行中 ^D：提交当前行，但不补换行。 */
            commit_line(p, false);
            echo_bytes(p, "\r\n", 2);
        }
        return;
    }
    /* 接受 TAB(0x09) 与所有 >=0x20 的可打印字节，包括 0x80+ 的 UTF-8
     * 续字节。此前只收 0x20..0x7E，导致中文/UTF-8 输入被整个吞掉。 */
    if (c == 0x09 || c >= 0x20) {
        if (p.line_len < LINE_CAP) {
            p.line[p.line_len++] = c;
            echo_bytes(p, reinterpret_cast<const char*>(&c), 1);
        } else if (!p.line_overflow) {
            p.line_overflow = true;
            p.line_overflows++;
            echo_bytes(p, "\a", 1);
        }
        return;
    }
    /* 其余控制字符忽略。 */
}

/* 从 ready 环取数据，cooked 模式最多到第一个 '\n'。 */
long take_ready(Pty& p, void* buf, unsigned long len) {
    if (p.rcount == 0) {
        if (p.overrun) {
            p.overrun = false;
            return -WENKERNEL_EOVERFLOW;
        }
        return 0;
    }
    unsigned char* out = static_cast<unsigned char*>(buf);
    const unsigned available = p.rcount;
    unsigned n = 0;
    const bool canon = (p.t_lflag & T_ICANON) != 0;
    while (n < len && n < available) {
        unsigned char c = p.ready[p.rhead];
        p.rhead = (p.rhead + 1) % READY_CAP;
        p.rcount--;
        out[n++] = c;
        if (canon && c == '\n') {
            break;
        }
    }
    return static_cast<long>(n);
}

long take_out(Pty& p, void* buf, unsigned long len) {
    if (p.out_count == 0) {
        return 0;
    }
    unsigned char* out = static_cast<unsigned char*>(buf);
    const unsigned available = p.out_count;
    unsigned n = 0;
    while (n < len && n < available) {
        out[n++] = p.out[p.out_head];
        p.out_head = (p.out_head + 1) % OUT_CAP;
        p.out_count--;
    }
    return static_cast<long>(n);
}

/* 前台组认领：fg 为 0 或前台组已消亡时，读 tty 的调用者接管前台。
 * 与控制台同款退化语义，保证 ^C 有投递目标。 */
void claim_fg(Pty& p) {
    if (p.fg_pgrp == 0 ||
        sched::wenkernel_task_pgrp_in_session(static_cast<long long>(p.fg_pgrp), 0) == 0) {
        sched::Task* reader = sched::current();
        if (reader != nullptr && reader->pgid != 0) {
            p.fg_pgrp = reader->pgid;
        }
    }
}

bool valid(int index) {
    return index >= 0 && index < kMaxPtys && g_ptys[index].used;
}

void init_impl() {
    for (int i = 0; i < kMaxPtys; ++i) {
        reset(g_ptys[i]);
        g_ptys[i].used = false;
    }
    g_ready = true;
}

long alloc_impl() {
    if (!g_ready) {
        init_impl();
    }
    irq_off();
    for (int i = 0; i < kMaxPtys; ++i) {
        if (g_ptys[i].used) {
            continue;
        }
        reset(g_ptys[i]);
        g_ptys[i].used = true;
        g_ptys[i].locked = false;
        g_ptys[i].master_refs = 1;
        g_ptys[i].slave_refs = 0;
        g_ptys[i].slave_seen = false;
        irq_on();
        return static_cast<long>(i);
    }
    irq_on();
    return -WENKERNEL_EMFILE;
}

long acquire_impl(int index, int is_master) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    irq_off();
    Pty& p = g_ptys[index];
    if (!is_master && p.locked) {
        irq_on();
        return -WENKERNEL_EACCES;
    }
    if (is_master) {
        p.master_refs++;
    } else {
        p.slave_refs++;
        p.slave_seen = true;
    }
    irq_on();
    return 0;
}

long release_impl(int index, int is_master) {
    if (index < 0 || index >= kMaxPtys) {
        return 0;
    }
    irq_off();
    Pty& p = g_ptys[index];
    if (!p.used) {
        irq_on();
        return 0;
    }
    if (is_master) {
        if (p.master_refs > 0) {
            p.master_refs--;
        }
        /* master 关闭：slave 侧读到的应该是 EIO，唤醒所有等待者。
         * 必须同时唤醒 slave_writers——否则输出环满而阻塞的 slave 写者
         * 会永久挂起（它唯一的其他唤醒源是 master_read_impl，master 已关）。 */
        wake_slave(p);
        sched::wait_queue_wake_all(&p.slave_writers);
    } else {
        if (p.slave_refs > 0) {
            p.slave_refs--;
        }
        /* slave 关闭：master 读到 EOF。 */
        wake_master(p);
    }
    if (p.master_refs == 0 && p.slave_refs == 0) {
        p.used = false;
    }
    irq_on();
    return 0;
}

long master_read_impl(int index, void* buf, unsigned long len, int nonblock) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    if (buf == nullptr) {
        return -WENKERNEL_EFAULT;
    }
    if (len == 0) {
        return 0;
    }
    Pty& p = g_ptys[index];
    for (;;) {
        irq_off();
        const long n = take_out(p, buf, len);
        if (n != 0) {
            /* 腾出空间，唤醒因 out 环满而阻塞的 slave 写者。 */
            sched::wait_queue_wake_all(&p.slave_writers);
            irq_on();
            return n;
        }
        /* 所有 slave 都已关闭：master 读到 EOF。 */
        if (p.slave_seen && p.slave_refs == 0) {
            irq_on();
            return 0;
        }
        if (nonblock) {
            irq_on();
            return -WENKERNEL_EAGAIN;
        }
        sched::Task* waiter = sched::current();
        if (waiter != nullptr && sched::signal_deliverable(waiter)) {
            irq_on();
            return -WENKERNEL_EINTR;
        }
        if (waiter != nullptr) {
            waiter->sig_woken = false;
        }
        if (!sched::wait_queue_sleep_locked(&p.master_readers)) {
            irq_on();
            return -WENKERNEL_EINTR;
        }
        irq_on();
    }
}

long master_write_impl(int index, const void* buf, unsigned long len, int nonblock) {
    (void)nonblock;
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    if (buf == nullptr) {
        return -WENKERNEL_EFAULT;
    }
    if (len == 0) {
        return 0;
    }
    Pty& p = g_ptys[index];
    const unsigned char* s = static_cast<const unsigned char*>(buf);
    irq_off();
    if (p.slave_seen && p.slave_refs == 0) {
        /* 没有 slave 接收：Linux 返回 EIO。 */
        irq_on();
        return -WENKERNEL_EIO;
    }
    for (unsigned long i = 0; i < len; ++i) {
        input_byte(p, s[i]);
    }
    irq_on();
    return static_cast<long>(len);
}

long master_poll_impl(int index, unsigned long events) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    Pty& p = g_ptys[index];
    long revents = 0;
    irq_off();
    if ((events & kPollIn) != 0) {
        if (p.out_count > 0 || (p.slave_seen && p.slave_refs == 0)) {
            revents |= static_cast<long>(kPollIn);
        }
    }
    if ((events & kPollOut) != 0) {
        revents |= static_cast<long>(kPollOut);
    }
    if (p.slave_seen && p.slave_refs == 0) {
        /* slave 全关：与 slave_poll 对称，同时报 HUP 与 ERR。 */
        revents |= static_cast<long>(kPollHup | kPollErr);
    }
    irq_on();
    return revents;
}

long slave_read_impl(int index, void* buf, unsigned long len, int nonblock) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    if (buf == nullptr) {
        return -WENKERNEL_EFAULT;
    }
    if (len == 0) {
        return 0;
    }
    Pty& p = g_ptys[index];
    for (;;) {
        irq_off();
        claim_fg(p);
        /* SIGTTIN：后台进程组读 tty。 */
        if (p.ctty_sid != 0 && p.fg_pgrp != 0) {
            sched::Task* bg = sched::current();
            if (bg != nullptr && bg->sid == p.ctty_sid && bg->pgid != 0 &&
                bg->pgid != p.fg_pgrp) {
                irq_on();
                (void)sched::task_signal_pgrp(bg->pgid, 21 /* SIGTTIN */, 0);
                return -WENKERNEL_EINTR;
            }
        }
        const long n = take_ready(p, buf, len);
        if (n != 0) {
            irq_on();
            return n;
        }
        if (p.eof_pending) {
            p.eof_pending = false;
            irq_on();
            return 0;
        }
        /* master 已关闭：slave 读到 EIO。 */
        if (p.master_refs == 0) {
            irq_on();
            return -WENKERNEL_EIO;
        }
        if (nonblock) {
            irq_on();
            return -WENKERNEL_EAGAIN;
        }
        sched::Task* waiter = sched::current();
        if (waiter != nullptr && sched::signal_deliverable(waiter)) {
            irq_on();
            return -WENKERNEL_EINTR;
        }
        if (waiter != nullptr) {
            waiter->sig_woken = false;
        }
        if (!sched::wait_queue_sleep_locked(&p.slave_readers)) {
            irq_on();
            return -WENKERNEL_EINTR;
        }
        irq_on();
    }
}

long slave_write_impl(int index, const void* buf, unsigned long len, int nonblock) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    if (buf == nullptr) {
        return -WENKERNEL_EFAULT;
    }
    if (len == 0) {
        return 0;
    }
    Pty& p = g_ptys[index];
    const unsigned char* s = static_cast<const unsigned char*>(buf);

    /* TOSTOP：后台组写 tty -> SIGTTOU。 */
    if ((p.t_lflag & T_TOSTOP) != 0 && p.ctty_sid != 0 && p.fg_pgrp != 0) {
        sched::Task* bg = sched::current();
        if (bg != nullptr && bg->sid == p.ctty_sid && bg->pgid != 0 &&
            bg->pgid != p.fg_pgrp) {
            (void)sched::task_signal_pgrp(bg->pgid, 22 /* SIGTTOU */, 0);
            return -WENKERNEL_EINTR;
        }
    }

    unsigned long done = 0;
    for (;;) {
        irq_off();
        if (p.master_refs == 0) {
            irq_on();
            return done > 0 ? static_cast<long>(done) : -WENKERNEL_EIO;
        }
        while (done < len) {
            unsigned char c = s[done];
            const bool crnl = c == '\n' && (p.t_oflag & T_OPOST) != 0 &&
                              (p.t_oflag & T_ONLCR) != 0;
            /* ONLCR 需要连续 2 格；只剩 1 格时必须整字节等待，否则
             * '\r' 占满后 '\n' 被 out_push 静默丢弃，但 done 仍推进，
             * 造成输出少一个换行且数据丢失。 */
            const unsigned need = crnl ? 2u : 1u;
            if (OUT_CAP - p.out_count < need) {
                break;
            }
            if (crnl) {
                out_push(p, '\r');
            }
            out_push(p, c);
            done++;
        }
        wake_master(p);
        if (done == len) {
            irq_on();
            return static_cast<long>(done);
        }
        if (nonblock) {
            irq_on();
            return done > 0 ? static_cast<long>(done) : -WENKERNEL_EAGAIN;
        }
        sched::Task* waiter = sched::current();
        if (waiter != nullptr && sched::signal_deliverable(waiter)) {
            irq_on();
            return done > 0 ? static_cast<long>(done) : -WENKERNEL_EINTR;
        }
        if (waiter != nullptr) {
            waiter->sig_woken = false;
        }
        /* master 读走数据后唤醒 slave_writers，这里继续填。 */
        if (!sched::wait_queue_sleep_locked(&p.slave_writers)) {
            irq_on();
            return done > 0 ? static_cast<long>(done) : -WENKERNEL_EINTR;
        }
        irq_on();
    }
}

long slave_poll_impl(int index, unsigned long events) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    Pty& p = g_ptys[index];
    long revents = 0;
    irq_off();
    if ((events & kPollIn) != 0) {
        if (p.rcount > 0 || p.eof_pending || p.overrun) {
            revents |= static_cast<long>(kPollIn);
        }
        if (p.master_refs == 0) {
            revents |= static_cast<long>(kPollIn | kPollErr);
        }
    }
    if ((events & kPollOut) != 0) {
        if (p.master_refs != 0 && p.out_count < OUT_CAP) {
            revents |= static_cast<long>(kPollOut);
        }
    }
    if (p.master_refs == 0) {
        revents |= static_cast<long>(kPollHup);
    }
    irq_on();
    return revents;
}

long get_termios_impl(int index, void* buf, unsigned long len) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    if (buf == nullptr || len < 36) {
        return -WENKERNEL_EINVAL;
    }
    Pty& p = g_ptys[index];
    unsigned char* out = static_cast<unsigned char*>(buf);
    irq_off();
    const unsigned flags[4] = {p.t_iflag, p.t_oflag, p.t_cflag, p.t_lflag};
    for (unsigned i = 0; i < 4; ++i) {
        out[i * 4 + 0] = static_cast<unsigned char>(flags[i] & 0xFF);
        out[i * 4 + 1] = static_cast<unsigned char>((flags[i] >> 8) & 0xFF);
        out[i * 4 + 2] = static_cast<unsigned char>((flags[i] >> 16) & 0xFF);
        out[i * 4 + 3] = static_cast<unsigned char>((flags[i] >> 24) & 0xFF);
    }
    out[16] = static_cast<unsigned char>(p.t_line);
    for (unsigned i = 0; i < 19; ++i) {
        out[17 + i] = p.t_cc[i];
    }
    irq_on();
    return 0;
}

long set_termios_impl(int index, const void* buf, unsigned long len) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    if (buf == nullptr || len < 36) {
        return -WENKERNEL_EINVAL;
    }
    Pty& p = g_ptys[index];
    const unsigned char* in = static_cast<const unsigned char*>(buf);
    irq_off();
    p.t_iflag = static_cast<unsigned>(in[0]) | (static_cast<unsigned>(in[1]) << 8) |
                (static_cast<unsigned>(in[2]) << 16) | (static_cast<unsigned>(in[3]) << 24);
    p.t_oflag = static_cast<unsigned>(in[4]) | (static_cast<unsigned>(in[5]) << 8) |
                (static_cast<unsigned>(in[6]) << 16) | (static_cast<unsigned>(in[7]) << 24);
    p.t_cflag = static_cast<unsigned>(in[8]) | (static_cast<unsigned>(in[9]) << 8) |
                (static_cast<unsigned>(in[10]) << 16) | (static_cast<unsigned>(in[11]) << 24);
    p.t_lflag = static_cast<unsigned>(in[12]) | (static_cast<unsigned>(in[13]) << 8) |
                (static_cast<unsigned>(in[14]) << 16) | (static_cast<unsigned>(in[15]) << 24);
    p.t_line = in[16];
    for (unsigned i = 0; i < 19; ++i) {
        p.t_cc[i] = in[17 + i];
    }
    /* 与 Linux 一致：改 termios 丢弃未提交的行缓冲。 */
    reset_line(p);
    irq_on();
    return 0;
}

unsigned long long get_pgrp_impl(int index) {
    if (!valid(index)) {
        return 0;
    }
    return g_ptys[index].fg_pgrp;
}

long set_pgrp_impl(int index, long long pgid) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    if (pgid <= 0) {
        return -WENKERNEL_EINVAL;
    }
    Pty& p = g_ptys[index];
    irq_off();
    if (p.ctty_sid != 0) {
        sched::Task* caller = sched::current();
        if (caller == nullptr || caller->sid != p.ctty_sid) {
            irq_on();
            return -WENKERNEL_EPERM;
        }
        if (sched::wenkernel_task_pgrp_in_session(pgid, static_cast<long long>(p.ctty_sid)) == 0) {
            irq_on();
            return -WENKERNEL_EPERM;
        }
    }
    p.fg_pgrp = static_cast<unsigned long long>(pgid);
    irq_on();
    return 0;
}

long set_controlling_impl(int index) {
    if (!valid(index)) {
        return -WENKERNEL_ENODEV;
    }
    Pty& p = g_ptys[index];
    sched::Task* caller = sched::current();
    if (caller == nullptr) {
        return -WENKERNEL_EPERM;
    }
    irq_off();
    p.ctty_sid = caller->sid;
    if (p.fg_pgrp == 0) {
        p.fg_pgrp = caller->pgid;
    }
    irq_on();
    return 0;
}

/* 自测失败必须能定位到步：只回 bool 时串口只有一行 FAIL，得重读整个函数
 * 才能猜出是哪一步。步号是自测契约的一部分，别删。 */
bool fail_at(const char* step) {
    serial_write_str("[pty] selftest step ");
    serial_write_str(step);
    serial_write_str(": FAIL\r\n");
    return false;
}

#if WENKERNEL_SELFTEST
bool selftest_impl() {
    init_impl();
    const long idx = alloc_impl();
    if (idx < 0) {
        return fail_at("0/alloc");
    }
    const int i = static_cast<int>(idx);
    (void)acquire_impl(i, 0);

    /* 1) cooked 行规程：输入 "ls\n" 应提交一行。 */
    if (master_write_impl(i, "ls\n", 3, 0) != 3) {
        return fail_at("1/master-write");
    }
    char line[32];
    const long n = slave_read_impl(i, line, sizeof(line), 1);
    if (n != 3 || line[0] != 'l' || line[1] != 's' || line[2] != '\n') {
        return fail_at("1/slave-read");
    }
    /* 回显应出现在 master 读端。 */
    char echo[32];
    if (master_read_impl(i, echo, sizeof(echo), 1) < 3) {
        return fail_at("1/echo");
    }

    /* 2) slave 写 -> master 读，OPOST 把 '\n' 翻成 "\r\n"。 */
    if (slave_write_impl(i, "hi\n", 3, 0) != 3) {
        return fail_at("2/slave-write");
    }
    char out[32];
    const long on = master_read_impl(i, out, sizeof(out), 1);
    if (on != 4 || out[0] != 'h' || out[1] != 'i' || out[2] != '\r' || out[3] != '\n') {
        return fail_at("2/onlcr");
    }

    /* 3) 关掉 OPOST 后 '\n' 原样通过。 */
    unsigned char tio[36];
    if (get_termios_impl(i, tio, sizeof(tio)) != 0) {
        return fail_at("3/get-termios");
    }
    tio[4] = 0;
    tio[5] = 0;
    tio[6] = 0;
    tio[7] = 0;
    if (set_termios_impl(i, tio, sizeof(tio)) != 0) {
        return fail_at("3/set-termios");
    }
    if (slave_write_impl(i, "x\n", 2, 0) != 2) {
        return fail_at("3/slave-write");
    }
    char raw[16];
    const long rn = master_read_impl(i, raw, sizeof(raw), 1);
    if (rn != 2 || raw[0] != 'x' || raw[1] != '\n') {
        return fail_at("3/raw-newline");
    }

    /* 4) Ctrl-D 在行首产生 EOF（slave read 返回 0）。 */
    const char eofc = 4;
    (void)master_write_impl(i, &eofc, 1, 0);
    char dummy[8];
    if (slave_read_impl(i, dummy, sizeof(dummy), 1) != 0) {
        return fail_at("4/eof");
    }

    /* 5) UTF-8：多个 >=0x80 的字节应作为普通字符进入行缓冲，
     * 不再被当成控制字符吞掉。 */
    const char utf8[] = {static_cast<char>(0xE4), static_cast<char>(0xB8),
                         static_cast<char>(0xAD), '\n'}; /* "中" */
    if (master_write_impl(i, utf8, sizeof(utf8), 0) != 4) {
        return fail_at("5/master-write");
    }
    char ubuf[16];
    const long un = slave_read_impl(i, ubuf, sizeof(ubuf), 1);
    if (un != 4 || static_cast<unsigned char>(ubuf[0]) != 0xE4 ||
        static_cast<unsigned char>(ubuf[1]) != 0xB8 ||
        static_cast<unsigned char>(ubuf[2]) != 0xAD || ubuf[3] != '\n') {
        return fail_at("5/utf8");
    }

    /* 6) termios VERASE 生效：把擦除键改成 '#'，输入 "ab##c\n" 应得到 "c\n"
     * （两次擦除把 "ab" 全部退掉）。只擦一次得到的是 "ac\n"——旧自测按
     * "c\n" 断言，把正确的行规程判成了 FAIL。 */
    if (get_termios_impl(i, tio, sizeof(tio)) != 0) {
        return fail_at("6/get-termios");
    }
    tio[17 + 2] = '#'; /* c_cc[VERASE] */
    if (set_termios_impl(i, tio, sizeof(tio)) != 0) {
        return fail_at("6/set-termios");
    }
    if (master_write_impl(i, "ab##c\n", 6, 0) != 6) {
        return fail_at("6/master-write");
    }
    char ebuf[16];
    const long en = slave_read_impl(i, ebuf, sizeof(ebuf), 1);
    if (en != 2 || ebuf[0] != 'c' || ebuf[1] != '\n') {
        return fail_at("6/verase");
    }

    /* 7) winsize 读写：TIOCSWINSZ 写入后 TIOCGWINSZ 应读回相同值。 */
    unsigned char ws_set[8] = {40, 0, 120, 0, 8, 0, 6, 0};
    if (wenkernel_pty_set_winsz(i, ws_set, sizeof(ws_set)) != 0) {
        return fail_at("7/set-winsz");
    }
    unsigned char ws_get[8] = {0};
    if (wenkernel_pty_get_winsz(i, ws_get, sizeof(ws_get)) != 0) {
        return fail_at("7/get-winsz");
    }
    for (unsigned k = 0; k < 8; ++k) {
        if (ws_get[k] != ws_set[k]) {
            return fail_at("7/winsz-roundtrip");
        }
    }

    /* 8) 引用释放：两侧都关掉后槽位应回收。 */
    (void)release_impl(i, 0);
    (void)release_impl(i, 1);
    if (wenkernel_pty_used(i) != 0) {
        return fail_at("8/release");
    }
    return true;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace detail

void init() { detail::init_impl(); }

#if WENKERNEL_SELFTEST
bool selftest() { return detail::selftest_impl(); }
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::pty

/* ---- C 桥（全局作用域，供 Rust syscall/devfs 调用） ---- */

extern "C" long wenkernel_pty_alloc(void) { return wenkernel::pty::detail::alloc_impl(); }

extern "C" int wenkernel_pty_used(int index) {
    if (index < 0 || index >= wenkernel::pty::kMaxPtys) {
        return 0;
    }
    return wenkernel::pty::detail::g_ptys[index].used ? 1 : 0;
}

extern "C" int wenkernel_pty_number(int index) {
    return (index >= 0 && index < wenkernel::pty::kMaxPtys) ? index : -1;
}

extern "C" int wenkernel_pty_get_locked(int index) {
    if (!wenkernel::pty::detail::valid(index)) {
        return -WENKERNEL_EINVAL;
    }
    return wenkernel::pty::detail::g_ptys[index].locked ? 1 : 0;
}

extern "C" int wenkernel_pty_set_locked(int index, int locked) {
    if (!wenkernel::pty::detail::valid(index)) {
        return -WENKERNEL_EINVAL;
    }
    __asm__ volatile("cli" ::: "memory");
    const int old = wenkernel::pty::detail::g_ptys[index].locked ? 1 : 0;
    wenkernel::pty::detail::g_ptys[index].locked = locked != 0;
    __asm__ volatile("sti" ::: "memory");
    return old;
}

extern "C" long wenkernel_pty_acquire(int index, int is_master) {
    return wenkernel::pty::detail::acquire_impl(index, is_master);
}

extern "C" long wenkernel_pty_release(int index, int is_master) {
    return wenkernel::pty::detail::release_impl(index, is_master);
}

extern "C" long wenkernel_pty_master_read(int index, void* buf, unsigned long len, int nonblock) {
    return wenkernel::pty::detail::master_read_impl(index, buf, len, nonblock);
}

extern "C" long wenkernel_pty_master_write(int index, const void* buf, unsigned long len, int nonblock) {
    return wenkernel::pty::detail::master_write_impl(index, buf, len, nonblock);
}

extern "C" long wenkernel_pty_master_poll(int index, unsigned long events) {
    return wenkernel::pty::detail::master_poll_impl(index, events);
}

extern "C" long wenkernel_pty_slave_read(int index, void* buf, unsigned long len, int nonblock) {
    return wenkernel::pty::detail::slave_read_impl(index, buf, len, nonblock);
}

extern "C" long wenkernel_pty_slave_write(int index, const void* buf, unsigned long len, int nonblock) {
    return wenkernel::pty::detail::slave_write_impl(index, buf, len, nonblock);
}

extern "C" long wenkernel_pty_slave_poll(int index, unsigned long events) {
    return wenkernel::pty::detail::slave_poll_impl(index, events);
}

extern "C" long wenkernel_pty_get_termios(int index, void* buf, unsigned long len) {
    return wenkernel::pty::detail::get_termios_impl(index, buf, len);
}

extern "C" long wenkernel_pty_set_termios(int index, const void* buf, unsigned long len) {
    return wenkernel::pty::detail::set_termios_impl(index, buf, len);
}

extern "C" unsigned long long wenkernel_pty_get_pgrp(int index) {
    return wenkernel::pty::detail::get_pgrp_impl(index);
}

extern "C" long wenkernel_pty_set_pgrp(int index, long long pgid) {
    return wenkernel::pty::detail::set_pgrp_impl(index, pgid);
}

extern "C" long wenkernel_pty_set_controlling(int index) {
    return wenkernel::pty::detail::set_controlling_impl(index);
}

extern "C" long wenkernel_pty_get_winsz(int index, void* buf, unsigned long len) {
    using namespace wenkernel::pty::detail;
    if (!valid(index) || buf == nullptr || len < 8) {
        return -WENKERNEL_EINVAL;
    }
    Pty& p = g_ptys[index];
    irq_off();
    const unsigned short ws[4] = {p.ws_row, p.ws_col, p.ws_xpixel, p.ws_ypixel};
    irq_on();
    unsigned char* out = static_cast<unsigned char*>(buf);
    for (unsigned i = 0; i < 4; ++i) {
        const unsigned short v = ws[i];
        out[i * 2 + 0] = static_cast<unsigned char>(v & 0xFF);
        out[i * 2 + 1] = static_cast<unsigned char>((v >> 8) & 0xFF);
    }
    return 0;
}

extern "C" long wenkernel_pty_set_winsz(int index, const void* buf, unsigned long len) {
    using namespace wenkernel::pty::detail;
    if (!valid(index) || buf == nullptr || len < 8) {
        return -WENKERNEL_EINVAL;
    }
    const unsigned char* in = static_cast<const unsigned char*>(buf);
    unsigned short ws[4];
    for (unsigned i = 0; i < 4; ++i) {
        ws[i] = static_cast<unsigned short>(in[i * 2]) |
                (static_cast<unsigned short>(in[i * 2 + 1]) << 8);
    }
    unsigned long long fg = 0;
    bool changed = false;
    irq_off();
    Pty& p = g_ptys[index];
    changed = p.ws_row != ws[0] || p.ws_col != ws[1];
    p.ws_row = ws[0];
    p.ws_col = ws[1];
    p.ws_xpixel = ws[2];
    p.ws_ypixel = ws[3];
    fg = p.fg_pgrp;
    irq_on();
    /* 尺寸变化时向前台组发 SIGWINCH——shell/tmux/vim 据此重绘。 */
    if (changed && fg != 0) {
        (void)wenkernel::sched::task_signal_pgrp(static_cast<long long>(fg),
                                                 wenkernel::sched::SIGWINCH, 0);
    }
    return 0;
}
