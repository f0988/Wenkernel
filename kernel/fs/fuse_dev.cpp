/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/fs/fuse_dev.h"

#include <stdint.h>

#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"
#include "kernel/sched/wait_queue.h"

namespace sched = wenkernel::sched;



namespace {

constexpr unsigned kMaxConns = 4;
constexpr unsigned kMaxIo = 32768;
constexpr unsigned kMaxReq = 40 + 40 + kMaxIo;   /* in_header + write_header + data */
constexpr unsigned kMaxRep = 16 + kMaxIo + 256;  /* out_header + data */

constexpr unsigned kSlotBits = 8;

constexpr unsigned POLLIN = 0x01;
constexpr unsigned POLLOUT = 0x04;
constexpr unsigned POLLERR = 0x08;
constexpr unsigned POLLHUP = 0x10;

constexpr long long kErrIO = -5;
constexpr long long kErrAgain = -11;
constexpr long long kErrIntr = -4;
constexpr long long kErrInval = -22;
constexpr long long kErrBadf = -9;
constexpr long long kErrNospc = -28;

struct FuseConn {
    bool used;
    bool dead;
    bool busy;
    /* VFS 线程被信号打断时请求已投给守护进程：连接继续 busy 等那份回复，
     * 回复到达后在 write() 里被丢弃，避免它与下一个请求的 unique 相撞。 */
    bool abandoned;
    unsigned gen;
    unsigned long long token;

    unsigned char request[kMaxReq];
    unsigned req_len;
    unsigned long long req_unique;
    bool req_ready;

    unsigned char reply[kMaxRep];
    unsigned rep_len;
    bool reply_ready;

    sched::WaitQueue req_wait;  /* 守护进程等请求 */
    sched::WaitQueue rep_wait;  /* VFS 线程等回复 */
    sched::WaitQueue idle_wait; /* 其他 VFS 线程等连接空闲 */
};

FuseConn g_conns[kMaxConns];
unsigned g_gen;

inline void irq_off() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_on() { __asm__ volatile("sti" ::: "memory"); }

inline void wr32(void* p, unsigned off, unsigned v) {
    memcpy(static_cast<unsigned char*>(p) + off, &v, sizeof(v));
}

inline void wr64(void* p, unsigned off, unsigned long long v) {
    memcpy(static_cast<unsigned char*>(p) + off, &v, sizeof(v));
}

inline unsigned long long rd64(const void* p) {
    unsigned long long v;
    memcpy(&v, p, sizeof(v));
    return v;
}

inline void* encode_xport(unsigned slot, unsigned gen) {
    unsigned long long v = (static_cast<unsigned long long>(gen) << kSlotBits) |
                           static_cast<unsigned long long>(slot + 1);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(v));
}

FuseConn* find_by_token(unsigned long long token) {
    for (unsigned i = 0; i < kMaxConns; i++) {
        if (g_conns[i].used && g_conns[i].token == token) {
            return &g_conns[i];
        }
    }
    return nullptr;
}

FuseConn* conn_of(void* xport) {
    if (xport == nullptr) {
        return nullptr;
    }
    const unsigned long long v = static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(xport));
    const unsigned idx = static_cast<unsigned>(v & ((1ULL << kSlotBits) - 1ULL));
    const unsigned gen = static_cast<unsigned>(v >> kSlotBits);
    if (idx == 0 || idx > kMaxConns) {
        return nullptr;
    }
    FuseConn* c = &g_conns[idx - 1];
    if (!c->used || c->gen != gen) {
        return nullptr; /* 槽位已换主人：旧挂载的把手作废 */
    }
    return c;
}

inline void reclaim_locked(FuseConn* c) {
    c->used = false;
    c->token = 0;
    c->busy = false;
    c->abandoned = false;
    c->req_ready = false;
    c->reply_ready = false;
}

sched::Task* self() { return sched::current(); }

bool sig_deliverable(sched::Task* t) {
    return t != nullptr && sched::signal_deliverable(t);
}

} // namespace

extern "C" int wenkernel_fuse_dev_open(unsigned long long token) {
    if (token == 0) {
        return static_cast<int>(kErrInval);
    }
    irq_off();
    /* 同一 token 重复打开：旧连接仍然有效，直接算成功。 */
    if (find_by_token(token) != nullptr) {
        irq_on();
        return 0;
    }
    for (unsigned i = 0; i < kMaxConns; i++) {
        FuseConn* c = &g_conns[i];
        if (c->used) {
            continue;
        }
        /* 不 memset：generation 必须跨复用保留，否则 ABA 防护失效。 */
        if (++g_gen == 0) {
            g_gen = 1;
        }
        c->used = true;
        c->dead = false;
        c->busy = false;
        c->abandoned = false;
        c->gen = g_gen;
        c->token = token;
        c->req_len = 0;
        c->req_unique = 0;
        c->req_ready = false;
        c->rep_len = 0;
        c->reply_ready = false;
        sched::wait_queue_init(&c->req_wait);
        sched::wait_queue_init(&c->rep_wait);
        sched::wait_queue_init(&c->idle_wait);
        irq_on();
        return 0;
    }
    irq_on();
    return static_cast<int>(kErrNospc);
}

extern "C" void wenkernel_fuse_dev_release(unsigned long long token) {
    irq_off();
    FuseConn* c = find_by_token(token);
    if (c == nullptr) {
        irq_on();
        return;
    }
    c->dead = true;
    /* 唤醒所有等待者：VFS 请求拿到 -EIO，守护进程 read 也返回 -EIO。 */
    sched::wait_queue_wake_all(&c->req_wait);
    sched::wait_queue_wake_all(&c->rep_wait);
    sched::wait_queue_wake_all(&c->idle_wait);
    /* 守护进程关闭 fd 后连接不再有服务者：未在途的槽位立即回收，
     * 在途请求由 request 路径看到 dead 后回收（否则 4 次之后 open 恒 -ENOSPC）。 */
    if (!c->busy) {
        reclaim_locked(c);
    }
    irq_on();
}

/* VFS 卸载挂载点时调用：连接已无意义，立刻交还槽位。 */
extern "C" void wenkernel_fuse_dev_forget(void* xport) {
    irq_off();
    FuseConn* c = conn_of(xport);
    if (c != nullptr) {
        c->dead = true;
        if (!c->busy) {
            reclaim_locked(c);
        }
    }
    irq_on();
}

extern "C" long long wenkernel_fuse_dev_read(unsigned long long token, void* buf,
                                         unsigned long long len, int nonblock) {
    if (buf == nullptr && len != 0) {
        return kErrInval;
    }
    irq_off();
    FuseConn* c = find_by_token(token);
    if (c == nullptr || c->dead) {
        irq_on();
        return kErrBadf;
    }
    sched::Task* t = self();
    for (;;) {
        if (c->req_ready) {
            break;
        }
        if (c->dead) {
            irq_on();
            return kErrIO;
        }
        if (nonblock != 0) {
            irq_on();
            return kErrAgain;
        }
        if (sig_deliverable(t)) {
            irq_on();
            return kErrIntr;
        }
        if (t != nullptr) {
            t->sig_woken = false;
        }
        if (!sched::wait_queue_sleep_locked(&c->req_wait)) {
            irq_on();
            return kErrIntr;
        }
        if (t != nullptr && t->sig_woken) {
            t->sig_woken = false;
            irq_on();
            return kErrIntr;
        }
    }
    if (len < c->req_len) {
        /* Linux 对过小的 /dev/fuse 读缓冲返 EINVAL 并丢弃该请求；但我们的
         * VFS 线程正阻塞等回复，光丢请求会把它永久钉死——合成一条 -EINVAL
         * 的错误响应（out_header.len/error/unique）再返 EINVAL 给守护进程。 */
        memset(c->reply, 0, 16);
        wr32(c->reply, 0, 16);
        wr32(c->reply, 4, static_cast<unsigned>(-22));
        wr64(c->reply, 8, c->req_unique);
        c->rep_len = 16;
        c->reply_ready = true;
        c->req_ready = false;
        c->req_len = 0;
        sched::wait_queue_wake_all(&c->rep_wait);
        irq_on();
        return kErrInval;
    }
    const unsigned n = c->req_len;
    memcpy(buf, c->request, n);
    c->req_ready = false;
    irq_on();
    return static_cast<long long>(n);
}

extern "C" long long wenkernel_fuse_dev_write(unsigned long long token, const void* buf,
                                          unsigned long long len) {
    if (buf == nullptr || len < 16) {
        return kErrInval;
    }
    irq_off();
    FuseConn* c = find_by_token(token);
    if (c == nullptr || c->dead) {
        irq_on();
        return kErrBadf;
    }
    /* 只有请求已被 read() 取走、且回复还没投递时才接受 write。 */
    if (!c->busy || c->req_ready || c->reply_ready || len > kMaxRep) {
        irq_on();
        return kErrInval;
    }
    if (rd64(static_cast<const unsigned char*>(buf) + 8) != c->req_unique) {
        irq_on();
        return kErrInval;
    }
    if (c->abandoned) {
        /* 发起方已被信号打断：确认并丢弃这份回复，腾出连接。 */
        c->abandoned = false;
        c->busy = false;
        c->req_unique = 0;
        sched::wait_queue_wake_all(&c->idle_wait);
        irq_on();
        return static_cast<long long>(len);
    }
    memcpy(c->reply, buf, static_cast<unsigned>(len));
    c->rep_len = static_cast<unsigned>(len);
    c->reply_ready = true;
    sched::wait_queue_wake_all(&c->rep_wait);
    irq_on();
    return static_cast<long long>(len);
}

extern "C" unsigned wenkernel_fuse_dev_poll(unsigned long long token, unsigned events) {
    unsigned revents = 0;
    irq_off();
    FuseConn* c = find_by_token(token);
    if (c == nullptr) {
        irq_on();
        return POLLERR;
    }
    if (c->dead) {
        revents |= POLLERR | POLLHUP;
    } else {
        if (c->req_ready) {
            revents |= POLLIN;
        }
        /* 只有「请求已取走、回复还没写」时可写。旧实现无条件报 POLLOUT，
         * 守护进程的 poll 循环会立即返回再去 write，拿到 -EINVAL 后忙转。 */
        if (c->busy && !c->req_ready && !c->reply_ready) {
            revents |= POLLOUT;
        }
    }
    irq_on();
    revents &= (events & (POLLIN | POLLOUT)) | POLLERR | POLLHUP;
    return revents;
}

extern "C" void* wenkernel_fuse_dev_xport(unsigned long long token) {
    irq_off();
    FuseConn* c = find_by_token(token);
    void* xp = nullptr;
    if (c != nullptr && !c->dead) {
        xp = encode_xport(static_cast<unsigned>(c - &g_conns[0]), c->gen);
    }
    irq_on();
    return xp;
}

extern "C" void wenkernel_fuse_dev_mark_mounted(void* xport) {
    /* 真实状态全在槽位里：挂载成功不再需要额外标记。这里保留符号只为
     * 让 Rust 侧接线不变，顺手做一次身份校验（把手已被复用则打日志）。 */
    irq_off();
    FuseConn* c = conn_of(xport);
    irq_on();
    if (c == nullptr) {
        serial_puts_line("[fuse] mark_mounted: stale connection handle");
    }
}

extern "C" long long wenkernel_fuse_dev_request(void* xport, const void* req,
                                            unsigned long long req_len, void* out,
                                            unsigned long long out_cap) {
    FuseConn* c = conn_of(xport);
    if (c == nullptr) {
        return kErrBadf;
    }
    if (req == nullptr || req_len > kMaxReq || out == nullptr || out_cap > kMaxRep) {
        return kErrInval;
    }
    irq_off();
    sched::Task* t = self();
    while (c->busy && !c->dead) {
        if (sig_deliverable(t)) {
            irq_on();
            return kErrIntr;
        }
        if (t != nullptr) {
            t->sig_woken = false;
        }
        if (!sched::wait_queue_sleep_locked(&c->idle_wait)) {
            irq_on();
            return kErrIntr;
        }
        if (t != nullptr && t->sig_woken) {
            t->sig_woken = false;
            irq_on();
            return kErrIntr;
        }
    }
    if (c->dead) {
        if (!c->busy) {
            reclaim_locked(c);
        }
        irq_on();
        return kErrIO;
    }
    c->busy = true;
    c->abandoned = false;
    memcpy(c->request, req, static_cast<unsigned>(req_len));
    c->req_len = static_cast<unsigned>(req_len);
    c->req_unique = rd64(static_cast<const unsigned char*>(req) + 8);
    c->reply_ready = false;
    c->req_ready = true;
    sched::wait_queue_wake_all(&c->req_wait);

    for (;;) {
        if (c->reply_ready || c->dead) {
            break;
        }
        if (sig_deliverable(t) || !sched::wait_queue_sleep_locked(&c->rep_wait) ||
            (t != nullptr && t->sig_woken)) {
            if (t != nullptr) {
                t->sig_woken = false;
            }
            if (c->req_ready) {
                /* 守护进程还没取走：干净撤销，连接立刻可用。 */
                c->req_ready = false;
                c->req_len = 0;
                c->busy = false;
                sched::wait_queue_wake_all(&c->idle_wait);
            } else {
                /* 请求已在守护进程手里：占住连接等它回完再丢弃，
                 * 否则下一请求的 unique 会让这份迟到回复变成 EINVAL。 */
                c->abandoned = true;
            }
            irq_on();
            return kErrIntr;
        }
    }
    if (c->dead) {
        c->busy = false;
        c->req_ready = false;
        c->req_len = 0;
        sched::wait_queue_wake_all(&c->idle_wait);
        reclaim_locked(c);
        irq_on();
        return kErrIO;
    }
    const unsigned n = c->rep_len;
    c->reply_ready = false;
    c->busy = false;
    if (n > out_cap) {
        /* 截断会让 Rust 侧读到半个响应头：报错而不是悄悄少拷。 */
        sched::wait_queue_wake_all(&c->idle_wait);
        irq_on();
        return kErrInval;
    }
    memcpy(out, c->reply, n);
    sched::wait_queue_wake_all(&c->idle_wait);
    irq_on();
    return static_cast<long long>(n);
}

#if WENKERNEL_SELFTEST
extern "C" int wenkernel_fuse_dev_selftest() {
    /* 无守护进程，不能发真实请求；只验证槽位分配/释放、xport 身份与
     * 槽位复用后的 ABA 防护。 */
    const unsigned long long token = 0x4655'5345'0000'0001ULL;
    if (wenkernel_fuse_dev_open(token) != 0) {
        return 0;
    }
    void* xp = wenkernel_fuse_dev_xport(token);
    if (xp == nullptr) {
        wenkernel_fuse_dev_release(token);
        return 0;
    }
    wenkernel_fuse_dev_release(token);
    if (wenkernel_fuse_dev_xport(token) != nullptr) {
        return 0;
    }
    /* 同一槽位被新打开者复用后，旧把手必须失效。 */
    if (wenkernel_fuse_dev_request(xp, nullptr, 0, nullptr, 0) != kErrBadf) {
        return 0;
    }
    const unsigned long long token2 = 0x4655'5345'0000'0002ULL;
    if (wenkernel_fuse_dev_open(token2) != 0) {
        return 0;
    }
    void* xp2 = wenkernel_fuse_dev_xport(token2);
    if (xp2 == nullptr || xp2 == xp) {
        wenkernel_fuse_dev_release(token2);
        return 0;
    }
    wenkernel_fuse_dev_release(token2);
    serial_puts_line("[fuse] /dev/fuse connection table -> PASS");
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

