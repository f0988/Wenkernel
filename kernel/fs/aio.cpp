/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/fs/aio.h"

#include "kernel/fs/vfs.h"

namespace wenkernel::vfs {
namespace {

/* 句柄 = 魔数高 32 位 | (槽号 + 1)。低 8 位足够（kAioMaxContexts = 16），
 * 高位魔数让「随便传一个数」不可能误命中槽位。 */
constexpr uint64_t kAioCtxMagic = 0x5741494F00000000ULL; /* "WAIO" */
constexpr uint64_t kAioCtxHighMask = 0xFFFFFFFF00000000ULL;

/* IOCB_CMD_*（uapi/linux/aio_abi.h）。PREADV/PWRITEV 在部分 libaio 版本里
 * 编号相同，这里按内核 uapi 的官方编号。 */
constexpr uint16_t kAioOpPread = 0;
constexpr uint16_t kAioOpPwrite = 1;
constexpr uint16_t kAioOpFsync = 2;
constexpr uint16_t kAioOpFdsync = 3;
constexpr uint16_t kAioOpPoll = 5;
constexpr uint16_t kAioOpNoop = 6;
constexpr uint16_t kAioOpPreadv = 7;
constexpr uint16_t kAioOpPwritev = 8;

struct AioContext {
    bool used;
    unsigned cap;     /* 完成环容量（io_setup 的 nr_events，1..kAioMaxEvents） */
    unsigned head;    /* 完成环里最老一条的下标 */
    unsigned count;   /* 完成环里已提交未取走的条数 */
    unsigned pending; /* 已预留槽位、I/O 还没做完的条数（并发上限记账） */
    AioEvent ring[kAioMaxEvents];
};

AioContext g_ctx[kAioMaxContexts];

void irq_off() { __asm__ volatile("cli" ::: "memory"); }
inline void irq_on() { __asm__ volatile("sti" ::: "memory"); }

AioContext* ctx_lookup(uint64_t ctx) {
    if ((ctx & kAioCtxHighMask) != kAioCtxMagic) return nullptr;
    const unsigned slot = static_cast<unsigned>(ctx & 0xFFu);
    if (slot == 0 || slot > kAioMaxContexts) return nullptr;
    AioContext* c = &g_ctx[slot - 1];
    return c->used ? c : nullptr;
}

/* 预留一个完成环槽位：环里已有 count 条、另有 pending 条在做，两者之和
 * 就是「已占用」数。预留与提交分开，保证「先确认装得下，再真去读写」，
 * 不会出现 I/O 做完却无处上报的情况。 */
bool aio_reserve(AioContext* c) {
    irq_off();
    const bool ok = c->used && (c->count + c->pending) < c->cap;
    if (ok) c->pending++;
    irq_on();
    return ok;
}

/* 把一条结果压进完成环。调用前必须成功 aio_reserve。 */
void aio_commit(AioContext* c, const AioIocb& q, int64_t res) {
    irq_off();
    AioEvent* e = &c->ring[(c->head + c->count) % kAioMaxEvents];
    e->data = q.data;
    e->obj = q.user_ptr;
    e->res = res;
    e->res2 = 0;
    c->count++;
    if (c->pending > 0) c->pending--;
    irq_on();
}

/* 单段读写。off < 0 表示「用文件游标」，否则按 pread/pwrite 语义在指定
 * 偏移上做，结束后把游标恢复原值（与 io_uring 的 READ/WRITE 同一条路径）。 */
int64_t aio_rw(uint32_t fildes, uint64_t buf, uint64_t nbytes, int64_t off,
               bool write) {
    if (fildes > 0x7FFFFFFFu) return -WENKERNEL_EBADF;
    if (nbytes == 0) return 0;
    if (buf == 0) return -WENKERNEL_EFAULT;
    const int fd = static_cast<int>(fildes);
    void* p = reinterpret_cast<void*>(static_cast<uintptr_t>(buf));
    if (off < 0) {
        return write ? vfs_write(fd, p, nbytes) : vfs_read(fd, p, nbytes);
    }
    const int64_t cur = vfs_lseek(fd, 0, 1);
    if (cur < 0) return cur;
    const int64_t moved = vfs_lseek(fd, off, 0);
    if (moved < 0) return moved;
    const int64_t n = write ? vfs_write(fd, p, nbytes) : vfs_read(fd, p, nbytes);
    vfs_lseek(fd, cur, 0);
    return n;
}

/* PREADV/PWRITEV：段数组已由 Rust 侧从用户的 iovec 展开（最多 8 段）。
 * 偏移按累计字节数推进；短读/短写即止，返回已传输总量（Linux 语义）。 */
int64_t aio_iov(uint32_t fildes, const AioIocb& q, bool write) {
    if (q.nsegs == 0 || q.nsegs > kAioMaxIovecs) return -WENKERNEL_EINVAL;
    int64_t total = 0;
    for (unsigned i = 0; i < q.nsegs; ++i) {
        const uint64_t base = q.segs[i].base;
        const uint64_t len = q.segs[i].len;
        if (len == 0) continue;
        const int64_t off = q.offset < 0 ? static_cast<int64_t>(-1)
                                         : q.offset + total;
        const int64_t n = aio_rw(fildes, base, len, off, write);
        if (n < 0) return total > 0 ? total : n;
        total += n;
        if (static_cast<uint64_t>(n) != len) break;
    }
    return total;
}

/* 执行一条 iocb，返回事件里的 res。 */
int64_t aio_run(const AioIocb& q) {
    switch (q.opcode) {
    case kAioOpPread:
        return aio_rw(q.fildes, q.buf, q.nbytes, q.offset, false);
    case kAioOpPwrite:
        return aio_rw(q.fildes, q.buf, q.nbytes, q.offset, true);
    case kAioOpPreadv:
        return aio_iov(q.fildes, q, false);
    case kAioOpPwritev:
        return aio_iov(q.fildes, q, true);
    case kAioOpFsync:
    case kAioOpFdsync: {
        const int rc = wenkernel_vfs_fsync(static_cast<long>(q.fildes));
        return rc < 0 ? rc : 0;
    }
    case kAioOpNoop:
        return 0;
    case kAioOpPoll:
    default:
        /* 没有「准备就绪轮询请求」这种异步语义，明确回不支持。 */
        return -WENKERNEL_EOPNOTSUPP;
    }
}

}  // namespace

int aio_setup(unsigned nr_events, uint64_t* out_ctx) {
    if (out_ctx == nullptr) return -WENKERNEL_EINVAL;
    if (nr_events == 0) return -WENKERNEL_EINVAL;
    if (nr_events > kAioMaxEvents) nr_events = kAioMaxEvents;
    int slot = -1;
    irq_off();
    for (unsigned i = 0; i < kAioMaxContexts; ++i) {
        if (!g_ctx[i].used) {
            slot = static_cast<int>(i);
            AioContext* c = &g_ctx[i];
            c->used = true;
            c->cap = nr_events;
            c->head = 0;
            c->count = 0;
            c->pending = 0;
            break;
        }
    }
    irq_on();
    if (slot < 0) return -WENKERNEL_EAGAIN;
    *out_ctx = kAioCtxMagic | static_cast<uint64_t>(slot + 1);
    return 0;
}

int aio_destroy(uint64_t ctx) {
    AioContext* c = ctx_lookup(ctx);
    if (c == nullptr) return -WENKERNEL_EINVAL;
    irq_off();
    c->used = false;
    c->cap = 0;
    c->head = 0;
    c->count = 0;
    c->pending = 0;
    irq_on();
    return 0;
}

int aio_submit(uint64_t ctx, unsigned nr, const AioIocb* iocbs) {
    AioContext* c = ctx_lookup(ctx);
    if (c == nullptr) return -WENKERNEL_EINVAL;
    if (iocbs == nullptr) return -WENKERNEL_EFAULT;
    unsigned done = 0;
    for (unsigned i = 0; i < nr; ++i) {
        if (!aio_reserve(c)) {
            return done == 0 ? -WENKERNEL_EAGAIN : static_cast<int>(done);
        }
        const AioIocb& q = iocbs[i];
        aio_commit(c, q, aio_run(q));
        ++done;
    }
    return static_cast<int>(done);
}

int aio_getevents(uint64_t ctx, unsigned nr, AioEvent* out) {
    AioContext* c = ctx_lookup(ctx);
    if (c == nullptr) return -WENKERNEL_EINVAL;
    if (out == nullptr) return -WENKERNEL_EFAULT;
    unsigned n = 0;
    irq_off();
    while (n < nr && c->count > 0) {
        out[n++] = c->ring[c->head];
        c->head = (c->head + 1) % kAioMaxEvents;
        c->count--;
    }
    irq_on();
    return static_cast<int>(n);
}

int aio_cancel(uint64_t ctx, uint64_t iocb_user_ptr, AioEvent* out) {
    (void)iocb_user_ptr;
    (void)out;
    if (ctx_lookup(ctx) == nullptr) return -WENKERNEL_EINVAL;
    /* 提交即完成：取消请求时它必然已经完成（或在完成环里等着被取走），
     * Linux 对「找不到可取消的请求」正是回 -EINVAL。 */
    return -WENKERNEL_EINVAL;
}

}  // namespace wenkernel::vfs

extern "C" {

/* out_ctx 是桥的 `unsigned long long*` 出参，内部实现收 `uint64_t*`；两者在
 * x86_64-none 上是不同类型（uint64_t == unsigned long），必须显式转换。 */
int wenkernel_aio_setup(unsigned nr_events, unsigned long long* out_ctx) {
    return wenkernel::vfs::aio_setup(nr_events, reinterpret_cast<uint64_t*>(out_ctx));
}

int wenkernel_aio_destroy(unsigned long long ctx) {
    return wenkernel::vfs::aio_destroy(ctx);
}

int wenkernel_aio_submit(unsigned long long ctx, unsigned nr, const void* iocbs) {
    return wenkernel::vfs::aio_submit(
        ctx, nr, static_cast<const wenkernel::vfs::AioIocb*>(iocbs));
}

int wenkernel_aio_getevents(unsigned long long ctx, unsigned nr, void* out) {
    return wenkernel::vfs::aio_getevents(
        ctx, nr, static_cast<wenkernel::vfs::AioEvent*>(out));
}

int wenkernel_aio_cancel(unsigned long long ctx, unsigned long long iocb_ptr,
                     void* out) {
    return wenkernel::vfs::aio_cancel(
        ctx, iocb_ptr, static_cast<wenkernel::vfs::AioEvent*>(out));
}

}  // extern "C"


