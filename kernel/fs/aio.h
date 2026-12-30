/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_FS_AIO_H
#define WENKERNEL_KERNEL_FS_AIO_H

#include <stdint.h>

/* M15 第十七批：Linux AIO 的五个号（206-210）与 io_pgetevents(333)。
 *
 * 目标不是复刻 Linux 的异步 I/O 引擎（那要有内核态 worker 线程、请求队列
 * 与完成队列的解耦），而是让「用 libaio 的程序」拿到正确结果：本内核没有
 * 异步执行上下文，`io_submit` 在调用者上下文里把每个 iocb 同步做完，结果
 * 直接进上下文的完成环，因此对用户可见的语义是「提交即完成」。
 *
 * 与 io_uring 的差别：aio_context_t **不是文件描述符**（Linux 里它是 mm 上
 * 的不透明句柄），所以本模块不碰 VFS 的 fd 表/FileKind，也没有 poll/read
 * 面；上下文由本模块静态表持有，句柄是「魔数高 32 位 + 槽号 + 1」。
 *
 * 明确偏差（都写进 docs/m10_compat.md）：
 *   1) 没有异步：提交时同步执行，`io_getevents` 只是把完成环里已有的事件
 *      拷给用户；未满足 `min_nr` 时由 Rust 侧的「让出重试 + 信号打断 +
 *      deadline」循环等待（与 socket/IPC 的等待模型一致）。
 *   2) 只实现 IOCB_CMD_PREAD/PWRITE/FSYNC/FDSYNC/PREADV/PWRITEV/NOOP；
 *      IOCB_CMD_POLL 与其余 opcode 回 `-EOPNOTSUPP` 的**事件结果**（不是
 *      静默丢弃）。iovec 单条最多 8 段（Linux 是 1024）。
 *   3) `io_cancel` 恒回 `-EINVAL`：提交即完成，取消时请求必然已不在队列里
 *      ——这正是 Linux 对「已完成的请求」的回答。
 *   4) `io_destroy` 立即释放上下文，未取走的完成事件随之丢弃（Linux 会等
 *      全部请求完成；本内核没有「未完成」状态，等价于立刻完成）。
 *   5) `pread/pwrite` 用一个 offset 时按「保存游标 → 定位 → 读写 → 恢复
 *      游标」实现，与 io_uring 的 READ/WRITE 同一条路径（单核下不会被别
 *      的线程插进来观察中间游标，但不做原子保证）。 */

namespace wenkernel::vfs {

constexpr unsigned kAioMaxContexts = 16;
constexpr unsigned kAioMaxEvents = 128; /* 单个上下文的完成环容量 */
constexpr unsigned kAioMaxSubmit = 64;  /* 单次 io_submit 的 iocb 数上限 */
constexpr unsigned kAioMaxIovecs = 8;   /* 单条 PREADV/PWRITEV 的段数上限 */

/* Linux uapi `struct iocb`（64 字节）的逐字段镜像，后面追加内核私有字段。
 * 前 64 字节必须与用户态布局逐字节一致（Rust 侧 `AioIocbUapi` 同布局）。 */
struct AioIocb {
    uint64_t data;      /* 0  aio_data */
    uint32_t key;       /* 8  aio_key */
    uint32_t rw_flags;  /* 12 aio_rw_flags */
    uint16_t opcode;    /* 16 aio_lio_opcode */
    int16_t reqprio;    /* 18 aio_reqprio */
    uint32_t fildes;    /* 20 aio_fildes */
    uint64_t buf;       /* 24 aio_buf（PREADV/PWRITEV 时指向 iovec 数组） */
    uint64_t nbytes;    /* 32 aio_nbytes（PREADV/PWRITEV 时是 iovcnt） */
    int64_t offset;     /* 40 aio_offset（-1 = 用文件游标） */
    uint64_t reserved2; /* 48 aio_reserved2 */
    uint32_t flags;     /* 56 aio_flags */
    uint32_t resfd;     /* 60 aio_resfd */
    /* ---- 以下为内核私有字段（不属于用户 ABI） ---- */
    uint64_t user_ptr; /* 原 iocb 的用户地址，回填进 io_event.obj */
    uint32_t nsegs;    /* PREADV/PWRITEV 已展开的段数（0 = 非向量操作） */
    uint32_t pad0;
    struct AioSeg {
        uint64_t base;
        uint64_t len;
    } segs[kAioMaxIovecs];
};

/* Linux uapi `struct io_event`（32 字节）。 */
struct AioEvent {
    uint64_t data;
    uint64_t obj;
    int64_t res;
    int64_t res2;
};

/* io_setup(2)：nr_events 截到 [1, kAioMaxEvents]，返回 0 并写 *out_ctx；
 * 上下文槽耗尽返回 -EAGAIN（Linux 在 aio-max-nr 用尽时同样回 EAGAIN）。 */
int aio_setup(unsigned nr_events, uint64_t* out_ctx);

/* io_destroy(2)：句柄无效返回 -EINVAL，否则释放槽位返回 0。 */
int aio_destroy(uint64_t ctx);

/* io_submit(2)：逐个执行并压入完成环，返回提交条数（>=0）；环满时返回已
 * 提交条数，一条都压不进去才返回 -EAGAIN。 */
int aio_submit(uint64_t ctx, unsigned nr, const AioIocb* iocbs);

/* io_getevents(2) 的 C 侧单次尝试：把最多 nr 条已完成事件拷到 out（内核
 * 缓冲），返回取到的条数（>=0）。没有事件时返回 0（不是 -EAGAIN）。 */
int aio_getevents(uint64_t ctx, unsigned nr, AioEvent* out);

/* io_cancel(2)：提交即完成，恒回 -EINVAL（未找到可取消的请求）。 */
int aio_cancel(uint64_t ctx, uint64_t iocb_user_ptr, AioEvent* out);

}  // namespace wenkernel::vfs

extern "C" {
/* Rust 侧桥（见 rust/wenkernel-sys/src/syscall.rs 的 sys_io_* 系列）。 */
int wenkernel_aio_setup(unsigned nr_events, unsigned long long* out_ctx);
int wenkernel_aio_destroy(unsigned long long ctx);
int wenkernel_aio_submit(unsigned long long ctx, unsigned nr, const void* iocbs);
int wenkernel_aio_getevents(unsigned long long ctx, unsigned nr, void* out);
int wenkernel_aio_cancel(unsigned long long ctx, unsigned long long iocb_ptr,
                     void* out);
}

#endif  // WENKERNEL_KERNEL_FS_AIO_H

