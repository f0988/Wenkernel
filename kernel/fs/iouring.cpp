/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/fs/iouring.h"

#include "arch/x86_64/mm/pagetable.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/mm/pmm.h"

namespace wenkernel::vfs {
namespace {

/* ---- 小工具：直接映射区里的共享页按字节偏移读写（全部 volatile，
 * 因为 head/tail 由用户态并发修改）。 ---- */
inline volatile uint32_t* u32_at(void* base, unsigned off) {
    return reinterpret_cast<volatile uint32_t*>(static_cast<unsigned char*>(base) + off);
}
inline volatile uint64_t* u64_at(void* base, unsigned off) {
    return reinterpret_cast<volatile uint64_t*>(static_cast<unsigned char*>(base) + off);
}
inline void wr32(void* base, unsigned off, uint32_t v) { *u32_at(base, off) = v; }
inline void wr64(void* base, unsigned off, uint64_t v) { *u64_at(base, off) = v; }
inline uint32_t rd32(const void* base, unsigned off) {
    return *reinterpret_cast<volatile const uint32_t*>(
        static_cast<const unsigned char*>(base) + off);
}
inline uint64_t rd64(const void* base, unsigned off) {
    return *reinterpret_cast<volatile const uint64_t*>(
        static_cast<const unsigned char*>(base) + off);
}

/* ---- ring 页布局（与 Linux uapi 一致，liburing 依赖这些偏移） ---- */
constexpr unsigned kSqHead = 0;
constexpr unsigned kSqTail = 4;
constexpr unsigned kSqMask = 8;
constexpr unsigned kSqEntries = 12;
constexpr unsigned kSqFlags = 16;
constexpr unsigned kSqDropped = 20;
constexpr unsigned kSqArray = 32;

constexpr unsigned kCqHead = 0;
constexpr unsigned kCqTail = 4;
constexpr unsigned kCqMask = 8;
constexpr unsigned kCqEntries = 12;
constexpr unsigned kCqOverflow = 16;
constexpr unsigned kCqFlags = 20;
constexpr unsigned kCqes = 64;

constexpr uint32_t kCqFlagOverflow = 1u << 1;

/* ---- SQE / CQE 字段偏移 ---- */
constexpr unsigned kSqeOpcode = 0;
constexpr unsigned kSqeFd = 4;
constexpr unsigned kSqeOff = 8;
constexpr unsigned kSqeAddr = 16;
constexpr unsigned kSqeLen = 24;
constexpr unsigned kSqeUserData = 32;

constexpr uint8_t kOpNop = 0;
constexpr uint8_t kOpReadv = 1;
constexpr uint8_t kOpWritev = 2;
constexpr uint8_t kOpRead = 22;
constexpr uint8_t kOpWrite = 23;

/* fsconfig 风格的 irq 保护：入口可能是任务上下文也可能是中断上下文。 */
inline uint64_t irq_save() {
    uint64_t flags = 0;
    __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags)::"memory");
    return flags;
}
inline void irq_restore(uint64_t flags) {
    if (flags & (1ULL << 9)) {
        __asm__ __volatile__("sti" ::: "memory");
    }
}
struct IrqGuard {
    uint64_t flags;
    IrqGuard() : flags(irq_save()) {}
    ~IrqGuard() { irq_restore(flags); }
};

struct IoRing {
    bool used;
    unsigned entries;
    unsigned cq_entries;
    uint64_t sq_phys;
    uint64_t cq_phys;
    uint64_t sqe_phys[2];
    int mapped; /* 已建立的用户映射区域数；>0 才能 enter */
};

IoRing g_rings[kMaxIoRings];

IoRing* ring_of(int slot) {
    if (slot < 0 || slot >= kMaxIoRings) return nullptr;
    if (!g_rings[slot].used) return nullptr;
    return &g_rings[slot];
}

void zero_phys(uint64_t phys, unsigned bytes) {
    unsigned char* p = reinterpret_cast<unsigned char*>(wenkernel::arch::direct_map(phys));
    for (unsigned i = 0; i < bytes; ++i) p[i] = 0;
}

void put32(unsigned char* p, unsigned off, uint32_t v) {
    p[off] = static_cast<unsigned char>(v & 0xFF);
    p[off + 1] = static_cast<unsigned char>((v >> 8) & 0xFF);
    p[off + 2] = static_cast<unsigned char>((v >> 16) & 0xFF);
    p[off + 3] = static_cast<unsigned char>((v >> 24) & 0xFF);
}

void put64(unsigned char* p, unsigned off, uint64_t v) {
    put32(p, off, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    put32(p, off + 4, static_cast<uint32_t>(v >> 32));
}

/* 用户区间预检：本内核没有 fault-fixup，所以 enter 里先把地址范围验一遍
 * （页表命中 + USER 位 + PRESENT 位），避免内核态 #PF。 */
bool user_range_ok(uint64_t addr, uint64_t len) {
    if (len == 0) return true;
    if (addr == 0) return false;
    if (addr + len < addr) return false;
    const uint64_t page = 4096;
    for (uint64_t a = addr & ~(page - 1); a < addr + len; a += page) {
        uint64_t pflags = 0;
        if (!wenkernel::arch::pagetable_get(a, nullptr, &pflags)) return false;
        if ((pflags & wenkernel::arch::PTE_PRESENT) == 0) return false;
        if ((pflags & wenkernel::arch::PTE_USER) == 0) return false;
    }
    return true;
}

/* 回填一条 CQE；满了就置 CQ 的 overflow 标志并丢弃（不静默丢队头）。 */
void post_cqe(void* cq_base, uint32_t mask, uint64_t user_data, int64_t res) {
    const uint32_t head = rd32(cq_base, kCqHead);
    const uint32_t tail = rd32(cq_base, kCqTail);
    if (tail - head > mask) {
        wr32(cq_base, kCqFlags, rd32(cq_base, kCqFlags) | kCqFlagOverflow);
        return;
    }
    const unsigned off = kCqes + (tail & mask) * kIoUringCqeSize;
    wr64(cq_base, off, user_data);
    wr32(cq_base, off + 8, static_cast<uint32_t>(res & 0xFFFFFFFFULL));
    wr32(cq_base, off + 12, 0);
    wr32(cq_base, kCqTail, tail + 1);
}

/* 同步执行一条 SQE，返回结果值（>=0 或负 errno），由调用方写进 CQE。 */
int64_t run_sqe(const unsigned char* sqe) {
    const uint8_t opcode = sqe[kSqeOpcode];
    const int32_t fd = static_cast<int32_t>(rd32(sqe, kSqeFd));
    const uint64_t off = rd64(sqe, kSqeOff);
    const uint64_t addr = rd64(sqe, kSqeAddr);
    const uint32_t len = rd32(sqe, kSqeLen);

    if (opcode == kOpNop) return 0;

    if (opcode == kOpRead || opcode == kOpWrite) {
        if (fd < 0) return -WENKERNEL_EBADF;
        if (len != 0 && !user_range_ok(addr, len)) return -WENKERNEL_EFAULT;
        /* offset == -1 表示「用文件游标」，否则临时定位并在结束后恢复。 */
        if (off != 0xFFFFFFFFFFFFFFFFULL) {
            const int64_t cur = vfs_lseek(fd, 0, 1);
            if (cur < 0) return cur;
            const int64_t moved = vfs_lseek(fd, static_cast<int64_t>(off), 0);
            if (moved < 0) return moved;
            const int64_t n = (opcode == kOpRead)
                                  ? vfs_read(fd, reinterpret_cast<void*>(addr), len)
                                  : vfs_write(fd, reinterpret_cast<const void*>(addr), len);
            vfs_lseek(fd, cur, 0);
            return n;
        }
        return (opcode == kOpRead) ? vfs_read(fd, reinterpret_cast<void*>(addr), len)
                                   : vfs_write(fd, reinterpret_cast<const void*>(addr), len);
    }

    /* READV/WRITEV 需要 iovec 解析 + 固定缓冲，本批不做；其它 opcode 同理。
     * 关键点：回一条错误 CQE，而不是静默丢弃或让调用方等到超时。 */
    (void)kOpReadv;
    (void)kOpWritev;
    return -WENKERNEL_EOPNOTSUPP;
}

}  // namespace

int iouring_create(unsigned entries, unsigned char* params_out, int* out_slot) {
    if (params_out == nullptr || out_slot == nullptr) return -WENKERNEL_EINVAL;
    if (entries == 0) return -WENKERNEL_EINVAL;
    if (entries > kIoUringMaxEntries) entries = kIoUringMaxEntries;
    unsigned n = 1;
    while ((n << 1) <= entries) n <<= 1;
    entries = n;

    {
        IrqGuard g;
        int slot = -1;
        for (int i = 0; i < kMaxIoRings; ++i) {
            if (!g_rings[i].used) {
                slot = i;
                break;
            }
        }
        if (slot < 0) return -WENKERNEL_ENOSPC;

        const uint64_t sq = wenkernel::mm::pmm_alloc_pages_tag(0, "io:sq-ring");
        if (sq == 0) return -WENKERNEL_ENOMEM;
        const uint64_t cq = wenkernel::mm::pmm_alloc_pages_tag(0, "io:cq-ring");
        if (cq == 0) {
            wenkernel::mm::pmm_release_pages_tag(sq, 0, "io:sq-ring");
            return -WENKERNEL_ENOMEM;
        }
        uint64_t sqe0 = wenkernel::mm::pmm_alloc_pages_tag(0, "io:sqes");
        uint64_t sqe1 = 0;
        if (sqe0 != 0) sqe1 = wenkernel::mm::pmm_alloc_pages_tag(0, "io:sqes");
        if (sqe0 == 0 || sqe1 == 0) {
            if (sqe0 != 0) wenkernel::mm::pmm_release_pages_tag(sqe0, 0, "io:sqes");
            wenkernel::mm::pmm_release_pages_tag(cq, 0, "io:cq-ring");
            wenkernel::mm::pmm_release_pages_tag(sq, 0, "io:sq-ring");
            return -WENKERNEL_ENOMEM;
        }

        IoRing& r = g_rings[slot];
        r.used = true;
        r.entries = entries;
        r.cq_entries = entries * 2;
        r.sq_phys = sq;
        r.cq_phys = cq;
        r.sqe_phys[0] = sqe0;
        r.sqe_phys[1] = sqe1;
        r.mapped = 0;

        zero_phys(sq, kIoUringSqRingBytes);
        zero_phys(cq, kIoUringCqRingBytes);
        zero_phys(sqe0, 4096);
        zero_phys(sqe1, 4096);

        void* sqb = reinterpret_cast<void*>(wenkernel::arch::direct_map(sq));
        void* cqb = reinterpret_cast<void*>(wenkernel::arch::direct_map(cq));
        wr32(sqb, kSqMask, entries - 1);
        wr32(sqb, kSqEntries, entries);
        wr32(cqb, kCqMask, r.cq_entries - 1);
        wr32(cqb, kCqEntries, r.cq_entries);

        /* 回填 io_uring_params（120 字节）。 */
        for (unsigned i = 0; i < kIoUringParamsBytes; ++i) params_out[i] = 0;
        put32(params_out, 0, entries);         /* sq_entries */
        put32(params_out, 4, r.cq_entries);    /* cq_entries */
        put32(params_out, 8, 0);               /* flags */
        put32(params_out, 12, 0);              /* sq_thread_cpu */
        put32(params_out, 16, 0);              /* sq_thread_idle */
        put32(params_out, 20, 0);              /* features */
        put32(params_out, 24, 0);              /* wq_fd */
        /* io_sqring_offsets @40 */
        put32(params_out, 40 + 0, kSqHead);
        put32(params_out, 40 + 4, kSqTail);
        put32(params_out, 40 + 8, kSqMask);
        put32(params_out, 40 + 12, kSqEntries);
        put32(params_out, 40 + 16, kSqFlags);
        put32(params_out, 40 + 20, kSqDropped);
        put32(params_out, 40 + 24, kSqArray);
        put32(params_out, 40 + 28, 0);
        put64(params_out, 40 + 32, 0);
        /* io_cqring_offsets @80 */
        put32(params_out, 80 + 0, kCqHead);
        put32(params_out, 80 + 4, kCqTail);
        put32(params_out, 80 + 8, kCqMask);
        put32(params_out, 80 + 12, kCqEntries);
        put32(params_out, 80 + 16, kCqOverflow);
        put32(params_out, 80 + 20, kCqes);
        put32(params_out, 80 + 24, kCqFlags);
        put32(params_out, 80 + 28, 0);
        put64(params_out, 80 + 32, 0);

        *out_slot = slot;
    }
    return 0;
}

int iouring_enter(int slot, unsigned to_submit, unsigned min_complete, unsigned flags) {
    (void)min_complete;
    IoRing* r = ring_of(slot);
    if (r == nullptr) return -WENKERNEL_EINVAL;
    /* Linux 的 IORING_ENTER_GETEVENTS 之外没有别的位；SQPOLL/IOPOLL 在
     * 本内核不成立（没有内核提交线程），一并拒绝。 */
    if (flags & ~1u) return -WENKERNEL_EOPNOTSUPP;
    if (r->mapped == 0) return -WENKERNEL_EINVAL;

    void* sqb = reinterpret_cast<void*>(wenkernel::arch::direct_map(r->sq_phys));
    void* cqb = reinterpret_cast<void*>(wenkernel::arch::direct_map(r->cq_phys));
    unsigned char* sqe0 =
        reinterpret_cast<unsigned char*>(wenkernel::arch::direct_map(r->sqe_phys[0]));
    unsigned char* sqe1 =
        reinterpret_cast<unsigned char*>(wenkernel::arch::direct_map(r->sqe_phys[1]));

    const uint32_t mask = r->entries - 1;
    const uint32_t cq_mask = r->cq_entries - 1;
    unsigned done = 0;
    while (done < to_submit) {
        const uint32_t head = rd32(sqb, kSqHead);
        const uint32_t tail = rd32(sqb, kSqTail);
        if (head == tail) break; /* 队列空 */
        const uint32_t idx = rd32(sqb, kSqArray + (head & mask) * 4);
        if (idx > mask) {
            /* 数组项越界：这是用户态给了坏索引，按 Linux 记 dropped 并跳过。 */
            wr32(sqb, kSqDropped, rd32(sqb, kSqDropped) + 1);
            wr32(sqb, kSqHead, head + 1);
            ++done;
            continue;
        }
        const unsigned byte_off = idx * kIoUringSqeSize;
        const unsigned char* sqe = (byte_off < 4096) ? (sqe0 + byte_off) : (sqe1 + (byte_off - 4096));
        const uint64_t user_data = rd64(sqe, kSqeUserData);
        const int64_t res = run_sqe(sqe);
        post_cqe(cqb, cq_mask, user_data, res);
        wr32(sqb, kSqHead, head + 1);
        ++done;
    }
    return static_cast<int>(done);
}

int iouring_register(int slot, unsigned opcode, const void* arg, unsigned nr_args) {
    (void)arg;
    (void)nr_args;
    IoRing* r = ring_of(slot);
    if (r == nullptr) return -WENKERNEL_EINVAL;
    /* 固定缓冲/固定文件/事件 fd 一个都不支持：明确拒绝，便于调用方回退。 */
    (void)opcode;
    return -WENKERNEL_EOPNOTSUPP;
}

bool iouring_readable(int slot) {
    IoRing* r = ring_of(slot);
    if (r == nullptr) return false;
    void* cqb = reinterpret_cast<void*>(wenkernel::arch::direct_map(r->cq_phys));
    return rd32(cqb, kCqTail) != rd32(cqb, kCqHead);
}

void iouring_mark_mapped(int slot, int delta) {
    IoRing* r = ring_of(slot);
    if (r == nullptr) return;
    r->mapped += delta;
    if (r->mapped < 0) r->mapped = 0;
}

int iouring_mmap_resolve(int slot, uint64_t offset, uint64_t size, uint64_t* out_pages,
                         unsigned long long max_pages) {
    IoRing* r = ring_of(slot);
    if (r == nullptr) return -WENKERNEL_EBADF;
    if (out_pages == nullptr) return -WENKERNEL_EINVAL;

    uint64_t base_phys = 0;
    unsigned region_bytes = 0;
    bool two_pages = false;
    if (offset == kIoUringOffSqRing) {
        base_phys = r->sq_phys;
        region_bytes = kIoUringSqRingBytes;
    } else if (offset == kIoUringOffCqRing) {
        base_phys = r->cq_phys;
        region_bytes = kIoUringCqRingBytes;
    } else if (offset == kIoUringOffSqes) {
        base_phys = r->sqe_phys[0];
        region_bytes = kIoUringSqeBytes;
        two_pages = true;
    } else {
        return 0; /* 不是本模块的 offset，交回通用文件映射路径 */
    }
    if ((size & 4095) != 0 || size == 0) return -WENKERNEL_EINVAL;
    if (size > region_bytes) return -WENKERNEL_EINVAL;
    const unsigned long long npages = size / 4096;
    if (npages > max_pages) return -WENKERNEL_EINVAL;
    for (unsigned long long i = 0; i < npages; ++i) {
        if (two_pages && i == 1) {
            out_pages[i] = r->sqe_phys[1];
        } else {
            out_pages[i] = base_phys + i * 4096;
        }
    }
    return 1;
}

void iouring_release(int slot) {
    if (slot < 0 || slot >= kMaxIoRings) return;
    IoRing& r = g_rings[slot];
    if (!r.used) return;
    if (r.sq_phys != 0) wenkernel::mm::pmm_release_pages_tag(r.sq_phys, 0, "io:sq-ring");
    if (r.cq_phys != 0) wenkernel::mm::pmm_release_pages_tag(r.cq_phys, 0, "io:cq-ring");
    if (r.sqe_phys[0] != 0) wenkernel::mm::pmm_release_pages_tag(r.sqe_phys[0], 0, "io:sqes");
    if (r.sqe_phys[1] != 0) wenkernel::mm::pmm_release_pages_tag(r.sqe_phys[1], 0, "io:sqes");
    r.used = false;
    r.entries = 0;
    r.cq_entries = 0;
    r.sq_phys = 0;
    r.cq_phys = 0;
    r.sqe_phys[0] = 0;
    r.sqe_phys[1] = 0;
    r.mapped = 0;
}

#if WENKERNEL_SELFTEST
bool iouring_selftest() {
    /* 失败分支统一报到 step 编号：启动链里 iouring 自测失败此前完全静默
     * （只打一行 FAIL），定位只能靠猜。 */
    int step = 1;
    bool ok = false;
    int slot = -1;
    unsigned char params[kIoUringParamsBytes];
    do {
        /* 1) setup：params 回填的 entries/offsets 必须自洽。 */
        if (iouring_create(64, params, &slot) != 0) break;
        step = 2;
        if (slot < 0) break;
        const unsigned sq_entries = static_cast<unsigned>(params[0]) |
                                    (static_cast<unsigned>(params[1]) << 8) |
                                    (static_cast<unsigned>(params[2]) << 16) |
                                    (static_cast<unsigned>(params[3]) << 24);
        if (sq_entries != 64) break;
        /* 3) sq_off.ring_mask / ring_entries 是「映射区内的偏移」，不是 mask
         * 值本身（Linux io_sqring_offsets 语义，liburing 按 offset 去读环）。早期
         * 自测把偏移 kSqMask=8 当成 mask 与 63 比较，永远失败；真实 mask 必须
         * 顺着偏移到映射区里读。 */
        step = 3;
        const unsigned cq_entries = rd32(params, 4);
        if (cq_entries != 128) break;
        const unsigned sq_off_mask = rd32(params, 40 + 8);
        const unsigned sq_off_entries = rd32(params, 40 + 12);
        IoRing* rsq = ring_of(slot);
        if (rsq == nullptr) break;
        void* sq_ring = reinterpret_cast<void*>(wenkernel::arch::direct_map(rsq->sq_phys));
        if (rd32(sq_ring, sq_off_mask) != 63) break;
        if (rd32(sq_ring, sq_off_entries) != 64) break;

        /* 2) 没 mmap 过时 enter 必须 -EINVAL（没有用户可写的 head/tail 通道）。 */
        step = 4;
        if (iouring_enter(slot, 1, 0, 0) != -WENKERNEL_EINVAL) break;

        /* 3) 假装已映射，塞一条 NOP 进 SQ，enter 后必须有对应 CQE。 */
        step = 5;
        iouring_mark_mapped(slot, 1);
        IoRing* r = ring_of(slot);
        if (r == nullptr) break;
        void* sqb = reinterpret_cast<void*>(wenkernel::arch::direct_map(r->sq_phys));
        void* cqb = reinterpret_cast<void*>(wenkernel::arch::direct_map(r->cq_phys));
        unsigned char* sqe0 =
            reinterpret_cast<unsigned char*>(wenkernel::arch::direct_map(r->sqe_phys[0]));
        for (unsigned i = 0; i < kIoUringSqeSize; ++i) sqe0[i] = 0;
        wr64(sqe0, kSqeUserData, 0x1122334455667788ULL);
        wr32(sqb, kSqArray, 0);
        wr32(sqb, kSqTail, 1);

        step = 6;
        if (iouring_enter(slot, 1, 0, 0) != 1) break;
        step = 7;
        if (!iouring_readable(slot)) break;
        step = 8;
        const uint64_t got_data = rd64(cqb, kCqes);
        const int64_t got_res =
            static_cast<int64_t>(static_cast<int32_t>(rd32(cqb, kCqes + 8)));
        if (got_data != 0x1122334455667788ULL || got_res != 0) break;
        /* 推进 CQ head，模拟用户态消费一个 CQE，避免后续固定偏移读错位置。 */
        wr32(cqb, kCqHead, 1);

        /* 4) 未知 opcode 必须回 -EOPNOTSUPP（不是静默丢弃）。 */
        step = 9;
        for (unsigned i = 0; i < kIoUringSqeSize; ++i) sqe0[i] = 0;
        sqe0[kSqeOpcode] = 200;
        wr64(sqe0, kSqeUserData, 0xAAULL);
        /* 当前 SQ head=1（step 6 已推进），tail=1 → 下一条入队位置是 array[1]。 */
        wr32(sqb, kSqArray + 4, 0);
        wr32(sqb, kSqTail, 2);
        if (iouring_enter(slot, 1, 0, 0) != 1) break;
        step = 10;
        /* 读取最新的 CQE（index = tail-1），而非写死偏移。
         * 注意 res 在 CQE 里是 int32 的位模式，而 rd32() 返回 uint32_t：必须显式
         * 经 int32_t 再扩到 int64_t，否则 -EOPNOTSUPP(0xFFFFFFA1) 会被零扩展成
         * 4294967201，与 -95 永不相等（这条断言此前在任何一次启动里都不可能成立）。 */
        const uint32_t cq_tail = rd32(cqb, kCqTail);
        const uint32_t last_idx = (cq_tail == 0) ? 0 : cq_tail - 1;
        const unsigned cqe_off = kCqes + (last_idx & (r->cq_entries - 1)) * kIoUringCqeSize;
        const uint64_t bad_data = rd64(cqb, cqe_off);
        const int64_t bad_res =
            static_cast<int64_t>(static_cast<int32_t>(rd32(cqb, cqe_off + 8)));
        if (bad_data != 0xAAULL) break;
        if (bad_res != -WENKERNEL_EOPNOTSUPP) break;

        /* 5) register 必须明确拒绝。 */
        step = 11;
        if (iouring_register(slot, 0, nullptr, 0) != -WENKERNEL_EOPNOTSUPP) break;
        ok = true;
    } while (false);
    if (!ok) {
        KERR("iouring", "selftest failed at step %d (slot=%d)", step, slot);
    }
    if (slot >= 0) {
        iouring_release(slot);
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

}  // namespace wenkernel::vfs

#if WENKERNEL_SELFTEST
extern "C" bool wenkernel_iouring_selftest(void) { return wenkernel::vfs::iouring_selftest(); }
#endif /* WENKERNEL_SELFTEST */


