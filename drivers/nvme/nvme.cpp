/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/nvme/nvme.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/pci/pci.h"
#include "arch/x86_64/pci/pci_msi.h"
#include "config/serial.h"
#include "kernel/blk/blkdev.h"
#include "kernel/device/device.h"
#include "kernel/fs/vfs.h"
#include "kernel/irq/irqwait.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

namespace wenkernel::nvme {

namespace {

/* ---- 寄存器偏移（依据 NVMe 1.x 公开规范布局） ---- */
constexpr uint32_t kRegCap = 0x00;  /* 64 位：MQES/DSTRD/TO 等 */
constexpr uint32_t kRegCc = 0x14;   /* 控制器配置 */
constexpr uint32_t kRegCsts = 0x1C; /* 控制器状态 */
constexpr uint32_t kRegAqa = 0x24;  /* Admin 队列属性 */
constexpr uint32_t kRegAsq = 0x28;  /* Admin SQ 基址（64 位） */
constexpr uint32_t kRegAcq = 0x30;  /* Admin CQ 基址（64 位） */

constexpr uint32_t kCcEn = 1u;       /* CC.EN */
constexpr uint32_t kCstsRdy = 1u;    /* CSTS.RDY */

/* 寄存器区之后是 doorbell 区：SQ(q) = 0x1000 + stride*2q，CQ(q) = 0x1000 + stride*(2q+1)。 */
constexpr uint32_t kDoorbellBase = 0x1000;

/* ---- 命令码 ---- */
constexpr uint32_t kAdmCreateIoSq = 0x01;
constexpr uint32_t kAdmCreateIoCq = 0x05;
constexpr uint32_t kAdmIdentify = 0x06;
constexpr uint32_t kIoWrite = 0x01;
constexpr uint32_t kIoRead = 0x02;

/* Identify CNS：0 = namespace，1 = controller，2 = active namespace ID list。 */
constexpr uint32_t kCnsNamespace = 0;
constexpr uint32_t kCnsController = 1;
constexpr uint32_t kCnsActiveNsList = 2;

/* 提交队列条目（64B）。CDW0 低 8 位 opcode、位 31:16 CID，其余全 0 即 PRP
 * 模式（PSDT=0）。字节 24-31 PRP1、32-39 PRP2；NVM Read/Write 的 SLBA 占
 * CDW10/11，NLB-1 在 CDW12 低 16 位。 */
struct NvmeCmd {
    uint32_t cdw0;
    uint32_t nsid;      /* CDW1 */
    uint32_t rsvd[2];   /* CDW2-3 */
    uint64_t mptr;      /* CDW4-5（0） */
    uint64_t prp1;      /* CDW6-7 */
    uint64_t prp2;      /* CDW8-9 */
    uint32_t cdw10;     /* Read/Write：SLBA 低 32 位 */
    uint32_t cdw11;     /* Read/Write：SLBA 高 32 位 */
    uint32_t cdw12;     /* Read/Write：NLB-1（低 16 位） */
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
} __attribute__((packed));
static_assert(sizeof(NvmeCmd) == 64, "submission queue entry must be 64 bytes");

/* 完成队列条目（16B）：DW3 位 16 = phase，位 17-24 SC，位 25-27 SCT，
 * 位 15:0 CID。 */
struct NvmeCqe {
    uint32_t result;  /* DW0 */
    uint32_t rsvd;    /* DW1 */
    uint32_t dw2;     /* DW2 */
    uint32_t dw3;     /* DW3 */
} __attribute__((packed));
static_assert(sizeof(NvmeCqe) == 16, "completion queue entry must be 16 bytes");

/* M11.11：最多 4 个 IO 队列对（qid 1..4）+ 1 个 Admin 队列对。
 * MSI-X 最多 8 项，1 + 4 在预算内；MSI 降级时所有队列共用单向量。 */
constexpr unsigned kMaxIoQueues = 4;
/* Identify CNS=2 主动枚举，最多注册 8 个 namespace。 */
constexpr unsigned kMaxNamespaces = 8;
constexpr unsigned kMaxQDepth = 16;

constexpr unsigned kReadyWaitSpins = 50000000u;
constexpr unsigned kCommandTimeoutSpins = 50000000u;
/* 中断模式下单条命令的等待上限（秒），换算成定时器 tick。 */
constexpr unsigned kCommandTimeoutSeconds = 5u;

/* DMA 区域布局（0x14000，各段 4KB 对齐——MPS=0（4KB 页）下 PRP 与队列基址
 * 都页对齐）。每个 IO 队列自带 4KB 读 + 4KB 写 bounce，避免两个 namespace
 * 并发 IO（blk 层锁是每设备一把）时互相踩缓冲。 */
constexpr unsigned kQueueBytes = 0x1000;
constexpr unsigned kAsqOff = 0x0000;
constexpr unsigned kAcqOff = 0x1000;
constexpr unsigned kIoSqBaseOff = 0x2000;
constexpr unsigned kIoCqBaseOff = kIoSqBaseOff + kMaxIoQueues * kQueueBytes;
constexpr unsigned kIdentCtrlOff = kIoCqBaseOff + kMaxIoQueues * kQueueBytes;
constexpr unsigned kIdentNsOff = kIdentCtrlOff + kQueueBytes;
constexpr unsigned kBounceBaseOff = kIdentNsOff + kQueueBytes;
constexpr unsigned kBounceStride = 2 * kQueueBytes; /* 每队列读+写各一页 */
constexpr unsigned kDmaBytes = kBounceBaseOff + kMaxIoQueues * kBounceStride;

inline unsigned io_sq_off(unsigned index) {
    return kIoSqBaseOff + index * kQueueBytes;
}

inline unsigned io_cq_off(unsigned index) {
    return kIoCqBaseOff + index * kQueueBytes;
}

inline unsigned io_read_off(unsigned index) {
    return kBounceBaseOff + index * kBounceStride;
}

inline unsigned io_write_off(unsigned index) {
    return kBounceBaseOff + index * kBounceStride + kQueueBytes;
}

struct NvmeCtrl;

/* 一条队列对（Admin 或 IO）。完成路径由 ISR 消费 CQE：把最近一条完成
 * 的 CID/状态拷到 done_*，推进 CQ head 并回写门铃，然后信号 wait。
 * 提交侧（任务上下文）只读 done_*，用 done_seq 的 acquire/release 做
 * 发布。blk 层只按设备串行化，多个 namespace 共享同一控制器队列，
 * 所以 blk_io 用 io_serialize 再串行一次，保证每队列同时只有一条
 * 未完成命令，不需要完成环。 */
struct NvmeQueue {
    NvmeCtrl* ctrl;
    unsigned qid;       /* Admin=0，IO=1..kMaxIoQueues */
    unsigned read_off;  /* IO 队列的读 bounce 偏移（Admin 不用） */
    unsigned write_off; /* IO 队列的写 bounce 偏移 */

    unsigned tail;      /* SQ tail（提交侧维护） */
    unsigned head;      /* CQ head（ISR/轮询路径维护） */
    unsigned phase;     /* 期望的 CQE phase tag */
    uint16_t next_cid;  /* 单调递增的 CID */

    unsigned done_seq;            /* 每消费一个 CQE +1，发布 done_*（原子访问） */
    uint16_t done_cid;
    uint32_t done_status;         /* (SCT << 8) | SC */
    uint32_t done_dw0;
    uint32_t done_dw2;
    uint32_t done_dw3;
    unsigned consumed_seq;        /* 提交侧已观察到的 done_seq 水位 */
    uint32_t result_dw0;
    uint32_t result_dw2;
    uint32_t result_dw3;

    wenkernel::irq::IrqWait wait;
    bool ready;                   /* 队列已创建；false 时 ISR 不碰 ring */
};

struct NvmeCtrl {
    volatile unsigned char* regs;
    wenkernel::mm::DmaBuffer dma;
    unsigned db_stride;  /* 字节数：4 << CAP.DSTRD */
    unsigned qdepth;     /* Admin/IO 队列共用深度（2 的幂） */
    unsigned io_queue_count;
    unsigned next_io_queue; /* 轮转选择 IO 队列 */
    unsigned io_serialize;  /* 跨 namespace 的 IO 串行化（队列 ring 非并发安全） */

    NvmeQueue admin;
    NvmeQueue io[kMaxIoQueues];

    arch::PciAddress pci_addr;
    arch::PciMsiState irq;
    bool irq_ready;      /* MSI/MSI-X 已启用；false 时提交侧轮询 CQ */
    bool in_use;
};

struct NvmeNamespace {
    NvmeCtrl* ctrl;
    uint32_t nsid;
    uint64_t nsec512;  /* 换算成 512B 扇区的容量 */
    unsigned lbs;      /* 原生 LBA 大小（512 或 4096） */
    int blk_index;
    bool in_use;
};

NvmeCtrl g_ctrl;
NvmeNamespace g_ns[kMaxNamespaces];

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

/* 控制器级 IO 串行锁：多个 namespace 共享同一组 IO 队列，而队列 ring 与
 * done_* 只允许一条在途命令。纯自旋，不改 IF（调用方通常已由 blk 层关中断）。
 * 等待期间若本地 IF=0，会短暂 sti 让可能指向本 CPU 的 MSI 完成中断得以
 * 执行（ISR 只消费 CQE，不碰本锁），随后恢复 cli。 */
struct IoSerialize {
    unsigned* flag;

    explicit IoSerialize(unsigned* f) : flag(f) {
        unsigned long long saved = 0;
        __asm__ volatile("pushfq; popq %0" : "=r"(saved));
        const bool irq_on = (saved & (1ull << 9)) != 0;
        while (__atomic_exchange_n(flag, 1u, __ATOMIC_ACQUIRE) != 0) {
            if (irq_on) {
                __asm__ volatile("pause" ::: "memory");
            } else {
                __asm__ volatile("sti; pause; cli" ::: "memory");
            }
        }
    }
    ~IoSerialize() { __atomic_store_n(flag, 0u, __ATOMIC_RELEASE); }
};

uint32_t reg_read32(const NvmeCtrl* c, uint32_t off) {
    return *reinterpret_cast<const volatile uint32_t*>(c->regs + off);
}

void reg_write32(NvmeCtrl* c, uint32_t off, uint32_t value) {
    *reinterpret_cast<volatile uint32_t*>(c->regs + off) = value;
}

uint64_t reg_read64(const NvmeCtrl* c, uint32_t off) {
    const volatile uint64_t* p = reinterpret_cast<const volatile uint64_t*>(c->regs + off);
    return *p;
}

/* doorbell：SQ(q)/CQ(q) 共用 0x1000 起的表，索引写 32 位。 */
void doorbell(NvmeCtrl* c, unsigned qid, bool cq, uint32_t value) {
    const uint32_t off =
        kDoorbellBase + c->db_stride * (2 * qid + (cq ? 1u : 0u));
    reg_write32(c, off, value);
}

NvmeCmd* sq_ptr(NvmeCtrl* c, unsigned qid) {
    const unsigned off = (qid == 0) ? kAsqOff : io_sq_off(qid - 1);
    return reinterpret_cast<NvmeCmd*>(static_cast<unsigned char*>(c->dma.virt) + off);
}

NvmeCqe* cq_ptr(NvmeCtrl* c, unsigned qid) {
    const unsigned off = (qid == 0) ? kAcqOff : io_cq_off(qid - 1);
    return reinterpret_cast<NvmeCqe*>(static_cast<unsigned char*>(c->dma.virt) + off);
}

unsigned char* bounce_read(const NvmeQueue* q) {
    return static_cast<unsigned char*>(q->ctrl->dma.virt) + q->read_off;
}

unsigned char* bounce_write(const NvmeQueue* q) {
    return static_cast<unsigned char*>(q->ctrl->dma.virt) + q->write_off;
}

/* ISR/轮询共用的完成消费：把当前 phase 内的所有 CQE 取空，记录最后一条，
 * 推进 head、回写 CQ 门铃并发布 done_seq。返回是否消费了至少一条。
 * 中断模式下只有 ISR 调用；轮询模式下只有提交侧调用，因此无需加锁。 */
bool cq_poll(NvmeQueue* q) {
    NvmeCtrl* c = q->ctrl;
    if (c == nullptr || !q->ready) {
        return false;
    }
    NvmeCqe* cq = cq_ptr(c, q->qid);
    bool any = false;
    for (;;) {
        barrier();
        const volatile NvmeCqe* e = &cq[q->head];
        if (((e->dw3 >> 16) & 1u) != q->phase) {
            break;
        }
        const uint32_t dw3 = e->dw3;
        q->done_cid = static_cast<uint16_t>(dw3 & 0xFFFFu);
        q->done_status = (((dw3 >> 25) & 0x7u) << 8) | ((dw3 >> 17) & 0xFFu);
        q->done_dw0 = e->result;
        q->done_dw2 = e->dw2;
        q->done_dw3 = dw3;
        __atomic_thread_fence(__ATOMIC_RELEASE);

        q->head = (q->head + 1) % c->qdepth;
        if (q->head == 0) {
            q->phase ^= 1u;
        }
        doorbell(c, q->qid, true, q->head);
        __atomic_fetch_add(&q->done_seq, 1u, __ATOMIC_ACQ_REL);
        any = true;
    }
    if (any) {
        wenkernel::irq::irqwait_signal(&q->wait);
    }
    return any;
}

/* MSI-X：vectors[0] -> Admin CQ，vectors[i+1] -> IO 队列 i；
 * MSI 单向量：一次唤醒并排空所有队列。 */
bool nvme_msi_handler(unsigned vector, void* ctx) {
    NvmeCtrl* c = static_cast<NvmeCtrl*>(ctx);
    if (c == nullptr || c->regs == nullptr) {
        return false;
    }
    bool handled = false;
    if (c->irq.mode == arch::PciIrqMode::MsiX) {
        for (unsigned i = 0; i < c->irq.count; i++) {
            if (c->irq.vectors[i] != static_cast<int>(vector)) {
                continue;
            }
            if (i == 0) {
                if (cq_poll(&c->admin)) {
                    handled = true;
                }
            } else if (i - 1 < c->io_queue_count) {
                if (cq_poll(&c->io[i - 1])) {
                    handled = true;
                }
            }
        }
    } else {
        if (cq_poll(&c->admin)) {
            handled = true;
        }
        for (unsigned i = 0; i < c->io_queue_count; i++) {
            if (cq_poll(&c->io[i])) {
                handled = true;
            }
        }
    }
    return handled;
}

/* 提交一条命令并等待完成。CID 由队列单调分配；中断模式下 ISR 消费 CQE
 * 并信号 wait，提交侧醒来核对 CID（迟到的旧完成会被跳过）。轮询模式
 * （irq_ready=false）由本函数自己排空 CQ。 */
bool submit_wait(NvmeQueue* q, const NvmeCmd& cmd, bool quiet) {
    NvmeCtrl* c = q->ctrl;
    if (c == nullptr || !q->ready) {
        return false;
    }
    const uint16_t cid = q->next_cid++;

    NvmeCmd out = cmd;
    out.cdw0 = (cmd.cdw0 & 0x0000FFFFu) | (static_cast<uint32_t>(cid) << 16);

    NvmeCmd* sq = sq_ptr(c, q->qid);
    memcpy(&sq[q->tail], &out, sizeof(NvmeCmd));
    barrier();
    q->tail = (q->tail + 1) % c->qdepth;
    doorbell(c, q->qid, false, q->tail);

    const uint64_t frequency = wenkernel::time::timer_frequency();
    const uint64_t timeout =
        (frequency == 0 ? 1000000ull : frequency) * kCommandTimeoutSeconds;
    unsigned spins = 0;

    for (;;) {
        const unsigned seq = __atomic_load_n(&q->done_seq, __ATOMIC_ACQUIRE);
        if (seq != q->consumed_seq) {
            q->consumed_seq = seq;
            const uint16_t done_cid = q->done_cid;
            const uint32_t status = q->done_status;
            if (done_cid == cid) {
                q->result_dw0 = q->done_dw0;
                q->result_dw2 = q->done_dw2;
                q->result_dw3 = q->done_dw3;
                if (status != 0) {
                    if (!quiet) {
                        serial_write_str(q->qid == 0
                                             ? "[nvme] admin cmd failed sc=0x"
                                             : "[nvme] io cmd failed sc=0x");
                        serial_write_hex(status);
                        serial_puts_line("");
                    }
                    return false;
                }
                return true;
            }
            continue; /* 更早命令的迟到完成，继续等自己的 */
        }

        if (!c->irq_ready) {
            if (cq_poll(q)) {
                continue;
            }
            if (++spins >= kCommandTimeoutSpins) {
                break;
            }
            __asm__ volatile("pause");
            continue;
        }
        if (!wenkernel::irq::irqwait_wait(&q->wait, timeout)) {
            /* 中断可能丢失（真机共享向量/固件异常）时最后兜底排空一次 CQ；
             * 若确有本次完成，回到循环顶部按 CID 取走。 */
            (void)cq_poll(q);
            if (__atomic_load_n(&q->done_seq, __ATOMIC_ACQUIRE) !=
                q->consumed_seq) {
                continue;
            }
            break;
        }
    }

    if (!quiet) {
        serial_puts_line(q->qid == 0 ? "[nvme] admin command timeout"
                                     : "[nvme] io command timeout");
    }
    return false;
}

bool admin_cmd(NvmeCtrl* c, const NvmeCmd& cmd, bool quiet = false) {
    return submit_wait(&c->admin, cmd, quiet);
}

bool io_cmd(NvmeQueue* q, const NvmeCmd& cmd) {
    return submit_wait(q, cmd, false);
}

/* NVM 读/写：数据落在队列私有的 4KB 页对齐 bounce（单 PRP），
 * nlb 为原生 LBA 数。 */
bool io_rw(NvmeQueue* q, uint32_t nsid, bool write, uint64_t slba,
           unsigned nlb, uint64_t data_phys) {
    NvmeCmd cmd{};
    cmd.cdw0 = write ? kIoWrite : kIoRead;
    cmd.nsid = nsid;
    cmd.prp1 = data_phys;
    cmd.prp2 = 0; /* ≤ 4KB 且页对齐，无需第二项 */
    cmd.cdw10 = static_cast<uint32_t>(slba & 0xFFFFFFFFu);
    cmd.cdw11 = static_cast<uint32_t>(slba >> 32);
    cmd.cdw12 = (nlb - 1) & 0xFFFFu;
    /* CID 在 submit_wait 内填入 CDW0 位 31:16。 */
    return io_cmd(q, cmd);
}

/* 读一个原生 LBA 到队列读 bounce，返回其起始指针。 */
const unsigned char* read_native_lba(NvmeQueue* q, uint32_t nsid,
                                     uint64_t native_lba) {
    if (!io_rw(q, nsid, false, native_lba, 1,
               q->ctrl->dma.phys + q->read_off)) {
        return nullptr;
    }
    barrier();
    return bounce_read(q);
}

/* 写一个原生 LBA（<4KB 时先读回整块保住同块内其他扇区）。
 * off 是数据在原生块内的字节偏移；只有整块写（bytes==4096）时恒为 0。 */
bool write_native_lba(NvmeQueue* q, uint32_t nsid, uint64_t native_lba,
                      const void* in, unsigned bytes, unsigned off) {
    if (off + bytes > 4096) {
        return false;
    }
    unsigned char* dst = bounce_write(q);
    if (bytes < 4096) {
        const unsigned char* src = read_native_lba(q, nsid, native_lba);
        if (src == nullptr) {
            return false;
        }
        memcpy(dst, src, 4096);
    } else {
        memset(dst, 0, 4096);
    }
    memcpy(dst + off, in, bytes);
    barrier();
    return io_rw(q, nsid, true, native_lba, 1,
                 q->ctrl->dma.phys + q->write_off);
}

/* Identify：数据写到 ident 缓冲，返回数据起始指针或 nullptr。 */
const unsigned char* identify(NvmeCtrl* c, uint32_t cns, uint32_t nsid,
                              bool quiet = false) {
    NvmeCmd cmd{};
    cmd.cdw0 = kAdmIdentify;
    cmd.nsid = (cns == kCnsNamespace) ? nsid : 0;
    const unsigned off =
        (cns == kCnsNamespace) ? kIdentNsOff : kIdentCtrlOff;
    cmd.prp1 = c->dma.phys + off;
    cmd.prp2 = 0;
    cmd.cdw10 = cns;
    if (!admin_cmd(c, cmd, quiet)) {
        return nullptr;
    }
    barrier();
    return static_cast<const unsigned char*>(c->dma.virt) + off;
}

/* 关闭控制器并等待 CSTS.RDY 清零；已关闭时直接返回 true。 */
bool controller_disable(NvmeCtrl* c) {
    /* 先摘下 ready：ISR 若仍在途会跳过 ring 访问，避免与下面的重编程相撞。 */
    c->admin.ready = false;
    for (unsigned i = 0; i < kMaxIoQueues; i++) {
        c->io[i].ready = false;
    }
    if ((reg_read32(c, kRegCc) & kCcEn) == 0 &&
        (reg_read32(c, kRegCsts) & kCstsRdy) == 0) {
        return true;
    }
    reg_write32(c, kRegCc, 0);
    for (unsigned i = 0; i < kReadyWaitSpins; i++) {
        if ((reg_read32(c, kRegCsts) & kCstsRdy) == 0) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

/* 复位一条队列的 host 侧 ring 状态。 */
void reset_queue(NvmeQueue* q, NvmeCtrl* c, unsigned qid, unsigned read_off,
                 unsigned write_off) {
    q->ctrl = c;
    q->qid = qid;
    q->read_off = read_off;
    q->write_off = write_off;
    q->tail = 0;
    q->head = 0;
    q->phase = 1; /* 首轮完成 phase=1，完成队列由 dma_alloc 清零 */
    q->next_cid = 0;
    q->done_seq = 0;
    q->done_cid = 0;
    q->done_status = 0;
    q->done_dw0 = 0;
    q->done_dw2 = 0;
    q->done_dw3 = 0;
    q->consumed_seq = 0;
    q->result_dw0 = 0;
    q->result_dw2 = 0;
    q->result_dw3 = 0;
    q->ready = false;
    wenkernel::irq::irqwait_init(&q->wait);
}

/* 编程 Admin 队列 → 启用控制器 → 建 IO 队列（probe 与 reset 共用）。 */
bool controller_enable(NvmeCtrl* c) {
    const unsigned io_queues = c->io_queue_count;

    reset_queue(&c->admin, c, 0, 0, 0);
    for (unsigned i = 0; i < kMaxIoQueues; i++) {
        reset_queue(&c->io[i], c, i + 1, io_read_off(i), io_write_off(i));
    }

    /* 重编程（reset）后旧 CQE 仍可能留在内存里且 phase 位恰好等于新的期望值，
     * 会被误当作新完成消费；统一清零所有 CQ 环。 */
    memset(static_cast<unsigned char*>(c->dma.virt) + kAcqOff, 0, kQueueBytes);
    for (unsigned i = 0; i < kMaxIoQueues; i++) {
        memset(static_cast<unsigned char*>(c->dma.virt) + io_cq_off(i), 0,
               kQueueBytes);
    }

    /* AQA/ASQ/ACQ 只允许在 CC.EN=0 时写。队列基址 4KB 对齐满足 MPS=0 的
     * 页对齐与 SQ/CQ 64B 对齐要求。 */
    reg_write32(c, kRegAqa, ((c->qdepth - 1) << 16) | (c->qdepth - 1));
    *reinterpret_cast<volatile uint64_t*>(c->regs + kRegAsq) =
        c->dma.phys + kAsqOff;
    *reinterpret_cast<volatile uint64_t*>(c->regs + kRegAcq) =
        c->dma.phys + kAcqOff;
    barrier();

    /* IOSQES=6（64B 条目）、IOCQES=4（16B 条目）；真机会校验这两个字段。 */
    reg_write32(c, kRegCc,
                kCcEn | (6u << 16) | (4u << 20)); /* MPS=0（4KB）、CSS=0（NVM 命令集） */
    for (unsigned i = 0; i < kReadyWaitSpins; i++) {
        if ((reg_read32(c, kRegCsts) & kCstsRdy) != 0) {
            break;
        }
        __asm__ volatile("pause");
    }
    if ((reg_read32(c, kRegCsts) & kCstsRdy) == 0) {
        serial_puts_line("[nvme] controller did not become ready");
        return false;
    }
    c->admin.ready = true;

    /* 逐队列建 CQ + SQ（PC=1，物理连续）。中断就绪时置 IEN 并选 IV：
     * MSI-X 的 IO 队列 i 用 vectors[i+1]，MSI 单向量统一用 0。 */
    for (unsigned i = 0; i < io_queues; i++) {
        NvmeQueue* q = &c->io[i];
        const unsigned qid = q->qid;

        NvmeCmd cq_cmd{};
        cq_cmd.cdw0 = kAdmCreateIoCq;
        cq_cmd.prp1 = c->dma.phys + io_cq_off(i);
        cq_cmd.cdw10 = qid | ((c->qdepth - 1) << 16);
        const unsigned iv =
            (c->irq_ready && c->irq.mode == arch::PciIrqMode::MsiX) ? i + 1 : 0;
        cq_cmd.cdw11 = 1u | ((c->irq_ready ? 1u : 0u) << 1) | (iv << 16);
        if (!admin_cmd(c, cq_cmd)) {
            return false;
        }

        NvmeCmd sq_cmd{};
        sq_cmd.cdw0 = kAdmCreateIoSq;
        sq_cmd.prp1 = c->dma.phys + io_sq_off(i);
        sq_cmd.cdw10 = qid | ((c->qdepth - 1) << 16);
        sq_cmd.cdw11 = 1u | (qid << 16); /* PC=1，CQID=qid */
        if (!admin_cmd(c, sq_cmd)) {
            return false;
        }
        q->ready = true;
    }
    return true;
}

bool match(const device::Device& device);

/* 块层回调（定义见文件后部，先声明供 probe 引用）。 */
long blk_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write);

bool match(const device::Device& device) {
    return device.class_code == 0x01 && device.subclass == 0x08 &&
           device.prog_if == 0x02; /* NVMe 控制器 */
}

/* 从 2 的幂向下取。 */
unsigned round_pow2(unsigned v) {
    unsigned r = 1;
    while (r * 2 <= v) {
        r *= 2;
    }
    return r;
}

uint32_t load_u32(const unsigned char* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t load_u64(const unsigned char* p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++) {
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    }
    return v;
}

/* 打印 Identify 字符串字段（定长、空格补齐、可能无 NUL）。 */
void write_padded(const unsigned char* p, unsigned len) {
    unsigned end = len;
    while (end > 0 && (p[end - 1] == ' ' || p[end - 1] == 0)) {
        end--;
    }
    for (unsigned i = 0; i < end; i++) {
        const char ch = static_cast<char>(p[i]);
        serial_putchar((ch >= 0x20 && ch <= 0x7E) ? ch : '.');
    }
}

/* "nvme0n<nsid>"（nsid ≤ 10 位十进制，缓冲 ≥ 17）。 */
void namespace_name(char* out, unsigned out_len, uint32_t nsid) {
    const char* prefix = "nvme0n";
    unsigned pos = 0;
    while (prefix[pos] != '\0' && pos + 1 < out_len) {
        out[pos] = prefix[pos];
        pos++;
    }
    char digits[10];
    unsigned n = 0;
    do {
        digits[n++] = static_cast<char>('0' + (nsid % 10u));
        nsid /= 10u;
    } while (nsid != 0 && n < sizeof(digits));
    while (n > 0 && pos + 1 < out_len) {
        out[pos++] = digits[--n];
    }
    out[pos] = '\0';
}

/* 轮转选择 IO 队列（blk 层按设备串行化，轮转让所有队列/向量都被用到）。 */
NvmeQueue* pick_io_queue(NvmeCtrl* c) {
    if (c->io_queue_count == 0) {
        return nullptr;
    }
    const unsigned index =
        __atomic_fetch_add(&c->next_io_queue, 1u, __ATOMIC_RELAXED) %
        c->io_queue_count;
    return &c->io[index];
}

bool probe(device::Device& device) {
    if (g_ctrl.in_use) {
        serial_puts_line("[nvme] only the first controller is supported; extra device ignored");
        return false;
    }
    NvmeCtrl* c = &g_ctrl;
    *c = NvmeCtrl{};
    for (unsigned i = 0; i < kMaxNamespaces; i++) {
        g_ns[i] = NvmeNamespace{};
    }
    unsigned registered = 0;

    const arch::PciAddress pci_addr{device.bus_number, device.device_number,
                                    device.function_number};
    if (!arch::pci_enable_device(pci_addr, false, true, true)) {
        serial_puts_line("[nvme] pci_enable_device failed");
        return false;
    }

    uint64_t bar_phys = 0;
    uint64_t bar_size = 0;
    for (unsigned i = 0; i < device.bar_count; i++) {
        const auto& bar = device.bars[i];
        if (!bar.is_io && bar.address != 0 && bar.size >= 0x2000) {
            bar_phys = bar.address;
            bar_size = bar.size;
            break;
        }
    }
    if (bar_phys == 0) {
        serial_puts_line("[nvme] no MMIO BAR");
        return false;
    }

    const uint64_t virt = arch::mmio_map(bar_phys, bar_size);
    if (virt == 0) {
        serial_puts_line("[nvme] mmio_map failed");
        return false;
    }
    c->regs = reinterpret_cast<volatile unsigned char*>(virt);

    if (!wenkernel::mm::dma_alloc(kDmaBytes, &c->dma)) {
        serial_puts_line("[nvme] dma_alloc failed");
        c->regs = nullptr;
        return false;
    }

    /* CAP：MQES（位 15:0，0 基）、DSTRD（位 35:32）、MPSMIN（位 51:48）。 */
    const uint64_t cap = reg_read64(c, kRegCap);
    const unsigned mqes = static_cast<unsigned>(cap & 0xFFFFu);
    const unsigned mpsmin = static_cast<unsigned>((cap >> 48) & 0xFu);
    c->db_stride = 4u << static_cast<unsigned>((cap >> 32) & 0xFu);
    c->qdepth = round_pow2(mqes + 1 < kMaxQDepth ? mqes + 1 : kMaxQDepth);
    if (c->qdepth < 2) {
        serial_puts_line("[nvme] MQES too small");
        goto fail_dma;
    }
    /* 队列间距 0x1000、PRP 单页，都按 4KB 对齐写死。MPSMIN > 0 的控制器要求更大的
     * 对齐单位，直接拒绝并打日志，好过静默用错地址。 */
    if (mpsmin != 0) {
        serial_write_str("[nvme] CAP.MPSMIN=");
        serial_write_dec(mpsmin);
        serial_puts_line(" needs >4KB alignment; unsupported");
        goto fail_dma;
    }

    /* M11.11：在 CC.EN=1 之前编程 MSI-X（Admin + 每 IO 队列一个向量），
     * 不足时降级到单向量 MSI，再失败则轮询。NVMe 不走 INTx 降级：没有可读的
     * MSI 状态寄存器，电平共享线上会误吞别人的中断。 */
    c->pci_addr = pci_addr;
    c->io_queue_count = kMaxIoQueues;
    {
        const arch::PciDeviceInfo* info = nullptr;
        const unsigned count = arch::pci_device_info_count();
        for (unsigned i = 0; i < count; i++) {
            const arch::PciDeviceInfo* it = arch::pci_device_info(i);
            if (it != nullptr && it->address.bus == pci_addr.bus &&
                it->address.device == pci_addr.device &&
                it->address.function == pci_addr.function) {
                info = it;
                break;
            }
        }
        int rc = -1;
        if (info != nullptr) {
            rc = arch::pci_msix_enable(pci_addr, info, kMaxIoQueues + 1,
                                       nvme_msi_handler, c, "nvme", &c->irq);
        }
        if (rc < 2) {
            /* 向量不足（或根本没有 MSI-X）：释放半启用状态，降级到单向量 MSI。 */
            arch::pci_irq_disable(pci_addr, &c->irq);
            rc = arch::pci_msi_enable(pci_addr, nvme_msi_handler, c, "nvme",
                                      &c->irq);
        }
        c->irq_ready = rc > 0;
        if (c->irq_ready && c->irq.mode == arch::PciIrqMode::MsiX) {
            const unsigned vectors = static_cast<unsigned>(rc);
            const unsigned queue_cap = vectors > 1 ? vectors - 1 : 1;
            if (c->io_queue_count > queue_cap) {
                c->io_queue_count = queue_cap;
            }
            serial_write_str("[nvme] irq=msi-x vectors=");
            serial_write_dec(vectors);
            serial_write_str("\r\n");
        } else if (c->irq_ready) {
            serial_puts_line("[nvme] irq=msi (single vector)");
        } else {
            serial_puts_line("[nvme] irq=msi-x unavailable; polling fallback");
        }
    }

    /* 固件或上一次引导可能已把控制器置为 ready，必须先关掉再编程，
     * 否则新队列基址会被忽略。 */
    if (!controller_disable(c)) {
        serial_puts_line("[nvme] controller reset timeout (CSTS.RDY stuck)");
        goto fail_dma;
    }
    if (!controller_enable(c)) {
        goto fail_dma;
    }
    serial_write_str("[nvme] io queues=");
    serial_write_dec(c->io_queue_count);
    serial_write_str(" depth=");
    serial_write_dec(c->qdepth);
    serial_puts_line("");

    /* Identify Controller：MDTS（字节 77）以 CAP.MPSMIN 页为单位，0 = 无限制。
     * 本驱动单次 IO 恒为一页，任何 MDTS 都够；同时打印型号/序列号便于排障。 */
    {
        const unsigned char* idc = identify(c, kCnsController, 0);
        if (idc == nullptr) {
            goto fail_dma;
        }
        serial_write_str("[nvme] ");
        write_padded(idc + 24, 40); /* MN：型号 */
        serial_write_str(" sn=");
        write_padded(idc + 4, 20); /* SN：序列号 */
        serial_write_str(" fw=");
        write_padded(idc + 64, 8); /* FR：固件版本 */
        serial_write_str(" mdts=");
        serial_write_dec(idc[77]);
        serial_puts_line("");
    }

    /* M11.11：Identify CNS=2 主动枚举，而不是盲探 NSID 1..N。
     * 列表没有“数量”头：第 1 个 dword 就是首个 NSID，0 表示列表结束
     * （最多 1024 项）。先把候选 NSID 拷出（identify 会复用同一块缓冲），
     * 再逐个 Identify。 */
    {
        uint32_t nsids[kMaxNamespaces];
        unsigned nsid_count = 0;
        bool have_list = false;
        const unsigned char* idl = identify(c, kCnsActiveNsList, 0, true);
        if (idl != nullptr) {
            have_list = true;
            for (unsigned i = 0; i < kQueueBytes / sizeof(uint32_t) &&
                                 nsid_count < kMaxNamespaces;
                 i++) {
                const uint32_t nsid = load_u32(idl + 4 * i);
                if (nsid == 0) {
                    break;
                }
                nsids[nsid_count++] = nsid;
            }
        }
        if (nsid_count == 0) {
            if (have_list) {
                serial_puts_line(
                    "[nvme] active namespace list empty; probing 1..8");
            }
            /* 控制器不支持 CNS=2 或列表为空：退回顺序探测（不存在则静默失败）。 */
            for (unsigned nsid = 1; nsid <= kMaxNamespaces; nsid++) {
                nsids[nsid_count++] = nsid;
            }
        }

        for (unsigned idx = 0; idx < nsid_count; idx++) {
            const uint32_t nsid = nsids[idx];
            if (nsid == 0) {
                continue;
            }
            const unsigned char* idn =
                identify(c, kCnsNamespace, nsid, !have_list);
            if (idn == nullptr) {
                if (have_list) {
                    continue; /* 列表里的 ID 暂时不可用，跳过后面的 */
                }
                break; /* 顺序探测：后续 NSID 更不会存在 */
            }
            const uint64_t nsze = load_u64(idn);
            if (nsze == 0) {
                continue;
            }

            /* FLBAS（字节 26）低 4 位 = 当前 LBA format 索引；
             * LBAF[] 自字节 128、每项 4B，LBADS 在 +2。 */
            const unsigned flbas = idn[26] & 0x0F;
            const unsigned lbads = idn[128 + flbas * 4 + 2];
            const unsigned lbs = (lbads >= 9 && lbads <= 16) ? (1u << lbads) : 0;

            NvmeNamespace* ns = &g_ns[idx];
            *ns = NvmeNamespace{};
            ns->ctrl = c;
            ns->nsid = nsid;

            if (lbs == 512) {
                ns->lbs = 512;
                ns->nsec512 = nsze;
            } else if (lbs == 4096) {
                /* 真机常见：4096 原生 LBA，驱动内拆分。 */
                if (nsze > (~0ull >> 3)) {
                    serial_puts_line("[nvme] namespace too large; skipped");
                    continue;
                }
                ns->lbs = 4096;
                ns->nsec512 = nsze * 8;
                serial_puts_line("[nvme] namespace uses 4096B LBA; driver splits to 512B");
            } else {
                serial_write_str("[nvme] namespace ");
                serial_write_dec(nsid);
                serial_write_str(" unsupported LBADS=");
                serial_write_dec(lbads);
                serial_puts_line("; skipped");
                continue;
            }

            char name[20];
            namespace_name(name, sizeof(name), nsid);
            ns->blk_index = blk::blk_register(name, ns->nsec512,
                                              blk::kSectorSize, blk_io, ns);
            if (ns->blk_index < 0) {
                serial_puts_line("[nvme] blk_register failed (block table full?)");
                continue;
            }
            ns->in_use = true;
            registered++;

            serial_write_str("[nvme] ");
            serial_write_str(name);
            serial_write_str(" nsze=");
            serial_write_dec(nsze);
            serial_write_str(" LBAs (");
            serial_write_dec(nsze * lbs / 1048576);
            serial_write_str(lbs == 512 ? " MiB, 512B LBA)\r\n"
                                        : " MiB, 4096B LBA)\r\n");
        }
    }

    if (registered == 0) {
        serial_puts_line("[nvme] controller ready but no usable namespace");
        goto fail_dma;
    }

    c->in_use = true;
    device.driver_data = c;
    return true;

fail_dma:
    /* 先把控制器停下，避免释放 DMA 后仍有命令在途写内存。 */
    (void)controller_disable(c);
    if (c->irq_ready || c->irq.mode != arch::PciIrqMode::None) {
        arch::pci_irq_disable(pci_addr, &c->irq);
        c->irq_ready = false;
    }
    wenkernel::mm::dma_free(&c->dma);
    c->regs = nullptr;
    return false;
}

void remove(device::Device& device) {
    NvmeCtrl* c = static_cast<NvmeCtrl*>(device.driver_data);
    if (c == nullptr) {
        return;
    }
    for (unsigned i = 0; i < kMaxNamespaces; i++) {
        if (g_ns[i].in_use && g_ns[i].blk_index >= 0) {
            blk::blk_unregister(static_cast<unsigned>(g_ns[i].blk_index));
            g_ns[i].blk_index = -1;
            g_ns[i].in_use = false;
        }
    }
    /* 先屏蔽/释放向量并停控制器，再摘 DMA。 */
    (void)controller_disable(c);
    if (c->irq_ready || c->irq.mode != arch::PciIrqMode::None) {
        arch::pci_irq_disable(c->pci_addr, &c->irq);
        c->irq_ready = false;
    }
    if (c->dma.valid) {
        wenkernel::mm::dma_free(&c->dma);
    }
    c->regs = nullptr;
    c->in_use = false;
    device.driver_data = nullptr;
}

/* Guardian reset 回调：停控制器 → 重新编程 Admin/IO 队列 → 验证 Admin 路径。 */
bool reset(device::Device& device) {
    NvmeCtrl* c = static_cast<NvmeCtrl*>(device.driver_data);
    if (c == nullptr || !c->in_use || !c->dma.valid) {
        return false;
    }
    if (!controller_disable(c)) {
        serial_puts_line("[nvme] reset: controller disable timeout");
        return false;
    }
    if (!controller_enable(c)) {
        serial_puts_line("[nvme] reset: re-init failed");
        return false;
    }
    if (identify(c, kCnsController, 0, true) == nullptr) {
        serial_puts_line("[nvme] reset: identify failed");
        return false;
    }
    serial_puts_line("[nvme] reset ok");
    return true;
}

/* 块层回调：lba 为 512B 扇区号。512 直接模式走单命令；4096 走逐块 RMW。
 * 每次请求轮转选一条 IO 队列，数据落在该队列私有的 bounce 上。 */
long blk_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write) {
    NvmeNamespace* ns = static_cast<NvmeNamespace*>(ctx);
    if (ns == nullptr || !ns->in_use || ns->ctrl == nullptr || sectors == 0) {
        return -WENKERNEL_EINVAL;
    }
    if (lba + sectors > ns->nsec512) {
        return -WENKERNEL_EIO;
    }
    const unsigned bytes = sectors * blk::kSectorSize;
    if (bytes > blk::kMaxIoBytes) {
        return -WENKERNEL_EINVAL;
    }

    NvmeCtrl* c = ns->ctrl;
    IoSerialize serialize(&c->io_serialize);
    NvmeQueue* q = pick_io_queue(c);
    if (q == nullptr || !q->ready) {
        return -WENKERNEL_EIO;
    }

    if (ns->lbs == 512) {
        if (write) {
            memcpy(bounce_write(q), buf, bytes);
            if (!io_rw(q, ns->nsid, true, lba, sectors,
                       c->dma.phys + q->write_off)) {
                return -WENKERNEL_EIO;
            }
        } else {
            if (!io_rw(q, ns->nsid, false, lba, sectors,
                       c->dma.phys + q->read_off)) {
                return -WENKERNEL_EIO;
            }
            barrier();
            memcpy(buf, bounce_read(q), bytes);
        }
        return 0;
    }

    /* 4096 原生 LBA：把 512B 区间映射到覆盖的原生块，逐块搬运。 */
    constexpr unsigned kLbasPerNative = 8;
    uint64_t native = lba / kLbasPerNative;
    unsigned off = static_cast<unsigned>((lba % kLbasPerNative) * blk::kSectorSize);
    unsigned done = 0;
    while (done < bytes) {
        const unsigned chunk = (bytes - done) < (4096 - off) ? (bytes - done)
                                                             : (4096 - off);
        if (write) {
            if (!write_native_lba(q, ns->nsid, native,
                                  static_cast<const unsigned char*>(buf) + done,
                                  chunk, off)) {
                return -WENKERNEL_EIO;
            }
        } else {
            const unsigned char* src = read_native_lba(q, ns->nsid, native);
            if (src == nullptr) {
                return -WENKERNEL_EIO;
            }
            memcpy(static_cast<unsigned char*>(buf) + done, src + off, chunk);
        }
        done += chunk;
        native++;
        off = 0;
    }
    return 0;
}

/* absent_ok=true：空控制器（无 namespace）是正常情况，probe 返回 false
 * 只记 SKIP；真正的初始化失败已在 probe 内逐条打印。 */
const device::Driver kDriver{"nvme", match, probe, remove, nullptr, nullptr,
                             reset, nullptr, true};

} // namespace

void register_driver() {
    (void)device::driver_register(&kDriver);
}

unsigned device_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxNamespaces; i++) {
        if (g_ns[i].in_use) {
            count++;
        }
    }
    return count;
}

#if WENKERNEL_SELFTEST
int selftest() {
    int result = -1;
    NvmeNamespace* first = nullptr;
    for (unsigned i = 0; i < kMaxNamespaces; i++) {
        if (g_ns[i].in_use && g_ns[i].blk_index >= 0) {
            first = &g_ns[i];
            break;
        }
    }
    if (first == nullptr) {
        return -1;
    }

    /* M11.11：每个 IO 队列各发一条只读命令（原生 LBA 0），验证
     * SQ/CQ/门铃/向量配对；只读，对真实盘无损。 */
    bool queue_ok = true;
    for (unsigned i = 0; i < g_ctrl.io_queue_count; i++) {
        NvmeQueue* q = &g_ctrl.io[i];
        if (!q->ready) {
            queue_ok = false;
            continue;
        }
        if (!io_rw(q, first->nsid, false, 0, 1,
                   g_ctrl.dma.phys + q->read_off)) {
            serial_write_str("[nvme] queue ");
            serial_write_dec(i);
            serial_puts_line(" selftest read failed");
            queue_ok = false;
        }
    }
    if (!queue_ok) {
        return 0;
    }
    serial_write_str("[nvme] io queues verified=");
    serial_write_dec(g_ctrl.io_queue_count);
    serial_puts_line("");

    for (unsigned i = 0; i < kMaxNamespaces; i++) {
        const NvmeNamespace* ns = &g_ns[i];
        if (!ns->in_use || ns->blk_index < 0) {
            continue;
        }
        /* 无损写读校验（blk 层共享实现：读原内容 → 写 pattern → 比对 →
         * 写回原内容 → 比对），对真机盘开启也安全，不毁 GPT 备份头。
         * 逐个 namespace 校验，任一 FAIL 即整体 FAIL。 */
        const int rc = blk::blk_selftest_rw(static_cast<unsigned>(ns->blk_index));
        if (rc == 0) {
            return 0;
        }
        if (rc > 0) {
            result = 1;
        }
    }
    return result;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::nvme
