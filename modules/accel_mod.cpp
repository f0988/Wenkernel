/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * 内核网络加速器模块化实现（M9.13，由 net/accel.cpp 迁移）。
 *
 * 本文件按模块约束编译（ET_REL、-mcmodel=large），主体与原实现一致；
 * 对核心 net/link 层符号的引用经 kallsyms 解析，统一走 extern "C" 桥
 * （实现见 kernel/init/modexport.cpp）：下方 namespace shim 把主体对
 * wenkernel::net::if_at / receive_staged / rx_handler 三件套的调用重定向
 * 到 wenkernel_mod_* 桥。memcpy/memset 为 C 符号直接调用。
 * 核心侧调用经 net/accel.cpp 的 trampoline 与 wenkernel_accel_modops_install
 * 安装的 ops 表进入本模块。
 */

#include "net/accel.h"
#include "net/accel_mod.h"
#include "modules/wenkernel_module.h"

#include "config/build.h"
#include "kernel/lib/memory.h"
#include "net/link.h"

/* ---------- 核心符号桥（kallsyms 按名解析） ---------- */

extern "C" {
void* wenkernel_mod_if_at(unsigned index);
void wenkernel_mod_receive_staged(unsigned index, const void* frame,
                                  unsigned length);
void* wenkernel_mod_rx_handler(void);
void* wenkernel_mod_rx_handler_ctx(void);
void wenkernel_mod_set_rx_handler(void* handler, void* ctx);
int wenkernel_mod_if_find(const char* name);
}

/* namespace shim：把主体对 link 层的调用重定向到桥。
 * 签名与 net/link.h 的声明一致。 */
namespace wenkernel::net {
NetInterface* if_at(unsigned index) {
    return static_cast<NetInterface*>(wenkernel_mod_if_at(index));
}
void receive_staged(unsigned index, const void* frame, unsigned length) {
    wenkernel_mod_receive_staged(index, frame, length);
}
RxHandler rx_handler() {
    return reinterpret_cast<RxHandler>(wenkernel_mod_rx_handler());
}
void* rx_handler_ctx() {
    return wenkernel_mod_rx_handler_ctx();
}
void set_rx_handler(RxHandler handler, void* ctx) {
    wenkernel_mod_set_rx_handler(reinterpret_cast<void*>(handler), ctx);
}
int if_find(const char* name) {
    return wenkernel_mod_if_find(name);
}
} // namespace wenkernel::net

namespace wenkernel::net::accel {

namespace {

struct DmaSlot {
    const void* virt;
    uint64_t phys;
    unsigned size;
    bool used;
};

struct Queue {
    unsigned depth;
    unsigned cpu;
    QueueState state;
    uint64_t submitted;
    uint64_t dropped_full;
};

struct RxSlot {
    unsigned length;
    bool used;
    unsigned char data[kMaxFrameBytes];
};

struct RxRing {
    unsigned head;
    unsigned tail;
    unsigned count;
    RxSlot slots[kRxRingDepth];
};

struct Device {
    bool used;
    int ifindex;
    char name[12];
    uint32_t caps;
    const Ops* ops;
    void* ctx;
    unsigned queue_count;
    Queue queues[kMaxQueues];
    RxRing rx[kMaxQueues];
    unsigned rx_queue;
    unsigned rr_queue;

    bool dma_attached;
    void* dma_virt;
    uint64_t dma_phys;
    unsigned dma_size;
    DmaSlot dma[kMaxDmaSlots];

    Stats stats;
};

Device s_devices[kMaxDevices];
unsigned s_device_count = 0;
bool s_initialized = false;
#ifdef WENKERNEL_NO_NET_ACCEL
/* 构建开关 WENKERNEL_NO_ACCEL=1：加速器数据面整体旁路（A/B 排障用）。 */
bool s_enabled = false;
#else
bool s_enabled = true;
#endif

Device* find_device(unsigned ifindex) {
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (s_devices[i].used &&
            s_devices[i].ifindex == static_cast<int>(ifindex)) {
            return &s_devices[i];
        }
    }
    return nullptr;
}

const Device* find_device_const(unsigned ifindex) {
    return find_device(ifindex);
}

void copy_name(char* dst, unsigned dst_len, const char* src) {
    if (dst_len == 0) {
        return;
    }
    unsigned n = 0;
    if (src != nullptr) {
        while (n + 1 < dst_len && src[n] != '\0') {
            n++;
        }
        if (n > 0) {
            memcpy(dst, src, n);
        }
    }
    dst[n] = '\0';
}

unsigned ready_queues(const Device& dev) {
    unsigned count = 0;
    for (unsigned i = 0; i < dev.queue_count; i++) {
        if (dev.queues[i].state == QueueState::Ready) {
            count++;
        }
    }
    return count;
}

bool raw_transmit(unsigned ifindex, const void* frame, unsigned length) {
    NetInterface* iface = if_at(ifindex);
    if (iface == nullptr || !iface->link_up || iface->ops == nullptr ||
        iface->ops->transmit == nullptr) {
        return false;
    }
    return iface->ops->transmit(iface->ctx, frame, length);
}

bool submit(Device& dev, const TxFrame& frame) {
    const unsigned ready = ready_queues(dev);
    if (ready == 0 || dev.ops == nullptr || dev.ops->submit_tx == nullptr) {
        return false;
    }
    unsigned tried = 0;
    while (tried < dev.queue_count) {
        const unsigned q = dev.rr_queue % dev.queue_count;
        dev.rr_queue = (dev.rr_queue + 1) % dev.queue_count;
        Queue& queue = dev.queues[q];
        if (queue.state != QueueState::Ready) {
            continue;
        }
        tried++;
        if (dev.ops->submit_tx(dev.ctx, q, frame)) {
            queue.submitted++;
            dev.stats.tx_submitted++;
            return true;
        }
        queue.dropped_full++;
        dev.stats.tx_dropped_full++;
    }
    return false;
}

void drop_pending_rx(Device& dev) {
    NetInterface* iface =
        dev.ifindex >= 0 ? if_at(static_cast<unsigned>(dev.ifindex)) : nullptr;
    for (unsigned q = 0; q < dev.queue_count; q++) {
        RxRing& ring = dev.rx[q];
        for (unsigned i = 0; i < kRxRingDepth; i++) {
            if (ring.slots[i].used) {
                ring.slots[i].used = false;
                dev.stats.rx_dropped++;
                if (iface != nullptr) {
                    iface->stats.rx_dropped++;
                }
            }
        }
        ring.head = 0;
        ring.tail = 0;
        ring.count = 0;
    }
}

void drain_rx(Device& dev) {
    for (unsigned q = 0; q < dev.queue_count; q++) {
        RxRing& ring = dev.rx[q];
        bool delivered = false;
        while (ring.count > 0) {
            RxSlot& slot = ring.slots[ring.tail];
            ring.tail = (ring.tail + 1) % kRxRingDepth;
            ring.count--;
            if (slot.used) {
                slot.used = false;
                receive_staged(static_cast<unsigned>(dev.ifindex), slot.data,
                               slot.length);
                dev.stats.rx_frames++;
                delivered = true;
            }
        }
        if (delivered) {
            dev.stats.rx_batches++;
        }
    }
}

bool dma_range_valid(const Device& dev, uint64_t phys, unsigned length) {
    if (!dev.dma_attached || length == 0) {
        return false;
    }
    const uint64_t end = dev.dma_phys + dev.dma_size;
    return phys >= dev.dma_phys && phys + length >= phys && phys + length <= end;
}

void clear_device(Device& dev) {
    memset(&dev, 0, sizeof(dev));
    dev.ifindex = -1;
}

#if WENKERNEL_SELFTEST
struct FakeDriver {
    unsigned packet_count;
    unsigned reset_count;
    unsigned stop_count;
    unsigned full_left;
    unsigned last_queue;
    bool fail_reset;
    unsigned queue_hits[kMaxQueues];
};

bool fake_submit(void* ctx, unsigned queue, const TxFrame& frame) {
    FakeDriver* fake = static_cast<FakeDriver*>(ctx);
    if (fake == nullptr || frame.data == nullptr ||
        frame.length < kEthHeaderLen) {
        return false;
    }
    if (queue >= kMaxQueues) {
        return false;
    }
    if (fake->full_left > 0) {
        fake->full_left--;
        return false;
    }
    fake->packet_count++;
    fake->last_queue = queue;
    fake->queue_hits[queue]++;
    return true;
}

void fake_poll(void* ctx, unsigned queue) {
    (void)ctx;
    (void)queue;
}

bool fake_reset(void* ctx, unsigned queue) {
    (void)queue;
    FakeDriver* fake = static_cast<FakeDriver*>(ctx);
    if (fake == nullptr) {
        return false;
    }
    fake->reset_count++;
    return !fake->fail_reset;
}

void fake_stop(void* ctx, unsigned queue) {
    (void)queue;
    FakeDriver* fake = static_cast<FakeDriver*>(ctx);
    if (fake != nullptr) {
        fake->stop_count++;
    }
}

const Ops kFakeOps = {fake_submit, fake_poll, fake_reset, fake_stop};
#endif /* WENKERNEL_SELFTEST */

struct RxCapture {
    unsigned count;
    unsigned length;
    unsigned char data[kMaxFrameBytes];
};

void capture_frame(unsigned ifindex, const void* frame, unsigned length,
                   void* ctx) {
    (void)ifindex;
    RxCapture* capture = static_cast<RxCapture*>(ctx);
    if (capture == nullptr || length > sizeof(capture->data)) {
        return;
    }
    capture->count++;
    capture->length = length;
    memcpy(capture->data, frame, length);
}

} // namespace

void init() {
    if (s_initialized) {
        return;
    }
    for (unsigned i = 0; i < kMaxDevices; i++) {
        clear_device(s_devices[i]);
    }
    s_device_count = 0;
    s_initialized = true;
}

int register_device(unsigned ifindex, const DeviceConfig& config,
                    const Ops* ops, void* ctx) {
    init();
    if (ifindex >= kMaxInterfaces || ops == nullptr ||
        ops->submit_tx == nullptr || config.queue_count == 0 ||
        config.queue_count > kMaxQueues || config.queues == nullptr) {
        return -1;
    }
    if (find_device(ifindex) != nullptr) {
        return -1;
    }
    unsigned slot = kMaxDevices;
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (!s_devices[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxDevices) {
        return -1;
    }

    Device& dev = s_devices[slot];
    clear_device(dev);
    dev.used = true;
    dev.ifindex = static_cast<int>(ifindex);
    copy_name(dev.name, sizeof(dev.name), config.name);
    dev.caps = config.caps;
    dev.ops = ops;
    dev.ctx = ctx;
    dev.queue_count = config.queue_count;

    for (unsigned i = 0; i < config.queue_count; i++) {
        unsigned depth = config.queues[i].depth;
        if (depth == 0 || depth > kQueueDepthMax) {
            clear_device(dev);
            return -1;
        }
        dev.queues[i].depth = depth;
        dev.queues[i].cpu = config.queues[i].cpu;
        dev.queues[i].state = QueueState::Ready;
    }
    if (slot >= s_device_count) {
        s_device_count = slot + 1;
    }
    return static_cast<int>(slot);
}

void unregister_device(unsigned ifindex) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr) {
        return;
    }
    for (unsigned q = 0; q < dev->queue_count; q++) {
        if (dev->ops != nullptr && dev->ops->stop != nullptr) {
            dev->ops->stop(dev->ctx, q);
        }
        dev->queues[q].state = QueueState::Stopped;
    }
    drop_pending_rx(*dev);
    clear_device(*dev);
    while (s_device_count > 0 && !s_devices[s_device_count - 1].used) {
        s_device_count--;
    }
}

bool available(unsigned ifindex) {
    if (!s_enabled) {
        return false; /* 数据面总开关关闭：link 层回退驱动通用路径 */
    }
    const Device* dev = find_device_const(ifindex);
    return dev != nullptr && ready_queues(*dev) > 0;
}

void set_enabled(bool on) {
    s_enabled = on;
}

bool enabled() {
    return s_enabled;
}

unsigned queue_count(unsigned ifindex) {
    const Device* dev = find_device_const(ifindex);
    return dev != nullptr ? dev->queue_count : 0;
}

unsigned queue_cpu(unsigned ifindex, unsigned queue) {
    const Device* dev = find_device_const(ifindex);
    if (dev == nullptr || queue >= dev->queue_count) {
        return 0;
    }
    return dev->queues[queue].cpu;
}

QueueState queue_state(unsigned ifindex, unsigned queue) {
    const Device* dev = find_device_const(ifindex);
    if (dev == nullptr || queue >= dev->queue_count) {
        return QueueState::Disabled;
    }
    return dev->queues[queue].state;
}

bool transmit(unsigned ifindex, const void* frame, unsigned length) {
    Device* dev = find_device(ifindex);
    if (frame == nullptr || length < kEthHeaderLen || length > kEthMaxFrame) {
        return false;
    }
    if (dev == nullptr || ready_queues(*dev) == 0) {
        if (dev != nullptr) {
            dev->stats.tx_fallback++;
        }
        return raw_transmit(ifindex, frame, length);
    }
    TxFrame tx{frame, length, 0, false};
    return submit(*dev, tx);
}

unsigned transmit_batch(unsigned ifindex, const void* const* frames,
                        const unsigned* lengths, unsigned count) {
    if (frames == nullptr || lengths == nullptr) {
        return 0;
    }
    unsigned sent = 0;
    for (unsigned i = 0; i < count; i++) {
        if (transmit(ifindex, frames[i], lengths[i])) {
            sent++;
        }
    }
    return sent;
}

bool transmit_mapped(unsigned ifindex, uint64_t dma_phys, unsigned length) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr || !dma_range_valid(*dev, dma_phys, length)) {
        return false;
    }
    const DmaSlot* slot = nullptr;
    for (unsigned i = 0; i < kMaxDmaSlots; i++) {
        const DmaSlot& candidate = dev->dma[i];
        if (candidate.used && dma_phys >= candidate.phys &&
            dma_phys + length <= candidate.phys + candidate.size) {
            slot = &candidate;
            break;
        }
    }
    if (slot == nullptr) {
        return false;
    }
    const uint64_t offset = dma_phys - slot->phys;
    const unsigned char* virt =
        static_cast<const unsigned char*>(slot->virt) + offset;
    if (ready_queues(*dev) == 0) {
        dev->stats.tx_fallback++;
        return raw_transmit(ifindex, virt, length);
    }
    TxFrame tx{virt, length, dma_phys, true};
    return submit(*dev, tx);
}

void receive(unsigned ifindex, const void* frame, unsigned length) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr || dev->queue_count == 0 || frame == nullptr ||
        length < kEthHeaderLen || length > kEthMaxFrame) {
        receive_staged(ifindex, frame, length);
        return;
    }
    const unsigned q = dev->rx_queue % dev->queue_count;
    dev->rx_queue = (dev->rx_queue + 1) % dev->queue_count;
    RxRing& ring = dev->rx[q];
    if (ring.count >= kRxRingDepth) {
        dev->stats.rx_dropped++;
        NetInterface* iface = if_at(ifindex);
        if (iface != nullptr) {
            iface->stats.rx_dropped++;
        }
        return;
    }
    RxSlot& slot = ring.slots[ring.head];
    slot.length = length;
    slot.used = true;
    memcpy(slot.data, frame, length);
    ring.head = (ring.head + 1) % kRxRingDepth;
    ring.count++;
}

unsigned poll(unsigned ifindex) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr) {
        return 0;
    }
    for (unsigned q = 0; q < dev->queue_count; q++) {
        if (dev->queues[q].state == QueueState::Ready &&
            dev->ops != nullptr && dev->ops->poll_tx != nullptr) {
            dev->ops->poll_tx(dev->ctx, q);
        }
    }
    const uint64_t before = dev->stats.rx_frames;
    drain_rx(*dev);
    return static_cast<unsigned>(dev->stats.rx_frames - before);
}

bool reset(unsigned ifindex) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr) {
        return false;
    }
    bool ok = true;
    for (unsigned q = 0; q < dev->queue_count; q++) {
        bool queue_ok = true;
        if (dev->ops != nullptr && dev->ops->reset != nullptr) {
            queue_ok = dev->ops->reset(dev->ctx, q);
        } else if (dev->ops != nullptr && dev->ops->stop != nullptr) {
            dev->ops->stop(dev->ctx, q);
        }
        dev->queues[q].state = queue_ok ? QueueState::Ready : QueueState::Error;
        if (!queue_ok && dev->ops != nullptr && dev->ops->stop != nullptr) {
            dev->ops->stop(dev->ctx, q);
        }
        if (!queue_ok) {
            ok = false;
        }
    }
    drop_pending_rx(*dev);
    dev->stats.resets++;
    return ok;
}

const Stats* stats(unsigned ifindex) {
    static const Stats kEmpty = {};
    const Device* dev = find_device_const(ifindex);
    return dev != nullptr ? &dev->stats : &kEmpty;
}

int attach_dma_region(unsigned ifindex, void* virt, uint64_t phys,
                      unsigned size) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr || virt == nullptr || phys == 0 ||
        size < kMaxFrameBytes || size > kMaxDmaRegionBytes ||
        (reinterpret_cast<uintptr_t>(virt) % kDmaAlign) != 0 ||
        (phys % kDmaAlign) != 0 ||
        phys > (~static_cast<uint64_t>(0) - size) || dev->dma_attached) {
        return -1;
    }
    dev->dma_attached = true;
    dev->dma_virt = virt;
    dev->dma_phys = phys;
    dev->dma_size = size;
    memset(dev->dma, 0, sizeof(dev->dma));
    return 0;
}

bool detach_dma_region(unsigned ifindex) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr || !dev->dma_attached) {
        return false;
    }
    for (unsigned i = 0; i < kMaxDmaSlots; i++) {
        if (dev->dma[i].used) {
            return false;
        }
    }
    dev->dma_attached = false;
    dev->dma_virt = nullptr;
    dev->dma_phys = 0;
    dev->dma_size = 0;
    return true;
}

int dma_buffer_alloc(unsigned ifindex, unsigned size, void** virt,
                     uint64_t* phys) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr || !dev->dma_attached || virt == nullptr ||
        phys == nullptr || size == 0 || size > kMaxFrameBytes) {
        return -1;
    }
    /* 首次适配：从区域起点找一个不与任何在用槽位重叠的区间，
     * 允许复用已释放槽位而不让固定池在若干轮后耗尽。 */
    unsigned offset = 0;
    for (unsigned guard = 0; guard <= kMaxDmaSlots; guard++) {
        bool conflict = false;
        for (unsigned i = 0; i < kMaxDmaSlots; i++) {
            if (!dev->dma[i].used) {
                continue;
            }
            const unsigned start = static_cast<unsigned>(
                dev->dma[i].phys - dev->dma_phys);
            const unsigned end = start + dev->dma[i].size;
            if (offset < end && offset + size > start) {
                offset = (end + kDmaAlign - 1) & ~(kDmaAlign - 1);
                conflict = true;
                break;
            }
        }
        if (!conflict) {
            break;
        }
    }
    if (offset + size > dev->dma_size) {
        dev->stats.dma_alloc_fail++;
        return -1;
    }
    for (unsigned i = 0; i < kMaxDmaSlots; i++) {
        DmaSlot& slot = dev->dma[i];
        if (!slot.used) {
            slot.virt = static_cast<unsigned char*>(dev->dma_virt) + offset;
            slot.phys = dev->dma_phys + offset;
            slot.size = size;
            slot.used = true;
            *virt = const_cast<void*>(slot.virt);
            *phys = slot.phys;
            return 0;
        }
    }
    dev->stats.dma_alloc_fail++;
    return -1;
}

bool dma_buffer_free(unsigned ifindex, const void* virt) {
    Device* dev = find_device(ifindex);
    if (dev == nullptr || virt == nullptr) {
        return false;
    }
    for (unsigned i = 0; i < kMaxDmaSlots; i++) {
        DmaSlot& slot = dev->dma[i];
        if (slot.virt != virt) {
            continue;
        }
        if (!slot.used) {
            dev->stats.dma_double_free++;
            return false;
        }
        slot.used = false;
        return true;
    }
    dev->stats.dma_invalid_free++;
    return false;
}

unsigned dma_buffers_live(unsigned ifindex) {
    const Device* dev = find_device_const(ifindex);
    if (dev == nullptr) {
        return 0;
    }
    unsigned live = 0;
    for (unsigned i = 0; i < kMaxDmaSlots; i++) {
        if (dev->dma[i].used) {
            live++;
        }
    }
    return live;
}

#if WENKERNEL_SELFTEST
bool selftest() {
    init();
    const int loopback = if_find("lo");
    if (loopback < 0) {
        return false;
    }
    const unsigned index = static_cast<unsigned>(loopback);
    if (find_device(index) != nullptr) {
        unregister_device(index);
    }

    FakeDriver fake{};
    QueueConfig queues[2] = {{4, 0}, {4, 1}};
    DeviceConfig config{"test0", kCapTxZeroCopy | kCapMultiQueue | kCapDma,
                        queues, 2};
    if (register_device(index, config, &kFakeOps, &fake) < 0) {
        return false;
    }
    if (!available(index) || queue_count(index) != 2 ||
        queue_cpu(index, 1) != 1) {
        unregister_device(index);
        return false;
    }

    unsigned char frame[kEthMinFrame];
    memset(frame, 0x5A, sizeof(frame));

    const unsigned first = fake.packet_count;
    bool ok = transmit(index, frame, sizeof(frame));
    ok = ok && fake.packet_count == first + 1;

    const void* batch[4] = {frame, frame, frame, frame};
    const unsigned lengths[4] = {sizeof(frame), sizeof(frame), sizeof(frame),
                                 sizeof(frame)};
    const unsigned sent = transmit_batch(index, batch, lengths, 4);
    ok = ok && sent == 4 && fake.packet_count == first + 5;
    ok = ok && fake.queue_hits[0] > 0 && fake.queue_hits[1] > 0;

    /* 满队列背压：两个就绪队列都拒绝，发送失败并逐队列计数，不破坏状态。 */
    const uint64_t full_before = stats(index)->tx_dropped_full;
    fake.full_left = 4;
    ok = ok && !transmit(index, frame, sizeof(frame));
    ok = ok && stats(index)->tx_dropped_full == full_before + 2;
    fake.full_left = 0;

    /* DMA 区域生命周期与地址校验。 */
    static unsigned char region[4096] __attribute__((aligned(64)));
    memset(region, 0, sizeof(region));
    const uint64_t region_phys = 0x01000000ull;
    ok = ok && attach_dma_region(index, region, region_phys, sizeof(region)) == 0;
    /* 尚无分配时任何区内地址都不可用于映射发送。 */
    ok = ok && !transmit_mapped(index, region_phys, 64);
    void* dma0 = nullptr;
    void* dma1 = nullptr;
    uint64_t phys0 = 0;
    uint64_t phys1 = 0;
    ok = ok && dma_buffer_alloc(index, kMaxFrameBytes, &dma0, &phys0) == 0;
    ok = ok && dma_buffer_alloc(index, kMaxFrameBytes, &dma1, &phys1) == 0;
    ok = ok && dma0 != nullptr && dma1 != nullptr && phys0 != phys1 &&
         dma_buffers_live(index) == 2;
    void* unused = nullptr;
    uint64_t unused_phys = 0;
    ok = ok && dma_buffer_alloc(index, kMaxFrameBytes, &unused, &unused_phys) < 0;

    const unsigned mapped_before = fake.packet_count;
    ok = ok && transmit_mapped(index, phys0, 64);
    ok = ok && fake.packet_count == mapped_before + 1;
    /* 区域外的地址必须拒绝。 */
    ok = ok && !transmit_mapped(index, region_phys + sizeof(region), 64);

    const uint64_t double_before = stats(index)->dma_double_free;
    ok = ok && dma_buffer_free(index, dma0);
    ok = ok && !dma_buffer_free(index, dma0);
    ok = ok && stats(index)->dma_double_free == double_before + 1;
    ok = ok && !transmit_mapped(index, phys0, 64);
    const uint64_t invalid_before = stats(index)->dma_invalid_free;
    unsigned char not_dma[64] = {};
    ok = ok && !dma_buffer_free(index, not_dma);
    ok = ok && stats(index)->dma_invalid_free == invalid_before + 1;
    ok = ok && !detach_dma_region(index);
    ok = ok && dma_buffer_free(index, dma1);
    ok = ok && dma_buffers_live(index) == 0;
    ok = ok && detach_dma_region(index);

    /* RX 暂存环：三帧经加速器聚合，一次 poll 全部交给链路层。 */
    RxCapture capture{};
    const RxHandler saved_handler = rx_handler();
    void* const saved_ctx = rx_handler_ctx();
    set_rx_handler(capture_frame, &capture);
    receive(index, frame, sizeof(frame));
    receive(index, frame, sizeof(frame));
    receive(index, frame, sizeof(frame));
    const unsigned drained = poll(index);
    ok = ok && drained == 3 && capture.count == 3 &&
         capture.length == sizeof(frame);
    ok = ok && stats(index)->rx_frames == 3 && stats(index)->rx_batches == 2;
    set_rx_handler(saved_handler, saved_ctx);

    /* 复位回收队列并清空暂存；复位失败时队列置 Error 并退回通用路径。 */
    const unsigned resets_before = fake.reset_count;
    ok = ok && reset(index);
    ok = ok && fake.reset_count == resets_before + 2 &&
         stats(index)->resets == 1;
    fake.fail_reset = true;
    ok = ok && !reset(index) && !available(index);
    ok = ok && transmit(index, frame, sizeof(frame));
    ok = ok && stats(index)->tx_fallback == 1;
    fake.fail_reset = false;
    ok = ok && reset(index) && available(index) &&
         stats(index)->resets == 3;

    /* 注销停止队列、清空记录；之后发送退回通用 link 路径。 */
    unregister_device(index);
    ok = ok && !available(index) && queue_count(index) == 0;
    ok = ok && transmit(index, frame, sizeof(frame));

    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net::accel

/* ---------- 模块入口：安装 ops 表 ---------- */

static const wenkernel_accel_modops kAccelModOps = {
    wenkernel::net::accel::init,
    wenkernel::net::accel::register_device,
    wenkernel::net::accel::unregister_device,
    wenkernel::net::accel::available,
    wenkernel::net::accel::set_enabled,
    wenkernel::net::accel::enabled,
    wenkernel::net::accel::queue_count,
    wenkernel::net::accel::queue_cpu,
    wenkernel::net::accel::queue_state,
    wenkernel::net::accel::transmit,
    wenkernel::net::accel::transmit_batch,
    wenkernel::net::accel::transmit_mapped,
    wenkernel::net::accel::receive,
    wenkernel::net::accel::poll,
    wenkernel::net::accel::reset,
    wenkernel::net::accel::stats,
    wenkernel::net::accel::attach_dma_region,
    wenkernel::net::accel::detach_dma_region,
    wenkernel::net::accel::dma_buffer_alloc,
    wenkernel::net::accel::dma_buffer_free,
    wenkernel::net::accel::dma_buffers_live,
#if WENKERNEL_SELFTEST
    wenkernel::net::accel::selftest,
#else
    nullptr,
#endif
};

static int accel_mod_init(void) {
    return wenkernel_accel_modops_install(&kAccelModOps) == 0 ? 0 : -5;
}

static void accel_mod_exit(void) {
    (void)wenkernel_accel_modops_install(nullptr);
}

WENKERNEL_MODULE_DEFINE("accel", "1.1", accel_mod_init, accel_mod_exit);


