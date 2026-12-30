/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_ACCEL_H
#define WENKERNEL_NET_ACCEL_H

#include <stdint.h>

/* M9.12：内核网络加速器。
 *
 * 在链路层与网卡驱动之间提供统一的多队列收发接口：
 *   - 队列按 CPU 归属配置（单核上作为调度提示），发送在就绪队列间轮转；
 *   - 支持批量发送，减少逐帧调用开销；
 *   - 驱动可挂接自己的 DMA 区域，加速器负责缓冲区边界/生命周期校验，
 *     映射帧发送只接受该区域内已分配的物理地址；
 *   - 固定容量接收暂存环，队列满时丢弃并计数（背压），不会无限增长；
 *   - 设备未注册、队列停止或注册失败时自动退回 link 层的通用驱动路径。
 *
 * 缓冲区所有权与同步规则：
 *   - submit_tx 收到的帧指针在调用返回前归调用方所有，驱动不得异步保留；
 *     需要零拷贝驻留时使用 transmit_mapped 并自行保证缓冲区在完成前有效。
 *   - 接收暂存环由加速器持有，receive 内部复制；drain 时复制所有权不变，
 *     队列满即丢帧，从不阻塞驱动轮询。
 *   - 全部接口按单线程轮询模型设计，与 net::poll 一致；不得在中断上下文
 *     与普通上下文并发调用同一设备。 */

namespace wenkernel::net::accel {

constexpr unsigned kMaxDevices = 4;
constexpr unsigned kMaxQueues = 4;
constexpr unsigned kQueueDepthMax = 32;
constexpr unsigned kMaxFrameBytes = 2048;
/* 必须大于驱动单轮 poll 的最大收包数（virtio-net kQueueSize=8），
 * 否则 burst 收包时暂存环溢出丢帧（曾为 4，导致 DNS 响应偶发被丢）。 */
constexpr unsigned kRxRingDepth = 16;
constexpr unsigned kMaxDmaSlots = 16;
constexpr unsigned kMaxDmaRegionBytes = 1u << 20;
constexpr unsigned kDmaAlign = 64;

enum AccelCaps : uint32_t {
    kCapTxZeroCopy = 1u << 0,  /* submit_tx 直接借用帧指针，不再复制 */
    kCapMultiQueue = 1u << 1,  /* 设备支持多个并行发送队列 */
    kCapDma = 1u << 2,         /* 设备可用 attach_dma_region 挂接 DMA 区 */
};

enum class QueueState : uint8_t {
    Disabled = 0,
    Ready,
    Stopped,
    Error,
};

struct QueueConfig {
    unsigned depth; /* 1..kQueueDepthMax */
    unsigned cpu;   /* 期望的 CPU 归属；单核上仅作统计/调度提示 */
};

struct DeviceConfig {
    const char* name;
    uint32_t caps;
    const QueueConfig* queues;
    unsigned queue_count; /* 1..kMaxQueues */
};

struct TxFrame {
    const void* data;
    unsigned length;
    uint64_t dma_phys;
    bool dma_mapped;
};

struct Stats {
    uint64_t tx_submitted;
    uint64_t tx_dropped_full;
    uint64_t tx_fallback;
    uint64_t rx_batches;
    uint64_t rx_frames;
    uint64_t rx_dropped;
    uint64_t resets;
    uint64_t dma_alloc_fail;
    uint64_t dma_double_free;
    uint64_t dma_invalid_free;
};

/* 驱动回调。submit_tx 在队列满/设备错误时返回 false；poll_tx 推进完成；
 * stop/reset 可为空。 */
struct Ops {
    bool (*submit_tx)(void* ctx, unsigned queue, const TxFrame& frame);
    void (*poll_tx)(void* ctx, unsigned queue);
    bool (*reset)(void* ctx, unsigned queue);
    void (*stop)(void* ctx, unsigned queue);
};

/* 清空全局状态。幂等，由 net::init 调用。 */
void init();

/* 为接口注册加速设备；成功返回槽位索引 >=0，失败 -1。 */
int register_device(unsigned ifindex, const DeviceConfig& config,
                    const Ops* ops, void* ctx);

/* 注销：停止全部队列、清空 DMA 区域与接收暂存环。 */
void unregister_device(unsigned ifindex);

/* 是否存在可用的加速发送队列；false 表示应走通用路径。 */
bool available(unsigned ifindex);

/* 数据面总开关：关闭后 available() 恒为 false，link 层的发送/接收/轮询
 * 全部回退到驱动通用路径（设备注册与自测不受影响）。
 * 构建期 `WENKERNEL_NO_ACCEL=1 wbuild run qemu` 会定义 WENKERNEL_NO_NET_ACCEL，默认关闭。 */
void set_enabled(bool on);
bool enabled();
unsigned queue_count(unsigned ifindex);
unsigned queue_cpu(unsigned ifindex, unsigned queue);
QueueState queue_state(unsigned ifindex, unsigned queue);

/* 发送一帧。未注册或队列全部不可用时退回 link 层驱动路径。 */
bool transmit(unsigned ifindex, const void* frame, unsigned length);
unsigned transmit_batch(unsigned ifindex, const void* const* frames,
                        const unsigned* lengths, unsigned count);

/* 发送已映射到设备 DMA 区域的帧；地址必须落在本设备已分配槽位内。 */
bool transmit_mapped(unsigned ifindex, uint64_t dma_phys, unsigned length);

/* 驱动收到一帧后调用；加速器可用时复制进暂存环，否则直接上交链路层。 */
void receive(unsigned ifindex, const void* frame, unsigned length);

/* 推进完成项并批量排空暂存环；返回本次交付的帧数。 */
unsigned poll(unsigned ifindex);

/* 停止并重建全部队列；失败队列置 Error 使发送退回通用路径。 */
bool reset(unsigned ifindex);

const Stats* stats(unsigned ifindex);

/* 驱动挂接/解绑自己的 DMA 区域。挂接后 dma_buffer_alloc 从区内切分。 */
int attach_dma_region(unsigned ifindex, void* virt, uint64_t phys,
                      unsigned size);
bool detach_dma_region(unsigned ifindex);

/* 从已挂接区域分配/释放 DMA 缓冲；释放校验所有权，双释放被拒绝并计数。 */
int dma_buffer_alloc(unsigned ifindex, unsigned size, void** virt,
                     uint64_t* phys);
bool dma_buffer_free(unsigned ifindex, const void* virt);
unsigned dma_buffers_live(unsigned ifindex);

/* 自测：假驱动多队列/批量/满队列背压、DMA 生命周期、RX 暂存与复位、
 * 注销后回退。会临时占用 loopback 索引并在结束时恢复。 */
bool selftest();

} // namespace wenkernel::net::accel

#endif /* WENKERNEL_NET_ACCEL_H */

