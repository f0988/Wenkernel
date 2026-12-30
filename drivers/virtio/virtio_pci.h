/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VIRTIO_VIRTIO_PCI_H
#define WENKERNEL_DRIVERS_VIRTIO_VIRTIO_PCI_H

#include <stdint.h>

#include "arch/x86_64/pci/pci_msi.h"
#include "kernel/irq/irqwait.h"

/* M9.4/M9.5：virtio 1.0 modern PCI 传输层。
 * 从设备模型的 Device（PCI 地址）解析 vendor capability、映射 BAR，并完成
 * ACK/DRIVER/FEATURES/FEATURES_OK 状态机；split virtqueue 的配置与 notify
 * 也在这里，供 virtio-blk 与 virtio-net 复用。
 *
 * 多队列：每个队列的 notify offset 不同，setup_queue 会按队列索引保存，
 * notify_queue 按索引选择。virtio-net 的 RX=0、TX=1。 */

namespace wenkernel::device {
struct Device;
}

namespace wenkernel::virtio {

constexpr unsigned kVirtioMaxQueues = 4;

struct PciQueueInfo {
    uint16_t size;
    uint16_t notify_off;
    bool configured;
};

struct PciTransport {
    volatile unsigned char* common;     /* common cfg */
    volatile unsigned char* notify;     /* notify base */
    volatile unsigned char* device_cfg; /* device-specific config */
    uint32_t common_len;
    uint32_t notify_len;
    uint32_t device_cfg_len;
    uint32_t notify_off_multiplier;
    uint64_t features; /* 协商后的 device feature 位 */
    PciQueueInfo queues[kVirtioMaxQueues];
    volatile unsigned char* isr;      /* ISR 状态（cfg_type 3），可空；读即清 */
    uint32_t isr_len;
    /* M9.14 中断驱动化：MSI-X（每队列一向量）→ MSI（单向量）→ INTx
     * （读 ISR 状态位）→ 降级轮询。irq_ready = false 表示继续轮询。 */
    wenkernel::arch::PciMsiState irq;
    wenkernel::irq::IrqWait queue_wait[kVirtioMaxQueues];
    bool irq_ready;
    /* 最近一次 setup 的队列，保留给只配置一个队列的驱动（M9.4 blk）。 */
    uint16_t queue_size;
    uint16_t queue_notify_off;
    bool ready;
};

/* 解析 capability、映射 BAR、协商 VERSION_1 与 requested_features 中设备支持
 * 的位。成功后状态停在 FEATURES_OK，调用方需再 setup_queue + start。
 * requested_features 不含 VERSION_1 时由本函数自动加入。 */
bool pci_transport_init(const device::Device& dev, PciTransport* out,
                        uint64_t requested_features = 0);

/* 选择并配置第 queue_index 个队列（split ring）。
 * desc/avail/used 必须是 DMA 物理地址；queue_size 为期望值，实际值读回。
 * 队列索引上限 kVirtioMaxQueues。 */
bool pci_transport_setup_queue(PciTransport& transport, unsigned queue_index,
                               uint64_t desc_phys, uint64_t avail_phys,
                               uint64_t used_phys, uint16_t queue_size);

/* 置 DRIVER_OK，设备开始处理队列。 */
bool pci_transport_start(PciTransport& transport);

/* 复位设备并重新协商（队列配置丢失，调用方必须重新 setup_queue）。 */
bool pci_transport_reset(PciTransport& transport);

/* 通知设备处理指定队列；队列未配置或 notify 窗口不足时静默返回。 */
void pci_transport_notify_queue(const PciTransport& transport, unsigned queue_index);

/* 兼容单队列驱动：通知队列 0。 */
void pci_transport_notify(const PciTransport& transport);

/* M9.14：在 setup_queue（可选）/start 之间启用设备中断。失败返回
 * false，调用方继续用轮询等待（queue_wait 仍被复位）。 */
bool pci_transport_enable_irq(PciTransport& transport,
                              const device::Device& dev,
                              unsigned queue_count, const char* name);

/* 等待 queue_index 的完成中断；transport 未启用中断时返回 false，
 * 调用方必须走轮询路径。timeout_ticks 为 0 时不设时限。 */
bool pci_transport_wait_queue(PciTransport& transport, unsigned queue_index,
                              unsigned long long timeout_ticks);

/* "msi-x" / "msi" / "intx" / "poll"（日志用）。 */
const char* pci_transport_irq_mode(const PciTransport& transport);

/* 读 device config（virtio-blk 的 capacity、virtio-net 的 MAC/status）。
 * 越界返回 0。 */
uint16_t pci_transport_read_config_u16(const PciTransport& transport, unsigned offset);
uint64_t pci_transport_read_config_u64(const PciTransport& transport);

/* M9.8：split virtqueue 环形结构。各驱动共享同一布局；blk/net 仍使用各自的
 * 本地定义，仅为新驱动（virtio-rng 等）提供统一声明。
 * 描述符 flags：NEXT=1（链接下一个描述符）、WRITE=2（设备可写缓冲）；
 * Avail.ring 存放待处理描述符下标，Used.ring 记录设备完成项（id+len）。 */
[[maybe_unused]] constexpr uint16_t kVqDescNext = 0x1;
[[maybe_unused]] constexpr uint16_t kVqDescWrite = 0x2;

struct VqDesc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
};

struct VqAvailElem {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[8];
};

struct VqUsedElem {
    uint32_t id;
    uint32_t len;
};

struct VqUsed {
    uint16_t flags;
    uint16_t idx;
    VqUsedElem ring[8];
};

static_assert(sizeof(VqDesc) == 16, "virtqueue descriptor must be 16 bytes");
static_assert(sizeof(VqUsedElem) == 8, "virtqueue used element must be 8 bytes");

} // namespace wenkernel::virtio

#endif /* WENKERNEL_DRIVERS_VIRTIO_VIRTIO_PCI_H */


