/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_DEVICE_DEVICE_H
#define WENKERNEL_KERNEL_DEVICE_DEVICE_H

#include <stdint.h>

/* M9.2：统一设备/驱动模型。
 * 当前由 PCI 枚举填充；后续 virtio-blk、virtio-net 等驱动注册到该模型。 */

namespace wenkernel::device {

constexpr unsigned MAX_DEVICES = 64;
constexpr unsigned MAX_DRIVERS = 16;

enum class BusType : uint8_t {
    Pci = 1,
    Platform = 2,
    Virtual = 3,
};

struct DeviceBar {
    uint64_t address;
    uint64_t size;
    bool is_io;
    bool is_64bit;
};

struct Driver;

struct Device {
    unsigned id;
    char name[24];
    BusType bus;

    uint8_t bus_number;
    uint8_t device_number;
    uint8_t function_number;

    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t class_code;
    uint8_t subclass;
    uint8_t prog_if;
    uint8_t revision;

    uint8_t irq_line;   /* PCI 配置空间原始值 */
    uint8_t irq_pin;    /* 0 = 无，1..4 = INTA..INTD */
    uint32_t irq_gsi;   /* 解析后的 GSI */
    uint16_t irq_flags; /* MADT ISO flags */
    bool irq_routed;

    DeviceBar bars[6];
    uint8_t bar_count;

    uint64_t dma_mask;
    void* driver_data;
    const Driver* driver;
    /* 绑定时分配的 Driver Guardian 句柄；0 表示未接入。 */
    uint32_t guardian;
};

struct Driver {
    const char* name;
    bool (*match)(const Device& device);
    bool (*probe)(Device& device);
    void (*remove)(Device& device);
    /* 可选生命周期扩展；probe/remove 分别作为 init/unload 的默认实现。 */
    bool (*start)(Device& device);
    void (*stop)(Device& device);
    bool (*reset)(Device& device);
    void (*unload)(Device& device);
    /* 为 true 时，probe() 返回 false 被解释成"控制器后面没有设备"
     * （IDE/AHCI 空通道、NVMe 无命名空间等正常情况），绑定流程只记一行
     * SKIP，不再打印 "probe failed" 错误行。默认 false（聚合初始化零值），
     * 即"失败必须报错"。 */
    bool absent_ok;
};

/* 从 PCI 枚举结果注册设备，并尝试绑定已注册驱动。 */
bool device_init();

unsigned device_count();
Device* device_at(unsigned index);
Device* device_first_by_class(uint8_t class_code, uint8_t subclass);

unsigned driver_register(const Driver* driver);
unsigned driver_count();
bool device_bind(Device& device, const Driver& driver);
bool device_unbind(Device& device);
bool device_bind_all();

/* 使用临时虚拟设备验证 match/probe/remove，不接触真实硬件。 */
bool device_selftest();

} // namespace wenkernel::device

#endif /* WENKERNEL_KERNEL_DEVICE_DEVICE_H */

