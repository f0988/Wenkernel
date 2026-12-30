/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_USB_USB_H
#define WENKERNEL_DRIVERS_USB_USB_H

#include <stdint.h>

/* M11.10：USB 子系统（xHCI 主机控制器 + 设备枚举 + HID 类驱动）。
 *
 * 分层：
 *   drivers/usb/xhci.cpp    —— xHCI 控制器（命令环/事件环/传输环、根端口
 *                              复位、Enable Slot / Address Device / Configure
 *                              Endpoint、控制传输、中断 IN 传输、轮询式事件泵）。
 *   drivers/usb/usb_hid.cpp —— HID 类驱动（boot 协议键盘/鼠标 + 报告描述符
 *                              解析），把报告解成 evdev 事件（/dev/input/eventN）
 *                              并按 PS/2 同款规则注入 TTY ASCII。
 *
 * 与 Linux 的偏差（记录在 docs/refactor_plan.md §6 M11.10）：
 *   - 无中断：事件环由 usb::poll() 在 idle 上下文轮询（xhci 的 IMAN.IE=0）。
 *   - 无外部 USB Hub 枚举（只做根端口上的设备，端口数上限 15）。
 *   - 无 isochronous 传输、无 USB 3 的 LPM/U1/U2、无 xHCI 命令中止恢复。
 *   - 热插拔：仅覆盖根端口（Port Status Change 事件 → usb::poll() 枚举/摘除），
 *     Hub 下游设备的插拔不可见。
 */

namespace wenkernel::usb {

constexpr unsigned kMaxDevices = 8;
constexpr unsigned kMaxReportBytes = 512;

/* 设备速度，数值直接采用 xHCI PORTSC 的 PSIV 编码（xHCI 1.1 §5.4.8）：
 *   1 = Full Speed（12 Mbps）、2 = Low Speed（1.5 Mbps）、
 *   3 = High Speed（480 Mbps）、4 = SuperSpeed（5/10 Gbps）。
 * 这个取值必须与 PSIV 一致，因为 build_slot_context() 会把 info.speed 原样写进
 * Slot Context DW0 的 Speed 域（bit 23:20）——该域就是 PSIV 编码。曾把 Low/Full
 * 写反（Low=1/Full=2），导致每个全速设备（QEMU 的 usb-kbd / usb-tablet 全是全速）
 * 在槽上下文里被声明成低速，地址分配后时序按低速走。 */
constexpr uint8_t kSpeedFull = 1;     /* 12 Mbps */
constexpr uint8_t kSpeedLow = 2;      /* 1.5 Mbps */
constexpr uint8_t kSpeedHigh = 3;     /* 480 Mbps */
constexpr uint8_t kSpeedSuper = 4;    /* 5/10 Gbps */

typedef void (*InterruptInHandler)(unsigned device, const unsigned char* data,
                                   unsigned length);

struct DeviceInfo {
    bool used;
    unsigned slot;         /* xHCI Slot ID（1 起） */
    unsigned port;         /* 根端口号（1 起） */
    uint8_t speed;         /* kSpeed* */
    uint16_t vendor;
    uint16_t product;
    uint16_t release;
    uint8_t device_class;
    uint8_t device_subclass;
    uint8_t device_protocol;
    uint8_t config_value;
    uint8_t interface_number;
    uint8_t interface_class;
    uint8_t interface_subclass;
    uint8_t interface_protocol;
    uint8_t ep_in_address;     /* 含方向位（0x81 ...）；0 = 无 */
    uint16_t ep_in_max_packet;
    uint8_t ep_in_interval;    /* 原始 bInterval */
    uint8_t ep_out_address;
    uint16_t ep_out_max_packet;
    uint8_t ep_out_interval;
    uint8_t ep_in_dci;         /* 设备上下文中的端点索引（供 TRB 匹配） */
    char product_name[64];
};

/* 控制器初始化（device::Driver probe 内调用；无 xHCI 返回 -1）。 */
int init();

/* 注册到设备模型：PCI probe 时完成控制器初始化 + 已连接设备枚举。 */
void register_driver();

/* 事件环泵：必须在任务（idle）上下文调用；每次最多处理一个事件批次。 */
void poll();

unsigned device_count();
const DeviceInfo* device_info(unsigned index);

/* 同步控制传输（任务上下文，停等 + 超时）。返回实际传输字节数或负 errno。 */
int control_in(unsigned device, uint8_t request_type, uint8_t request,
               uint16_t value, uint16_t index, void* buffer, unsigned length,
               unsigned timeout_ms);
int control_out(unsigned device, uint8_t request_type, uint8_t request,
                uint16_t value, uint16_t index, const void* buffer,
                unsigned length, unsigned timeout_ms);

/* 提交一次中断 IN 传输（每次一条 TRB）。buffer 必须是 DMA 可访问内存
 * （dma_alloc 得到的虚拟地址）；完成后 handler 在 poll() 上下文被调用。 */
int interrupt_in_submit(unsigned device, unsigned char* buffer, unsigned length,
                        InterruptInHandler handler);

/* GET_DESCRIPTOR(STRING) → UTF-8（ASCII 降级），失败返回负 errno。 */
int get_string_descriptor(unsigned device, uint8_t index, char* out,
                          unsigned capacity);

/* 自测：-1 SKIP（无 xHCI）、1 PASS、0 FAIL。 */
int selftest();

/* ---- HID 类驱动入口（drivers/usb/usb_hid.cpp 实现） ---- */
void hid_attach(unsigned device);
void hid_detach(unsigned device);
void hid_report(unsigned device, const unsigned char* data, unsigned length);

} // namespace wenkernel::usb

#endif /* WENKERNEL_DRIVERS_USB_USB_H */

