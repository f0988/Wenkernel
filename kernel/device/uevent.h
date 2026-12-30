/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_DEVICE_UEVENT_H
#define WENKERNEL_KERNEL_DEVICE_UEVENT_H

#include <stdint.h>

/* M11.6：kobject uevent 生成与 netlink KOBJECT_UEVENT 广播。
 *
 * 消息是 Linux udev/mdev 认的原始字节流（不是 nlmsghdr 帧）：
 *   <action>@<devpath>\0
 *   ACTION=<action>\0
 *   DEVPATH=<devpath>\0
 *   SUBSYSTEM=<subsystem>\0
 *   [MAJOR=<n>\0 MINOR=<n>\0 DEVNAME=<name>\0 DEVTYPE=<type>\0]
 *   [IFINDEX=<n>\0]
 *   \0
 * devpath 是去掉 /sys 前缀的路径（如 /devices/pci0000:00/0000:00:1f.2）。
 * 早期启动没有监听者时事件直接丢失，属预期（mdev 靠 sysfs 枚举补全）。 */

namespace wenkernel::device {

struct Device;

/* 通用入口：省略项传 nullptr / -1 / 0。interface_name 非空时追加
 * INTERFACE=<name>（net 子系统用）。返回成功投递的 socket 数。 */
int uevent_emit(const char* action, const char* devpath,
                const char* subsystem, const char* devname,
                int major, int minor, const char* devtype,
                const char* interface_name, int ifindex);

/* 虚拟设备便捷入口：devpath = /devices/virtual/<cls>/<name>。 */
int uevent_emit_virtual(const char* action, const char* cls, const char* name,
                        const char* subsystem, int major, int minor,
                        const char* devtype, const char* interface_name,
                        int ifindex);

/* PCI 设备 add/remove：devpath = /devices/pci0000:00/<0000:bb:dd.f>。 */
int uevent_emit_device(const Device& dev, const char* action);

/* 自测：开 protocol 15 socket → bind groups=1 → 广播测试事件 →
 * recv 校验动作行与键值。返回 1 PASS / 0 FAIL（沿用驱动自测约定）。 */
int uevent_selftest();

} // namespace wenkernel::device

#endif /* WENKERNEL_KERNEL_DEVICE_UEVENT_H */

