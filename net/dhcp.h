/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_DHCP_H
#define WENKERNEL_NET_DHCP_H

#include "net/ipv4.h"

/*
 * M10.20：内核内 DHCP 客户端（仅 IPv4、仅一个接口、停等无状态机线程）。
 *
 * 动机：ipv4_init 原来把第一个物理接口写死 10.0.2.15/24（QEMU user-net
 * 假设）。真机或非 slirp 网络下内核拿不到地址。本模块在 ipv4_init 内
 * 对第一个物理接口跑 DISCOVER -> OFFER -> REQUEST -> ACK 四步停等，
 * 成功后 ipv4_configure；失败由调用方退回静态配置（零回归）。
 *
 * 偏差（记入 docs/refactor_plan.md）：
 *  - 只支持一个接口、一次交互、不做租约续期（T1/T2 超时忽略）。
 *  - 只解析选项 1/3/6（掩码/网关/DNS）；DNS 仅打印日志不落地
 *    （内核无 resolver 存储，rootfs 的 resolv.conf 仍由镜像注入）。
 *  - 无 RFC 2131 的表头全字段校验（只看 op/xid/magic/选项 53）。
 *  - busybox udhcpc 的协议层（socket+bind(:68)+sendto 广播+recvfrom）
 *    经底层广播支持可用，但其 default.script 依赖 ip/ifconfig 写配置面
 *    ——netlink 只读、无 ioctl 写面，设不进内核（记偏差，后续里程碑）。
 */

namespace wenkernel::net {

/* 在 ifindex 上跑一次 DHCP 交互（停等 + net::poll()）。成功返回 true 并
 * 已通过 ipv4_configure 生效；无接口/超时/NAK 返回 false（调用方回退）。 */
bool dhcp_run(unsigned ifindex);

/* 单元自测：构造 DISCOVER/REQUEST、合成 OFFER/ACK 字节流喂解析函数。
 * 返回 1 通过 / 0 失败；无网络依赖（不发包）。 */
int dhcp_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_DHCP_H */

