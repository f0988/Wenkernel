/* SPDX-License-Identifier: GPL-3.0-or-later */
/* net/netlink.h —— M10.19 netlink 骨架 + M11.6 KOBJECT_UEVENT + M22 写面。
 *
 * NETLINK_ROUTE（protocol 0）：只读查询 RTM_GETLINK / RTM_GETADDR /
 * RTM_GETROUTE，以及 M22 落地的写面 RTM_NEWLINK/SETLINK/NEWADDR/DELADDR/
 * NEWROUTE/DELROUTE。写请求被翻译成等价的 ifreq/rtentry 后交给
 * `net/ifconf.cpp`（与 SIOCSIF 一族和 SIOCADDRT 同一条实现路径），成功后回
 * error=0 的 NLMSG_ERROR 作为 ACK。
 *
 * NETLINK_KOBJECT_UEVENT（protocol 15）只接收内核广播的 uevent 原始字节流
 * （不是 nlmsghdr 帧），用户态 send 一律 -EOPNOTSUPP。句柄段 0x400..0x407
 * （8 个槽），与 AF_UNIX 的 0x300..0x31F、UDP 0x100..、TCP 0x200.. 并列。
 *
 * 偏差（已记入 docs/refactor_plan.md 与 docs/m10_compat.md）：
 *  - 写面只覆盖「链路 UP/DOWN + MTU + IPv4 地址/掩码 + 静态路由」；
 *    VLAN/bridge/bond/tunnel/qdisc 等对象一律 -EOPNOTSUPP。
 *  - ROUTE 无多播：groups 位被接受但永不下发。
 *  - uevent 只认组 bit0；广播无排队/背压，rx 满整条丢弃；
 *    多条 uevent 可能被一次 recv 一并取走（按结尾 NUL 切分）。
 *  - ROUTE 响应在 send 时同步生成，recv 不阻塞（timeout 参数仅为接口一致）。
 */
#pragma once

#include <stdint.h>

namespace wenkernel::net {

constexpr int kAfNetlink = 16;
constexpr int kNetlinkRoute = 0;
constexpr int kNetlinkKobjectUevent = 15;
constexpr int kNetlinkBase = 0x400;
constexpr int kNetlinkMax = 32;
constexpr unsigned kNetlinkRxBytes = 4096;

/* KOBJECT_UEVENT 多播组：bit0 = kernel uevent 组（Linux 同值）。 */
constexpr uint32_t kUeventGroup = 1;

/* netlink 消息类型（与 Linux 一致）。 */
constexpr uint16_t kNlmsgNoop = 1;
constexpr uint16_t kNlmsgError = 2;
constexpr uint16_t kNlmsgDone = 3;
constexpr uint16_t kNlmsgOverrun = 4;
constexpr uint16_t kRtmNewlink = 16;
constexpr uint16_t kRtmGetlink = 18;
constexpr uint16_t kRtmSetlink = 19;
constexpr uint16_t kRtmNewaddr = 20;
constexpr uint16_t kRtmDeladdr = 21;
constexpr uint16_t kRtmGetaddr = 22;
constexpr uint16_t kRtmNewroute = 24;
constexpr uint16_t kRtmDelroute = 25;
constexpr uint16_t kRtmGetroute = 26;

/* 创建：只认 NETLINK_ROUTE(0) 与 NETLINK_KOBJECT_UEVENT(15)；
 * type 允许 SOCK_RAW/SOCK_DGRAM（Linux 语义相同）。 */
int netlink_socket(int type, int protocol);

/* sockaddr_nl 只有 pid 与 groups 有意义。ROUTE 的 groups 接受但永不下发；
 * KOBJECT_UEVENT 认 bit0（kUeventGroup）。 */
int netlink_bind(int id, uint32_t pid, uint32_t groups);
int netlink_getsockname(int id, uint32_t* pid, uint32_t* groups);

/* M23：NETLINK_ADD_MEMBERSHIP / DROP_MEMBERSHIP。group 是 Linux 1-based
 * 组号（1 -> bit0），add!=0 加入、否则退出。返回 0 或负 errno。 */
int netlink_add_membership(int id, uint32_t group, int add);

/* 解析输入里的 nlmsghdr 序列并把响应排进接收队列。
 * protocol 15 的 socket 返回 -EOPNOTSUPP（uevent 通道只收不发）。 */
int netlink_send(int id, const void* data, unsigned length,
                 unsigned timeout_polls);

/* 取走本端排队的响应字节；无数据时返回 0（上游按 EAGAIN 处理）。 */
int netlink_recv(int id, void* buffer, unsigned capacity, unsigned* out_len,
                 unsigned timeout_polls);

int netlink_close(int id);
int netlink_poll(int id, unsigned events);
int netlink_count();

/* M11.6：把一条原始 uevent 字节流（action@devpath\0KEY=VALUE\0...\0）
 * 投递给所有 protocol==15 且 groups 含 bit0 的 socket。返回成功投递数。
 * 可在中断/启动上下文调用（不睡眠、不加锁）。 */
int netlink_kobject_broadcast(const void* msg, unsigned len);

} // namespace wenkernel::net

