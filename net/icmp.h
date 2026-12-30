/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_ICMP_H
#define WENKERNEL_NET_ICMP_H

#include "net/ipv4.h"

/* M10.24：ICMP 与 AF_INET SOCK_RAW(IPPROTO_ICMP) 套接字。
 *
 * 范围：echo request 自动应答（内核代答 type=0）、ICMP 校验和校验、
 * raw socket 收包队列。收包记录为「合成 20B IPv4 头 + ICMP 段」——
 * busybox ping 等用户程序按 Linux 语义期望 recv 到带 IP 头的完整包，
 * 自己解析源地址；合成头的 ttl/id 与真实收到的包不同（已知偏差）。
 * 单线程轮询模型，阻塞等待通过 net::poll() 推进。 */

namespace wenkernel::net {

constexpr unsigned kMaxRawSockets = 8;
constexpr unsigned kRawRxQueueDepth = 4;
constexpr unsigned kIcmpEchoHeaderLen = 8;
constexpr uint8_t kIcmpTypeEchoReply = 0;
constexpr uint8_t kIcmpTypeEchoRequest = 8;

struct IcmpStats {
    uint64_t echo_requests_received;
    uint64_t echo_replies_sent;
    uint64_t received;
    uint64_t checksum_errors;
    uint64_t queue_drops;
    uint64_t timeouts;
    uint64_t invalid;
};

bool icmp_init();
const IcmpStats& icmp_stats();

/* socket 句柄是 0..kMaxRawSockets-1；-1 表示无效。 */
int icmp_open();
int icmp_close(int socket);
unsigned icmp_socket_count();
bool icmp_readable(int socket);

/* 发送 ICMP 段（data 已含 ICMP 头）；校验和字段为 0 时内核补算。
 * 返回 0 或负 errno。 */
int icmp_sendto(int socket, const IpAddress& dst, const void* data,
                unsigned length);

/* 接收一条记录（合成 IP 头 + ICMP 段）；timeout_polls=0 为非阻塞。
 * 成功返回 0，out_len 为记录全长（缓冲不足按 cap 截断）。 */
int icmp_recvfrom(int socket, IpAddress* src, void* buffer, unsigned capacity,
                  unsigned* out_len, unsigned timeout_polls);

/* IPv4 层在完成 IP 校验后调用（segment 含 ICMP 头）。 */
void icmp_input(const IpAddress& src, const IpAddress& dst, const void* segment,
                unsigned length);

/* 1 通过 / 0 失败 / -1 未初始化。loopback 用例不依赖物理链路。 */
int icmp_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_ICMP_H */

