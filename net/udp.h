/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_UDP_H
#define WENKERNEL_NET_UDP_H

#include "net/ipv4.h"

namespace wenkernel::net {

constexpr unsigned kMaxUdpSockets = 8;
constexpr unsigned kUdpRxQueueDepth = 4;

struct UdpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed));

static_assert(sizeof(UdpHeader) == kUdpHeaderLen,
              "udp header must be 8 bytes");

struct UdpStats {
    uint64_t sent;
    uint64_t received;
    uint64_t checksum_errors;
    uint64_t no_port;
    uint64_t queue_drops;
    uint64_t timeouts;
    uint64_t invalid;
};

bool udp_init();
const UdpStats& udp_stats();

/* socket 句柄是 0..kMaxUdpSockets-1；-1 表示无效。 */
int udp_open();
int udp_bind(int socket, uint16_t port); /* port=0 自动分配 49152..65535 */
int udp_close(int socket);
unsigned udp_socket_count();
uint16_t udp_local_port(int socket);
bool udp_readable(int socket);

/* 发送 UDP 数据报；返回 0 或负 errno。 */
int udp_sendto(int socket, const IpAddress& dst, uint16_t dst_port,
               const void* data, unsigned length);

/* 接收一个数据报；timeout_polls=0 为非阻塞。成功返回 0，并设置 out_len
 * 为实际长度（缓冲不足时按 cap 截断）。超时返回 -ETIMEDOUT 并计数。 */
int udp_recvfrom(int socket, IpAddress* src, uint16_t* src_port, void* buffer,
                 unsigned capacity, unsigned* out_len, unsigned timeout_polls);

/* IPv4 层在完成 IP 校验后调用（segment 含 UDP 头）。 */
void udp_input(const IpAddress& src, const IpAddress& dst, const void* segment,
               unsigned length);

/* 1 通过 / 0 失败 / -1 未初始化。无物理链路时只跑 loopback 用例。 */
int udp_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_UDP_H */

