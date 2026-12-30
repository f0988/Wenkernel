/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_UDP6_H
#define WENKERNEL_NET_UDP6_H

#include "net/ipv6.h"

/* M35：UDP over IPv6（UDP6）。
 *
 * 实现与 net/udp.cpp 对称，但端口空间与 UDP4 相互独立（Linux 双栈共享端口，
 * 这是已知偏差，见 docs/net.md）。单线程轮询模型：阻塞等待通过
 * net::poll() 推进。 */

namespace wenkernel::net {

constexpr unsigned kMaxUdp6Sockets = 8;
constexpr unsigned kUdp6RxQueueDepth = 4;
/* 1500 - 40(IPv6) - 8(UDP) = 1452；实际发送还受出口 MTU 限制。 */
constexpr unsigned kUdp6MaxPayload = 1452;

struct Udp6Header {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed));
static_assert(sizeof(Udp6Header) == 8, "UDP header must be 8 bytes");

struct Udp6Stats {
    uint64_t sent;
    uint64_t received;
    uint64_t checksum_errors;
    uint64_t no_port;
    uint64_t queue_drops;
    uint64_t timeouts;
    uint64_t invalid;
};

bool udp6_init();
const Udp6Stats& udp6_stats();

/* socket 句柄是 0..kMaxUdp6Sockets-1；-1 表示无效。 */
int udp6_open();
int udp6_bind(int socket, uint16_t port);
int udp6_close(int socket);
unsigned udp6_socket_count();
uint16_t udp6_local_port(int socket);
bool udp6_readable(int socket);

/* 发送一个数据报；socket 未绑定时自动绑定临时端口。scope_ifindex=-1
 * 表示自动选路。返回 0 或负 errno。 */
int udp6_sendto(int socket, const Ipv6Address& dst, uint16_t dst_port,
                const void* data, unsigned length, int scope_ifindex);

/* 接收一个数据报；timeout_polls=0 为非阻塞。成功返回 0，out_len 为真实
 * 长度（缓冲不足按 cap 截断）。 */
int udp6_recvfrom(int socket, Ipv6Address* src, uint16_t* src_port,
                  int* out_scope, void* buffer, unsigned capacity,
                  unsigned* out_len, unsigned timeout_polls);

/* IPv6 层在跳完扩展头后调用（segment 含 UDP 头）。scope_ifindex 为入帧
 * 接口，供接收方回包时复用。 */
void udp6_input(const Ipv6Address& src, const Ipv6Address& dst,
                const void* segment, unsigned length, int scope_ifindex);

/* 1 通过 / 0 失败 / -1 未初始化。loopback 用例不依赖物理链路。 */
int udp6_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_UDP6_H */
