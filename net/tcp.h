/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_TCP_H
#define WENKERNEL_NET_TCP_H

#include "net/ipv4.h"

/* M9.7：最小 TCP 实现。
 *
 * 范围：AF_INET 主动/被动连接、三次握手、单段在途的停等发送、ACK
 * 累积确认、轮询重传、固定接收缓冲、FIN 半关闭、RST 与基础保活。
 * 不实现 SACK、窗口缩放、拥塞控制、IP 分片、TIME_WAIT 完整计时器；
 * 所有超时按 net::poll()/tcp_poll() 次数推进，不是墙钟。
 * M10.27/28/29：阻塞 recv/accept/connect/send 支持「单次试探」
 * （timeout_polls==1）——Rust 侧外层可中断等待（信号检查 + yield），
 * C 层每轮只推进一次协议栈后按结果返回；connect 以 connect_start +
 * kTcpConnectProbePolls 判真超时，send 以 send_resume 续传游标保
 * 幂等重入。 */

namespace wenkernel::net {

constexpr unsigned kMaxTcpSockets = 8;
constexpr unsigned kTcpRxCapacity = 4096;
constexpr unsigned kTcpDefaultMss = 536;
constexpr unsigned kTcpMaxData = 1460;
constexpr uint8_t kIpProtoTcp = 6;

enum TcpState {
    kTcpClosed = 0,
    kTcpListen,
    kTcpSynSent,
    kTcpSynReceived,
    kTcpEstablished,
    kTcpFinWait1,
    kTcpFinWait2,
    kTcpCloseWait,
    kTcpLastAck,
    kTcpTimeWait,
    kTcpClosing,
};

struct TcpStats {
    uint64_t sent;
    uint64_t received;
    uint64_t checksum_errors;
    uint64_t invalid;
    uint64_t no_socket;
    uint64_t resets;
    uint64_t retransmits;
    uint64_t timeouts;
    uint64_t connections;
    uint64_t accepts;
    uint64_t rx_dropped;
};

struct TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t data_offset;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} __attribute__((packed));

static_assert(sizeof(TcpHeader) == 20, "tcp header must be 20 bytes");

bool tcp_init();
const TcpStats& tcp_stats();

/* 句柄为 0..kMaxTcpSockets-1；-1 表示无效。 */
int tcp_open();
int tcp_bind(int socket, const IpAddress& address, uint16_t port);
int tcp_connect(int socket, const IpAddress& peer, uint16_t port,
                unsigned timeout_polls);
/* M10.29：可中断等待被信号/超时中止后清掉单次试探发送的续传游标
 * （send_resume），避免同一 socket 上的下一次 send 从旧偏移续传跳字节。
 * 未在进行中的发送为无害空操作。 */
void tcp_send_cancel(int socket);
int tcp_listen(int socket, int backlog);
int tcp_accept(int socket, unsigned timeout_polls);
int tcp_send(int socket, const void* data, unsigned length,
             unsigned timeout_polls);
int tcp_recv(int socket, void* buffer, unsigned capacity, unsigned* out_len,
             unsigned timeout_polls);
int tcp_shutdown(int socket, int how);
int tcp_close(int socket);
void tcp_abort(int socket);

int tcp_getsockname(int socket, IpAddress* address, uint16_t* port);
int tcp_getpeername(int socket, IpAddress* address, uint16_t* port);
unsigned tcp_socket_count();
TcpState tcp_state(int socket);
int tcp_poll_events(int socket, unsigned events);

/* IPv4 层在完成 IP 校验后调用（segment 含 TCP 头）。 */
void tcp_input(const IpAddress& src, const IpAddress& dst, const void* segment,
               unsigned length);

/* 推进重传/保活/超时计时器；由 socket 阻塞等待和自测调用。 */
void tcp_poll();

/* 1 通过 / 0 失败 / -1 未初始化。仅使用 loopback，不依赖物理网卡。 */
int tcp_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_TCP_H */

