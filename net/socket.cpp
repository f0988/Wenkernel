/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "net/socket.h"

#include "config/serial.h"
#include "kernel/fs/poll_wq.h"
#include "kernel/lib/memory.h"
#include "net/icmp.h"
#include "net/ipv6.h"
#include "net/link.h"
#include "net/netlink.h"
#include "net/tcp.h"
#include "net/udp.h"
#include "net/udp6.h"
#include "net/unix.h"

namespace wenkernel::net {

namespace {

constexpr int kAfUnix = 1;
constexpr int kAfInet = 2;
constexpr int kAfInet6 = 10;
constexpr int kIpprotoIcmp = 1;
constexpr int kIpprotoTcp = 6;
constexpr int kIpprotoUdp = 17;
constexpr int kIpprotoIcmpv6 = 58;
constexpr int kErrAfNoSupport = -97;
constexpr int kErrProtoNoSupport = -93;
constexpr int kErrOpNotSupp = -95;
constexpr int kErrNotConn = -107;
constexpr int kErrDestAddrReq = -89;
constexpr int kErrIsConn = -106;
constexpr int kErrAddrNotAvail = -99;

struct UdpMeta {
    bool connected;
    IpAddress peer;
    uint16_t peer_port;
};

UdpMeta s_udp_meta[kMaxUdpSockets] = {};

/* M10.24：raw ICMP 的 connect 记录（port 无意义，恒 0）。 */
UdpMeta s_raw_meta[kMaxRawSockets] = {};

/* M35：IPv6 的 connect 记录。scope 为链路本地地址所需的接口索引，
 * 0 表示未指定（交给内核自动选路）。 */
struct Udp6Meta {
    bool connected;
    Ipv6Address peer;
    uint16_t peer_port;
    unsigned scope;
};

Udp6Meta s_udp6_meta[kMaxUdp6Sockets] = {};
Udp6Meta s_raw6_meta[kMaxIcmpv6Sockets] = {};

bool id_is_udp(int id) {
    return id >= kSocketUdpBase && id < kSocketUdpBase +
                                             static_cast<int>(kMaxUdpSockets);
}

bool id_is_tcp(int id) {
    return id >= kSocketTcpBase && id < kSocketTcpBase +
                                             static_cast<int>(kMaxTcpSockets);
}

bool id_is_unix(int id) {
    return id >= kSocketUnixBase && id < kSocketUnixBase +
                                             static_cast<int>(kMaxUnixSockets);
}

bool id_is_nl(int id) {
    return id >= kNetlinkBase && id < kNetlinkBase + kNetlinkMax;
}

bool id_is_raw(int id) {
    return id >= kSocketRawBase &&
           id < kSocketRawBase + static_cast<int>(kMaxRawSockets);
}

bool id_is_udp6(int id) {
    return id >= kSocketUdp6Base &&
           id < kSocketUdp6Base + static_cast<int>(kMaxUdp6Sockets);
}

bool id_is_raw6(int id) {
    return id >= kSocketRaw6Base &&
           id < kSocketRaw6Base + static_cast<int>(kMaxIcmpv6Sockets);
}

bool id_is_ipv6(int id) { return id_is_udp6(id) || id_is_raw6(id); }

int udp6_index(int id) {
    return id - kSocketUdp6Base;
}

int raw6_index(int id) {
    return id - kSocketRaw6Base;
}

Udp6Meta* udp6_meta(int id) {
    if (!id_is_udp6(id)) {
        return nullptr;
    }
    return &s_udp6_meta[udp6_index(id)];
}

Udp6Meta* raw6_meta(int id) {
    if (!id_is_raw6(id)) {
        return nullptr;
    }
    return &s_raw6_meta[raw6_index(id)];
}

int raw_index(int id) {
    return id - kSocketRawBase;
}

UdpMeta* raw_meta(int id) {
    if (!id_is_raw(id)) {
        return nullptr;
    }
    return &s_raw_meta[raw_index(id)];
}

int udp_index(int id) {
    return id - kSocketUdpBase;
}

int tcp_index(int id) {
    return id - kSocketTcpBase;
}

UdpMeta* udp_meta(int id) {
    if (!id_is_udp(id)) {
        return nullptr;
    }
    return &s_udp_meta[udp_index(id)];
}

} // namespace

int socket_create(int domain, int type, int protocol) {
    /* M10.19：NETLINK_ROUTE 由 netlink 层自己校验类型与槽位。 */
    if (domain == kAfNetlink) {
        return netlink_socket(type, protocol);
    }
    if (domain == kAfUnix) {
        /* M10.8：AF_UNIX 由 unix 层自己校验类型与槽位；protocol 由 Rust 层
         * 保证为 0。句柄已含 kSocketUnixBase，直接返回。 */
        return unix_socket(type);
    }
    if (domain == kAfInet6) {
        /* M35：AF_INET6 只提供 UDP6 与 raw ICMPv6；没有 TCP over IPv6。 */
        const int base_type6 = type & 0x0F;
        if (base_type6 == kSocketTypeStream) {
            return kErrProtoNoSupport;
        }
        if (base_type6 == kSocketTypeDgram) {
            if (protocol != 0 && protocol != kIpprotoUdp) {
                return kErrProtoNoSupport;
            }
            const int id6 = udp6_open();
            if (id6 < 0) {
                return id6;
            }
            memset(&s_udp6_meta[id6], 0, sizeof(s_udp6_meta[id6]));
            return kSocketUdp6Base + id6;
        }
        if (base_type6 == kSocketTypeRaw) {
            if (protocol != kIpprotoIcmpv6) {
                return kErrProtoNoSupport;
            }
            const int id6 = icmpv6_open();
            if (id6 < 0) {
                return id6;
            }
            memset(&s_raw6_meta[id6], 0, sizeof(s_raw6_meta[id6]));
            return kSocketRaw6Base + id6;
        }
        return kErrProtoNoSupport;
    }
    if (domain != kAfInet) {
        return kErrAfNoSupport;
    }
    const int base_type = type & 0x0F;
    if (base_type == kSocketTypeStream) {
        if (protocol != 0 && protocol != kIpprotoTcp) {
            return kErrProtoNoSupport;
        }
        const int id = tcp_open();
        return id < 0 ? id : kSocketTcpBase + id;
    }
    if (base_type == kSocketTypeDgram) {
        if (protocol != 0 && protocol != kIpprotoUdp) {
            return kErrProtoNoSupport;
        }
        const int id = udp_open();
        if (id < 0) {
            return id;
        }
        memset(&s_udp_meta[id], 0, sizeof(s_udp_meta[id]));
        return kSocketUdpBase + id;
    }
    if (base_type == kSocketTypeRaw) {
        /* M10.24：只认 IPPROTO_ICMP；Rust 层保证 protocol 过滤。 */
        if (protocol != kIpprotoIcmp) {
            return kErrProtoNoSupport;
        }
        const int id = icmp_open();
        if (id < 0) {
            return id;
        }
        memset(&s_raw_meta[id], 0, sizeof(s_raw_meta[id]));
        return kSocketRawBase + id;
    }
    return kErrProtoNoSupport;
}

int socket_bind(int id, const IpAddress& address, uint16_t port) {
    /* M10.8：IP 形态接口装不下 sockaddr_un 的路径名；AF_UNIX 走
     * wenkernel_net_unix_bind，Rust 层不会把 unix 句柄送到这里。 */
    if (id_is_unix(id)) {
        (void)address;
        (void)port;
        return kErrOpNotSupp;
    }
    if (id_is_raw(id)) {
        /* M10.24：raw 无端口概念，只校验地址可绑定。 */
        (void)port;
        if (!ip_is_zero(address) && !ipv4_is_local(address)) {
            return -99; /* EADDRNOTAVAIL */
        }
        return 0;
    }
    if (id_is_udp(id)) {
        if (!ip_is_zero(address) && !ipv4_is_local(address)) {
            return -99; /* EADDRNOTAVAIL */
        }
        return udp_bind(udp_index(id), port);
    }
    if (id_is_tcp(id)) {
        return tcp_bind(tcp_index(id), address, port);
    }
    return kNetErrInval;
}

int socket_connect(int id, const IpAddress& address, uint16_t port,
                   unsigned timeout_polls) {
    /* M10.6：socketpair 的一对端点出生即已连接，再 connect 报 EISCONN。 */
    if (id_is_unix(id)) {
        (void)address;
        (void)port;
        (void)timeout_polls;
        return kErrIsConn;
    }
    if (ip_is_zero(address) || port == 0) {
        return kNetErrInval;
    }
    if (id_is_udp(id)) {
        if (!ip_is_loopback(address) && net::link_up_count() == 0) {
            return kNetErrEnetdown;
        }
        UdpMeta* meta = udp_meta(id);
        if (meta == nullptr) {
            return kNetErrInval;
        }
        meta->connected = true;
        meta->peer = address;
        meta->peer_port = port;
        return 0;
    }
    if (id_is_raw(id)) {
        /* M10.24：raw 的 connect 只记录对端，供 send() 无地址发送。 */
        if (ip_is_zero(address)) {
            return kNetErrInval;
        }
        if (!ip_is_loopback(address) && net::link_up_count() == 0) {
            return kNetErrEnetdown;
        }
        UdpMeta* meta = raw_meta(id);
        if (meta == nullptr) {
            return kNetErrInval;
        }
        meta->connected = true;
        meta->peer = address;
        meta->peer_port = 0;
        return 0;
    }
    if (id_is_tcp(id)) {
        return tcp_connect(tcp_index(id), address, port, timeout_polls);
    }
    return kNetErrInval;
}

int socket_listen(int id, int backlog) {
    if (id_is_unix(id)) {
        return unix_listen(id, backlog);
    }
    if (!id_is_tcp(id)) {
        return kErrOpNotSupp;
    }
    return tcp_listen(tcp_index(id), backlog);
}

int socket_accept(int id, unsigned timeout_polls) {
    if (id_is_unix(id)) {
        /* IP 形态接口无处安放对端路径名；需要名字时走 wenkernel_net_unix_accept。 */
        return unix_accept(id, timeout_polls, nullptr, nullptr);
    }
    if (!id_is_tcp(id)) {
        return kErrOpNotSupp;
    }
    /* tcp_accept 返回 TCP 表内的裸下标，这里必须编码成 socket 句柄（与
     * socket_create 的 `kSocketTcpBase + id` 一致）。早前直接把它当句柄返回，
     * 调用方再拿它调 getpeername/recv 时 id_is_tcp() 为假，整个 accept 会以
     * -EINVAL 收场（`[selftest] sock fail: accepted >= 3`）。 */
    const int child = tcp_accept(tcp_index(id), timeout_polls);
    return child < 0 ? child : kSocketTcpBase + child;
}

int socket_send(int id, const void* data, unsigned length,
                unsigned timeout_polls) {
    if (id_is_unix(id)) {
        return unix_send(id, data, length, timeout_polls);
    }
    if (id_is_udp(id)) {
        UdpMeta* meta = udp_meta(id);
        if (meta == nullptr || !meta->connected) {
            return kErrDestAddrReq;
        }
        const int rc = udp_sendto(udp_index(id), meta->peer, meta->peer_port,
                                  data, length);
        return rc < 0 ? rc : static_cast<int>(length);
    }
    if (id_is_raw(id)) {
        UdpMeta* meta = raw_meta(id);
        if (meta == nullptr || !meta->connected) {
            return kErrDestAddrReq;
        }
        const int rc = icmp_sendto(raw_index(id), meta->peer, data, length);
        return rc < 0 ? rc : static_cast<int>(length);
    }
    if (id_is_udp6(id)) {
        Udp6Meta* meta = udp6_meta(id);
        if (meta == nullptr || !meta->connected) {
            return kErrDestAddrReq;
        }
        const int rc = udp6_sendto(udp6_index(id), meta->peer, meta->peer_port,
                                   data, length,
                                   meta->scope == 0 ? -1
                                                    : static_cast<int>(meta->scope));
        return rc < 0 ? rc : static_cast<int>(length);
    }
    if (id_is_raw6(id)) {
        Udp6Meta* meta = raw6_meta(id);
        if (meta == nullptr || !meta->connected) {
            return kErrDestAddrReq;
        }
        const int rc = icmpv6_sendto(raw6_index(id), meta->peer, data, length,
                                     meta->scope == 0
                                         ? -1
                                         : static_cast<int>(meta->scope));
        return rc < 0 ? rc : static_cast<int>(length);
    }
    if (id_is_tcp(id)) {
        return tcp_send(tcp_index(id), data, length, timeout_polls);
    }
    return kNetErrInval;
}

int socket_recv(int id, void* buffer, unsigned capacity, unsigned* out_len,
                unsigned timeout_polls) {
    if (id_is_unix(id)) {
        return unix_recv(id, buffer, capacity, out_len, timeout_polls, nullptr,
                         nullptr);
    }
    if (id_is_udp(id)) {
        /* Linux read() 对已 bind、未 connect 的 UDP socket 也可读；
         * 这里直接读队列，源地址由 recvfrom 路径负责。 */
        const int rc = udp_recvfrom(udp_index(id), nullptr, nullptr, buffer,
                                    capacity, out_len, timeout_polls);
        if (rc == 0 && out_len != nullptr && *out_len > capacity) {
            *out_len = capacity;
        }
        return rc;
    }
    if (id_is_raw(id)) {
        const int rc = icmp_recvfrom(raw_index(id), nullptr, buffer, capacity,
                                     out_len, timeout_polls);
        if (rc == 0 && out_len != nullptr && *out_len > capacity) {
            *out_len = capacity;
        }
        return rc;
    }
    if (id_is_udp6(id)) {
        const int rc = udp6_recvfrom(udp6_index(id), nullptr, nullptr, nullptr,
                                     buffer, capacity, out_len,
                                     timeout_polls);
        if (rc == 0 && out_len != nullptr && *out_len > capacity) {
            *out_len = capacity;
        }
        return rc;
    }
    if (id_is_raw6(id)) {
        const int rc = icmpv6_recvfrom(raw6_index(id), nullptr, nullptr, buffer,
                                       capacity, out_len, timeout_polls);
        if (rc == 0 && out_len != nullptr && *out_len > capacity) {
            *out_len = capacity;
        }
        return rc;
    }
    if (id_is_tcp(id)) {
        return tcp_recv(tcp_index(id), buffer, capacity, out_len,
                        timeout_polls);
    }
    return kNetErrInval;
}

int socket_sendto(int id, const IpAddress& address, uint16_t port,
                  const void* data, unsigned length, unsigned timeout_polls) {
    /* M10.6：已连接的 AF_UNIX 端点忽略目的地址，与 TCP 语义一致。 */
    if (id_is_unix(id)) {
        (void)address;
        (void)port;
        return unix_send(id, data, length, timeout_polls);
    }
    if (id_is_udp(id)) {
        if (ip_is_zero(address) || port == 0) {
            return kNetErrInval;
        }
        if (!ip_is_loopback(address) && net::link_up_count() == 0) {
            return kNetErrEnetdown;
        }
        const int rc = udp_sendto(udp_index(id), address, port, data, length);
        return rc < 0 ? rc : static_cast<int>(length);
    }
    if (id_is_raw(id)) {
        /* M10.24：raw sendto 忽略端口；地址为空走 connect 记录。 */
        (void)port;
        if (ip_is_zero(address)) {
            UdpMeta* meta = raw_meta(id);
            if (meta == nullptr || !meta->connected) {
                return kErrDestAddrReq;
            }
            const int rc = icmp_sendto(raw_index(id), meta->peer, data, length);
            return rc < 0 ? rc : static_cast<int>(length);
        }
        if (!ip_is_loopback(address) && net::link_up_count() == 0) {
            return kNetErrEnetdown;
        }
        const int rc = icmp_sendto(raw_index(id), address, data, length);
        return rc < 0 ? rc : static_cast<int>(length);
    }
    if (id_is_tcp(id)) {
        /* 已连接 TCP 忽略 sendto 的目的地址，与 Linux 语义一致。 */
        return tcp_send(tcp_index(id), data, length, timeout_polls);
    }
    return kNetErrInval;
}

int socket_recvfrom(int id, IpAddress* address, uint16_t* port, void* buffer,
                    unsigned capacity, unsigned* out_len,
                    unsigned timeout_polls) {
    /* M10.6：匿名对无对端地址可报，name 缓冲保持不动（Linux 对未绑定
     * AF_UNIX 也是空 sockaddr_un；这里由 Rust 层决定是否写 family 头）。 */
    if (id_is_unix(id)) {
        (void)address;
        (void)port;
        /* IP 形态接口无处安放源名字；需要名字时走 wenkernel_net_unix_recvfrom。 */
        return unix_recv(id, buffer, capacity, out_len, timeout_polls, nullptr,
                         nullptr);
    }
    if (id_is_udp(id)) {
        const int rc = udp_recvfrom(udp_index(id), address, port, buffer,
                                    capacity, out_len, timeout_polls);
        if (rc == 0 && out_len != nullptr && *out_len > capacity) {
            *out_len = capacity;
        }
        return rc;
    }
    if (id_is_raw(id)) {
        const int rc = icmp_recvfrom(raw_index(id), address, buffer, capacity,
                                     out_len, timeout_polls);
        if (rc == 0 && out_len != nullptr && *out_len > capacity) {
            *out_len = capacity;
        }
        if (rc == 0 && port != nullptr) {
            *port = 0; /* raw 无端口 */
        }
        return rc;
    }
    if (id_is_tcp(id)) {
        const int rc = tcp_recv(tcp_index(id), buffer, capacity, out_len,
                                timeout_polls);
        if (rc == 0) {
            (void)tcp_getpeername(tcp_index(id), address, port);
        }
        return rc;
    }
    return kNetErrInval;
}

int socket_shutdown(int id, int how) {
    if (id_is_unix(id)) {
        return unix_shutdown(id, how);
    }
    if (id_is_udp(id)) {
        if (how < 0 || how > 2) {
            return kNetErrInval;
        }
        UdpMeta* meta = udp_meta(id);
        return meta != nullptr && meta->connected ? 0 : kErrNotConn;
    }
    if (id_is_raw(id)) {
        if (how < 0 || how > 2) {
            return kNetErrInval;
        }
        UdpMeta* meta = raw_meta(id);
        return meta != nullptr && meta->connected ? 0 : kErrNotConn;
    }
    if (id_is_ipv6(id)) {
        if (how < 0 || how > 2) {
            return kNetErrInval;
        }
        Udp6Meta* meta = id_is_udp6(id) ? udp6_meta(id) : raw6_meta(id);
        return meta != nullptr && meta->connected ? 0 : kErrNotConn;
    }
    if (id_is_tcp(id)) {
        return tcp_shutdown(tcp_index(id), how);
    }
    return kNetErrInval;
}

int socket_close(int id) {
    if (id_is_nl(id)) {
        return netlink_close(id);
    }
    if (id_is_unix(id)) {
        return unix_close(id);
    }
    if (id_is_udp(id)) {
        memset(&s_udp_meta[udp_index(id)], 0,
               sizeof(s_udp_meta[udp_index(id)]));
        return udp_close(udp_index(id));
    }
    if (id_is_raw(id)) {
        memset(&s_raw_meta[raw_index(id)], 0,
               sizeof(s_raw_meta[raw_index(id)]));
        return icmp_close(raw_index(id));
    }
    if (id_is_udp6(id)) {
        memset(&s_udp6_meta[udp6_index(id)], 0,
               sizeof(s_udp6_meta[udp6_index(id)]));
        return udp6_close(udp6_index(id));
    }
    if (id_is_raw6(id)) {
        memset(&s_raw6_meta[raw6_index(id)], 0,
               sizeof(s_raw6_meta[raw6_index(id)]));
        return icmpv6_close(raw6_index(id));
    }
    if (id_is_tcp(id)) {
        return tcp_close(tcp_index(id));
    }
    return kNetErrInval;
}

int socket_getsockname(int id, IpAddress* address, uint16_t* port) {
    /* M10.6：匿名 AF_UNIX 未绑定路径名；Rust 层对 unix 句柄直接合成
     * 空 sockaddr_un（family 头 + 空 sun_path），不走本接口。 */
    if (id_is_unix(id)) {
        return kErrOpNotSupp;
    }
    if (id_is_udp(id)) {
        if (address != nullptr) {
            *address = IpAddress{};
        }
        if (port != nullptr) {
            *port = udp_local_port(udp_index(id));
        }
        return 0;
    }
    if (id_is_raw(id)) {
        if (address != nullptr) {
            *address = IpAddress{};
        }
        if (port != nullptr) {
            *port = 0;
        }
        return 0;
    }
    if (id_is_tcp(id)) {
        return tcp_getsockname(tcp_index(id), address, port);
    }
    return kNetErrInval;
}

int socket_getpeername(int id, IpAddress* address, uint16_t* port) {
    /* M10.6：同 getsockname，匿名对的对端地址由 Rust 层合成空 sockaddr_un。 */
    if (id_is_unix(id)) {
        (void)address;
        (void)port;
        return kErrOpNotSupp;
    }
    if (id_is_udp(id)) {
        UdpMeta* meta = udp_meta(id);
        if (meta == nullptr || !meta->connected) {
            return kErrNotConn;
        }
        if (address != nullptr) {
            *address = meta->peer;
        }
        if (port != nullptr) {
            *port = meta->peer_port;
        }
        return 0;
    }
    if (id_is_raw(id)) {
        UdpMeta* meta = raw_meta(id);
        if (meta == nullptr || !meta->connected) {
            return kErrNotConn;
        }
        if (address != nullptr) {
            *address = meta->peer;
        }
        if (port != nullptr) {
            *port = 0;
        }
        return 0;
    }
    if (id_is_tcp(id)) {
        return tcp_getpeername(tcp_index(id), address, port);
    }
    return kNetErrInval;
}

int socket_poll(int id, unsigned events) {
    if (id_is_nl(id)) {
        return netlink_poll(id, events);
    }
    if (id_is_unix(id)) {
        return unix_poll(id, events);
    }
    if (id_is_udp(id)) {
        int revents = 0;
        if ((events & 0x01u) != 0 && udp_readable(udp_index(id))) {
            revents |= 0x01;
        }
        if ((events & 0x04u) != 0) {
            revents |= 0x04;
        }
        return revents;
    }
    if (id_is_raw(id)) {
        int revents = 0;
        if ((events & 0x01u) != 0 && icmp_readable(raw_index(id))) {
            revents |= 0x01;
        }
        if ((events & 0x04u) != 0) {
            revents |= 0x04;
        }
        return revents;
    }
    if (id_is_udp6(id)) {
        int revents = 0;
        if ((events & 0x01u) != 0 && udp6_readable(udp6_index(id))) {
            revents |= 0x01;
        }
        if ((events & 0x04u) != 0) {
            revents |= 0x04;
        }
        return revents;
    }
    if (id_is_raw6(id)) {
        int revents = 0;
        if ((events & 0x01u) != 0 && icmpv6_readable(raw6_index(id))) {
            revents |= 0x01;
        }
        if ((events & 0x04u) != 0) {
            revents |= 0x04;
        }
        return revents;
    }
    if (id_is_tcp(id)) {
        return tcp_poll_events(tcp_index(id), events);
    }
    return 0x20;
}

unsigned socket_count() {
    return udp_socket_count() + tcp_socket_count() + unix_socket_count() +
           icmp_socket_count() + udp6_socket_count() + icmpv6_socket_count() +
           static_cast<unsigned>(netlink_count());
}

int socket_socketpair(int type, int out_ids[2]) {
    return unix_socketpair(type, out_ids);
}

/* M35：AF_INET6 的 bind/connect/sendto/recvfrom/名字查询。IPv6 地址按
 * 16 字节原样传递；scope 为 0 表示未指定（自动选路）。 */
int socket_bind6(int id, const Ipv6Address& address, uint16_t port,
                 unsigned scope) {
    (void)scope;
    if (id_is_raw6(id)) {
        if (!ipv6_is_zero(address) && !ipv6_is_local(address)) {
            return kErrAddrNotAvail;
        }
        return 0;
    }
    if (id_is_udp6(id)) {
        if (!ipv6_is_zero(address) && !ipv6_is_local(address)) {
            return kErrAddrNotAvail;
        }
        return udp6_bind(udp6_index(id), port);
    }
    return kNetErrInval;
}

int socket_connect6(int id, const Ipv6Address& address, uint16_t port,
                    unsigned scope, unsigned timeout_polls) {
    (void)timeout_polls;
    Udp6Meta* meta = id_is_udp6(id) ? udp6_meta(id) : raw6_meta(id);
    if (meta == nullptr) {
        return kNetErrInval;
    }
    if (ipv6_is_zero(address)) {
        return kNetErrInval;
    }
    if (id_is_udp6(id) && port == 0) {
        return kNetErrInval;
    }
    if (!ipv6_is_loopback(address) && link_up_count() == 0) {
        return kNetErrEnetdown;
    }
    meta->connected = true;
    meta->peer = address;
    meta->peer_port = id_is_udp6(id) ? port : 0;
    meta->scope = scope;
    return 0;
}

int socket_sendto6(int id, const Ipv6Address& address, uint16_t port,
                   unsigned scope, const void* data, unsigned length,
                   unsigned timeout_polls) {
    (void)timeout_polls;
    const int scope_index = scope == 0 ? -1 : static_cast<int>(scope);
    if (id_is_udp6(id)) {
        if (ipv6_is_zero(address)) {
            return kErrDestAddrReq;
        }
        if (port == 0) {
            return kNetErrInval;
        }
        const int rc = udp6_sendto(udp6_index(id), address, port, data, length,
                                   scope_index);
        return rc < 0 ? rc : static_cast<int>(length);
    }
    if (id_is_raw6(id)) {
        Ipv6Address dst = address;
        Udp6Meta* meta = raw6_meta(id);
        if (ipv6_is_zero(dst)) {
            if (meta == nullptr || !meta->connected) {
                return kErrDestAddrReq;
            }
            dst = meta->peer;
        }
        const int rc = icmpv6_sendto(raw6_index(id), dst, data, length,
                                     scope_index);
        return rc < 0 ? rc : static_cast<int>(length);
    }
    return kNetErrInval;
}

int socket_recvfrom6(int id, Ipv6Address* address, uint16_t* port,
                     unsigned* scope, void* buffer, unsigned capacity,
                     unsigned* out_len, unsigned timeout_polls) {
    int scope_value = -1;
    if (id_is_udp6(id)) {
        const int rc = udp6_recvfrom(udp6_index(id), address, port,
                                     &scope_value, buffer, capacity, out_len,
                                     timeout_polls);
        if (rc == 0) {
            if (out_len != nullptr && *out_len > capacity) {
                *out_len = capacity;
            }
            if (scope != nullptr) {
                *scope = scope_value >= 0
                             ? static_cast<unsigned>(scope_value)
                             : 0;
            }
        }
        return rc;
    }
    if (id_is_raw6(id)) {
        const int rc = icmpv6_recvfrom(raw6_index(id), address, &scope_value,
                                       buffer, capacity, out_len,
                                       timeout_polls);
        if (rc == 0) {
            if (out_len != nullptr && *out_len > capacity) {
                *out_len = capacity;
            }
            if (port != nullptr) {
                *port = 0;
            }
            if (scope != nullptr) {
                *scope = scope_value >= 0
                             ? static_cast<unsigned>(scope_value)
                             : 0;
            }
        }
        return rc;
    }
    return kNetErrInval;
}

int socket_getsockname6(int id, Ipv6Address* address, uint16_t* port,
                        unsigned* scope) {
    if (id_is_udp6(id)) {
        if (address != nullptr) {
            *address = Ipv6Address{};
        }
        if (port != nullptr) {
            *port = udp6_local_port(udp6_index(id));
        }
        if (scope != nullptr) {
            *scope = 0;
        }
        return 0;
    }
    if (id_is_raw6(id)) {
        if (address != nullptr) {
            *address = Ipv6Address{};
        }
        if (port != nullptr) {
            *port = 0;
        }
        if (scope != nullptr) {
            *scope = 0;
        }
        return 0;
    }
    return kNetErrInval;
}

int socket_getpeername6(int id, Ipv6Address* address, uint16_t* port,
                        unsigned* scope) {
    Udp6Meta* meta = id_is_udp6(id) ? udp6_meta(id) : raw6_meta(id);
    if (meta == nullptr) {
        return kNetErrInval;
    }
    if (!meta->connected) {
        return kErrNotConn;
    }
    if (address != nullptr) {
        *address = meta->peer;
    }
    if (port != nullptr) {
        *port = meta->peer_port;
    }
    if (scope != nullptr) {
        *scope = meta->scope;
    }
    return 0;
}

namespace {

int s_echo_listener = -1;
int s_echo_client = -1;
uint8_t s_echo_buffer[4096];

} // namespace

int socket_echo_start(uint16_t port) {
    if (s_echo_listener >= 0) {
        return s_echo_listener;
    }
    const int listener = socket_create(kAfInet, kSocketTypeStream, kIpprotoTcp);
    if (listener < 0) {
        return listener;
    }
    const IpAddress any{};
    int rc = socket_bind(listener, any, port);
    if (rc == 0) {
        rc = socket_listen(listener, 1);
    }
    if (rc < 0) {
        (void)socket_close(listener);
        return rc;
    }
    s_echo_listener = listener;
    return listener;
}

void socket_echo_poll() {
    if (s_echo_listener < 0) {
        return;
    }
    tcp_poll();

    if (s_echo_client < 0) {
        const int client = socket_accept(s_echo_listener, 0);
        if (client >= 0) {
            s_echo_client = client;
            serial_puts_line("[net] tcp echo: connection accepted");
        }
        return;
    }

    unsigned received = 0;
    const int rc = socket_recv(s_echo_client, s_echo_buffer,
                               sizeof(s_echo_buffer), &received, 0);
    if (rc < 0) {
        if (rc == kNetErrAgain) {
            return;
        }
        serial_write_str("[net] tcp echo: connection reset/error ");
        serial_write_dec(static_cast<unsigned long long>(-rc));
        serial_write_str("\r\n");
        (void)socket_close(s_echo_client);
        s_echo_client = -1;
        return;
    }
    if (received == 0) {
        serial_puts_line("[net] tcp echo: peer closed, connection closed");
        (void)socket_close(s_echo_client);
        s_echo_client = -1;
        return;
    }

    const int sent = socket_send(s_echo_client, s_echo_buffer, received, 0);
    if (sent < 0) {
        serial_write_str("[net] tcp echo: send failed ");
        serial_write_dec(static_cast<unsigned long long>(-sent));
        serial_write_str("\r\n");
        (void)socket_close(s_echo_client);
        s_echo_client = -1;
    }
}

} // namespace wenkernel::net

extern "C" {

long wenkernel_net_socket(long domain, long type, long protocol) {
    return wenkernel::net::socket_create(static_cast<int>(domain),
                                     static_cast<int>(type),
                                     static_cast<int>(protocol));
}

long wenkernel_net_socketpair(long type, long* out_id0, long* out_id1) {
    if (out_id0 == nullptr || out_id1 == nullptr) {
        return -22; /* EINVAL */
    }
    int ids[2] = {-1, -1};
    const int rc = wenkernel::net::socket_socketpair(static_cast<int>(type), ids);
    if (rc != 0) {
        return rc;
    }
    *out_id0 = ids[0];
    *out_id1 = ids[1];
    return 0;
}

long wenkernel_net_close(long id) {
    return wenkernel::net::socket_close(static_cast<int>(id));
}

long wenkernel_net_bind(long id, unsigned address, unsigned short port) {
    return wenkernel::net::socket_bind(static_cast<int>(id),
                                   wenkernel::net::ip_from_host(address),
                                   static_cast<uint16_t>(port));
}

long wenkernel_net_connect(long id, unsigned address, unsigned short port,
                       unsigned timeout_polls) {
    return wenkernel::net::socket_connect(
        static_cast<int>(id), wenkernel::net::ip_from_host(address),
        static_cast<uint16_t>(port), timeout_polls);
}

long wenkernel_net_listen(long id, long backlog) {
    return wenkernel::net::socket_listen(static_cast<int>(id),
                                     static_cast<int>(backlog));
}

long wenkernel_net_accept(long id, unsigned timeout_polls) {
    return wenkernel::net::socket_accept(static_cast<int>(id), timeout_polls);
}

/* ---- M10.8：AF_UNIX 路径名形态（地址字节由 Rust 层从 sockaddr_un 剥出） ---- */

long wenkernel_net_unix_bind(long id, const char* path, long path_len) {
    return wenkernel::net::unix_bind(static_cast<int>(id), path,
                                 static_cast<unsigned>(path_len));
}

long wenkernel_net_unix_connect(long id, const char* path, long path_len) {
    return wenkernel::net::unix_connect(static_cast<int>(id), path,
                                    static_cast<unsigned>(path_len));
}

long wenkernel_net_unix_accept(long id, unsigned timeout_polls,
                           char* out_peer_path, unsigned* out_peer_len) {
    return wenkernel::net::unix_accept(static_cast<int>(id), timeout_polls,
                                   out_peer_path, out_peer_len);
}

long wenkernel_net_unix_sendto(long id, const char* path, long path_len,
                           const void* data, unsigned length,
                           unsigned timeout_polls) {
    return wenkernel::net::unix_sendto_name(static_cast<int>(id), path,
                                        static_cast<unsigned>(path_len), data,
                                        length, timeout_polls);
}

long wenkernel_net_unix_recvfrom(long id, char* out_src_path,
                             unsigned* out_src_len, void* buffer,
                             unsigned capacity, unsigned* out_len,
                             unsigned timeout_polls) {
    return wenkernel::net::unix_recv(static_cast<int>(id), buffer, capacity,
                                 out_len, timeout_polls, out_src_path,
                                 out_src_len);
}

long wenkernel_net_unix_getsockname(long id, char* out_path, unsigned* out_len) {
    return wenkernel::net::unix_getsockname(static_cast<int>(id), out_path,
                                        out_len);
}

long wenkernel_net_unix_getpeername(long id, char* out_path, unsigned* out_len) {
    return wenkernel::net::unix_getpeername(static_cast<int>(id), out_path,
                                        out_len);
}

/* ---- M28：SCM_RIGHTS / SCM_CREDENTIALS ---- */

long wenkernel_net_unix_send_scm(long id, const void* data, unsigned length,
                                 void* const* fds, unsigned nfds, int has_cred,
                                 unsigned cred_pid, unsigned cred_uid,
                                 unsigned cred_gid, unsigned timeout_polls) {
    return wenkernel::net::unix_send_scm(
        static_cast<int>(id), data, length, fds, nfds, has_cred, cred_pid,
        cred_uid, cred_gid, timeout_polls);
}

long wenkernel_net_unix_sendto_scm(long id, const char* path, long path_len,
                                   const void* data, unsigned length,
                                   void* const* fds, unsigned nfds,
                                   int has_cred, unsigned cred_pid,
                                   unsigned cred_uid, unsigned cred_gid,
                                   unsigned timeout_polls) {
    return wenkernel::net::unix_sendto_scm(
        static_cast<int>(id), path, static_cast<unsigned>(path_len), data,
        length, fds, nfds, has_cred, cred_pid, cred_uid, cred_gid,
        timeout_polls);
}

long wenkernel_net_unix_recv_scm(long id, void* buffer, unsigned capacity,
                                 unsigned* out_len, void** out_fds,
                                 unsigned max_fds, unsigned* out_nfds,
                                 int* out_has_cred, unsigned* out_cred_pid,
                                 unsigned* out_cred_uid,
                                 unsigned* out_cred_gid,
                                 unsigned timeout_polls, char* out_src_path,
                                 unsigned* out_src_len) {
    return wenkernel::net::unix_recv_scm(
        static_cast<int>(id), buffer, capacity, out_len, out_fds, max_fds,
        out_nfds, out_has_cred, out_cred_pid, out_cred_uid, out_cred_gid,
        timeout_polls, out_src_path, out_src_len);
}

long wenkernel_net_unix_set_passcred(long id, int on) {
    return wenkernel::net::unix_set_passcred(static_cast<int>(id), on);
}

long wenkernel_net_unix_peercred(long id, unsigned* pid, unsigned* uid,
                                 unsigned* gid) {
    return wenkernel::net::unix_peercred(static_cast<int>(id), pid, uid, gid);
}

long wenkernel_net_unix_type(long id) {
    return wenkernel::net::unix_socket_type(static_cast<int>(id));
}

long wenkernel_net_unix_listening(long id) {
    return wenkernel::net::unix_is_listening(static_cast<int>(id));
}

long wenkernel_net_nl_bind(long id, unsigned pid, unsigned groups) {
    return wenkernel::net::netlink_bind(static_cast<int>(id), pid, groups);
}

long wenkernel_net_nl_getsockname(long id, unsigned* pid, unsigned* groups) {
    return wenkernel::net::netlink_getsockname(static_cast<int>(id), pid, groups);
}

long wenkernel_net_nl_add_membership(long id, unsigned group, int add) {
    return wenkernel::net::netlink_add_membership(static_cast<int>(id), group, add);
}

long wenkernel_net_nl_send(long id, const void* data, unsigned length,
                       unsigned timeout_polls) {
    return wenkernel::net::netlink_send(static_cast<int>(id), data, length,
                                    timeout_polls);
}

long wenkernel_net_nl_recv(long id, void* buffer, unsigned capacity,
                       unsigned* out_len, unsigned timeout_polls) {
    return wenkernel::net::netlink_recv(static_cast<int>(id), buffer, capacity,
                                    out_len, timeout_polls);
}

long wenkernel_net_send(long id, const void* data, unsigned length,
                     unsigned timeout_polls) {
    return wenkernel::net::socket_send(static_cast<int>(id), data, length,
                                   timeout_polls);
}

void wenkernel_net_tcp_send_cancel(long id) {
    if (wenkernel::net::id_is_tcp(static_cast<int>(id))) {
        wenkernel::net::tcp_send_cancel(wenkernel::net::tcp_index(id));
    }
}

long wenkernel_net_recv(long id, void* buffer, unsigned capacity,
                    unsigned* out_len, unsigned timeout_polls) {
    return wenkernel::net::socket_recv(static_cast<int>(id), buffer, capacity,
                                   out_len, timeout_polls);
}

long wenkernel_net_sendto(long id, unsigned address, unsigned short port,
                      const void* data, unsigned length,
                      unsigned timeout_polls) {
    return wenkernel::net::socket_sendto(
        static_cast<int>(id), wenkernel::net::ip_from_host(address),
        static_cast<uint16_t>(port), data, length, timeout_polls);
}

long wenkernel_net_recvfrom(long id, unsigned* address, unsigned short* port,
                        void* buffer, unsigned capacity, unsigned* out_len,
                        unsigned timeout_polls) {
    wenkernel::net::IpAddress src{};
    uint16_t src_port = 0;
    const long rc = wenkernel::net::socket_recvfrom(
        static_cast<int>(id), &src, &src_port, buffer, capacity, out_len,
        timeout_polls);
    if (rc == 0) {
        if (address != nullptr) {
            *address = wenkernel::net::ip_to_host(src);
        }
        if (port != nullptr) {
            *port = src_port;
        }
    }
    return rc;
}

long wenkernel_net_shutdown(long id, long how) {
    return wenkernel::net::socket_shutdown(static_cast<int>(id),
                                       static_cast<int>(how));
}

long wenkernel_net_getsockname(long id, unsigned* address, unsigned short* port) {
    wenkernel::net::IpAddress addr{};
    uint16_t local_port = 0;
    const long rc = wenkernel::net::socket_getsockname(
        static_cast<int>(id), &addr, &local_port);
    if (rc == 0) {
        if (address != nullptr) {
            *address = wenkernel::net::ip_to_host(addr);
        }
        if (port != nullptr) {
            *port = local_port;
        }
    }
    return rc;
}

long wenkernel_net_getpeername(long id, unsigned* address, unsigned short* port) {
    wenkernel::net::IpAddress addr{};
    uint16_t peer_port = 0;
    const long rc = wenkernel::net::socket_getpeername(
        static_cast<int>(id), &addr, &peer_port);
    if (rc == 0) {
        if (address != nullptr) {
            *address = wenkernel::net::ip_to_host(addr);
        }
        if (port != nullptr) {
            *port = peer_port;
        }
    }
    return rc;
}

long wenkernel_net_bind6(long id, const unsigned char* address,
                         unsigned short port, unsigned scope) {
    if (address == nullptr) {
        return wenkernel::net::kNetErrInval;
    }
    wenkernel::net::Ipv6Address addr{};
    memcpy(addr.bytes, address, wenkernel::net::kIpv6AddrLen);
    return wenkernel::net::socket_bind6(static_cast<int>(id), addr,
                                        static_cast<uint16_t>(port), scope);
}

long wenkernel_net_connect6(long id, const unsigned char* address,
                            unsigned short port, unsigned scope,
                            unsigned timeout_polls) {
    if (address == nullptr) {
        return wenkernel::net::kNetErrInval;
    }
    wenkernel::net::Ipv6Address addr{};
    memcpy(addr.bytes, address, wenkernel::net::kIpv6AddrLen);
    return wenkernel::net::socket_connect6(
        static_cast<int>(id), addr, static_cast<uint16_t>(port), scope,
        timeout_polls);
}

long wenkernel_net_sendto6(long id, const unsigned char* address,
                           unsigned short port, unsigned scope, const void* data,
                           unsigned length, unsigned timeout_polls) {
    if (address == nullptr) {
        return wenkernel::net::kNetErrInval;
    }
    wenkernel::net::Ipv6Address addr{};
    memcpy(addr.bytes, address, wenkernel::net::kIpv6AddrLen);
    return wenkernel::net::socket_sendto6(
        static_cast<int>(id), addr, static_cast<uint16_t>(port), scope, data,
        length, timeout_polls);
}

long wenkernel_net_recvfrom6(long id, unsigned char* address,
                             unsigned short* port, unsigned* scope,
                             void* buffer, unsigned capacity,
                             unsigned* out_len, unsigned timeout_polls) {
    wenkernel::net::Ipv6Address src{};
    uint16_t src_port = 0;
    unsigned src_scope = 0;
    const long rc = wenkernel::net::socket_recvfrom6(
        static_cast<int>(id), &src, &src_port, &src_scope, buffer, capacity,
        out_len, timeout_polls);
    if (rc == 0) {
        if (address != nullptr) {
            memcpy(address, src.bytes, wenkernel::net::kIpv6AddrLen);
        }
        if (port != nullptr) {
            *port = src_port;
        }
        if (scope != nullptr) {
            *scope = src_scope;
        }
    }
    return rc;
}

long wenkernel_net_getsockname6(long id, unsigned char* address,
                                unsigned short* port, unsigned* scope) {
    wenkernel::net::Ipv6Address addr{};
    uint16_t local_port = 0;
    unsigned local_scope = 0;
    const long rc = wenkernel::net::socket_getsockname6(
        static_cast<int>(id), &addr, &local_port, &local_scope);
    if (rc == 0) {
        if (address != nullptr) {
            memcpy(address, addr.bytes, wenkernel::net::kIpv6AddrLen);
        }
        if (port != nullptr) {
            *port = local_port;
        }
        if (scope != nullptr) {
            *scope = local_scope;
        }
    }
    return rc;
}

long wenkernel_net_getpeername6(long id, unsigned char* address,
                                unsigned short* port, unsigned* scope) {
    wenkernel::net::Ipv6Address addr{};
    uint16_t peer_port = 0;
    unsigned peer_scope = 0;
    const long rc = wenkernel::net::socket_getpeername6(
        static_cast<int>(id), &addr, &peer_port, &peer_scope);
    if (rc == 0) {
        if (address != nullptr) {
            memcpy(address, addr.bytes, wenkernel::net::kIpv6AddrLen);
        }
        if (port != nullptr) {
            *port = peer_port;
        }
        if (scope != nullptr) {
            *scope = peer_scope;
        }
    }
    return rc;
}

long wenkernel_net_socket_poll(long id, unsigned events) {
    return wenkernel::net::socket_poll(static_cast<int>(id), events);
}

void wenkernel_net_poll_once() {
    wenkernel::net::poll();
    wenkernel::net::tcp_poll();
    /* M23：网络栈推进后 socket 可能有新数据/可写，通知 epoll 等待者重扫。
     * 这是 socket 无异步 wake 点时的兜底唤醒（调用方每轮仍会调本函数）。 */
    wenkernel_poll_signal();
}

unsigned wenkernel_net_link_up_count() {
    return wenkernel::net::link_up_count();
}

} // extern "C"


