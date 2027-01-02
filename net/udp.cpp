/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/udp.h"

#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "net/checksum.h"

namespace wenkernel::net {

namespace {

struct UdpDatagram {
    unsigned length;
    IpAddress src;
    uint16_t src_port;
    uint8_t data[kUdpMaxPayload];
};

struct UdpSocket {
    bool used;
    uint16_t local_port;
    UdpDatagram queue[kUdpRxQueueDepth];
    unsigned head;
    unsigned tail;
    unsigned count;
};

UdpSocket s_sockets[kMaxUdpSockets] = {};
UdpStats s_stats = {};
bool s_initialized = false;
uint32_t s_ephemeral = 0;

uint16_t udp_checksum_raw(const IpAddress& src, const IpAddress& dst,
                          const void* segment, unsigned length) {
    uint32_t sum = 0;
    sum = checksum_accumulate(sum, src.bytes, sizeof(src.bytes));
    sum = checksum_accumulate(sum, dst.bytes, sizeof(dst.bytes));
    sum += static_cast<uint32_t>(kIpProtoUdp);
    sum += length;
    sum = checksum_accumulate(sum, segment, length);
    return checksum_finish(sum);
}

uint16_t udp_checksum(const IpAddress& src, const IpAddress& dst,
                      const void* segment, unsigned length) {
    const uint16_t result = udp_checksum_raw(src, dst, segment, length);
    return result == 0 ? 0xFFFF : result;
}

uint16_t ip_checksum(const void* header, unsigned length) {
    return checksum_finish(checksum_accumulate(0, header, length));
}

bool bytes_equal(const void* a, const void* b, unsigned length) {
    const uint8_t* left = static_cast<const uint8_t*>(a);
    const uint8_t* right = static_cast<const uint8_t*>(b);
    for (unsigned i = 0; i < length; i++) {
        if (left[i] != right[i]) {
            return false;
        }
    }
    return true;
}

bool port_in_use(uint16_t port, int except_socket) {
    for (unsigned i = 0; i < kMaxUdpSockets; i++) {
        if (static_cast<int>(i) == except_socket) {
            continue;
        }
        if (s_sockets[i].used && s_sockets[i].local_port == port) {
            return true;
        }
    }
    return false;
}

UdpSocket* socket_at(int socket) {
    if (socket < 0 || static_cast<unsigned>(socket) >= kMaxUdpSockets) {
        return nullptr;
    }
    return s_sockets[socket].used ? &s_sockets[socket] : nullptr;
}

#if WENKERNEL_SELFTEST
void build_udp_test_frame(unsigned char* frame, const MacAddress& mac,
                          const IpAddress& src, const IpAddress& dst,
                          uint16_t src_port, uint16_t dst_port,
                          const void* payload, unsigned payload_len,
                          bool corrupt_udp_checksum) {
    memset(frame, 0, kEthHeaderLen + kIpv4HeaderLen + kUdpHeaderLen + payload_len);
    EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(frame);
    eth->dst = mac;
    eth->src = mac;
    eth->type = to_be16(kEtherTypeIpv4);

    Ipv4Header* ip = reinterpret_cast<Ipv4Header*>(frame + kEthHeaderLen);
    ip->version_ihl = 0x45;
    ip->total_len = to_be16(static_cast<uint16_t>(
        kIpv4HeaderLen + kUdpHeaderLen + payload_len));
    ip->id = to_be16(0x4321);
    ip->ttl = 64;
    ip->protocol = kIpProtoUdp;
    ip->src = src;
    ip->dst = dst;
    ip->checksum = to_be16(ip_checksum(ip, kIpv4HeaderLen));

    unsigned char* segment = frame + kEthHeaderLen + kIpv4HeaderLen;
    UdpHeader* udp = reinterpret_cast<UdpHeader*>(segment);
    udp->src_port = to_be16(src_port);
    udp->dst_port = to_be16(dst_port);
    udp->length = to_be16(static_cast<uint16_t>(kUdpHeaderLen + payload_len));
    udp->checksum = 0;
    if (payload_len != 0) {
        memcpy(segment + kUdpHeaderLen, payload, payload_len);
    }
    udp->checksum = to_be16(
        udp_checksum(src, dst, segment, kUdpHeaderLen + payload_len));
    if (corrupt_udp_checksum) {
        udp->checksum = static_cast<uint16_t>(udp->checksum ^ 0xFFFFu);
        if (udp->checksum == 0) {
            udp->checksum = 1;
        }
    }
    ip->checksum = 0;
    ip->checksum = to_be16(ip_checksum(ip, kIpv4HeaderLen));
}
#endif /* WENKERNEL_SELFTEST */

unsigned primary_physical_interface() {
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        NetInterface* iface = net::if_at(i);
        if (iface != nullptr && !iface->loopback && iface->link_up &&
            !iface->admin_down &&
            ipv4_config(i) != nullptr) {
            return i;
        }
    }
    return kMaxInterfaces;
}

} // namespace

bool udp_init() {
    memset(s_sockets, 0, sizeof(s_sockets));
    memset(&s_stats, 0, sizeof(s_stats));
    s_ephemeral = 0;
    s_initialized = true;
    return true;
}

const UdpStats& udp_stats() {
    return s_stats;
}

int udp_open() {
    if (!s_initialized) {
        return kNetErrInval;
    }
    for (unsigned i = 0; i < kMaxUdpSockets; i++) {
        if (!s_sockets[i].used) {
            memset(&s_sockets[i], 0, sizeof(s_sockets[i]));
            s_sockets[i].used = true;
            return static_cast<int>(i);
        }
    }
    return kNetErrNoBufs;
}

int udp_bind(int socket, uint16_t port) {
    UdpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    if (port == 0) {
        constexpr uint16_t kFirstEphemeral = 49152;
        constexpr uint32_t kEphemeralCount = 65536u - kFirstEphemeral;
        for (uint32_t i = 0; i < kEphemeralCount; i++) {
            const uint16_t candidate = static_cast<uint16_t>(
                kFirstEphemeral + (s_ephemeral++ % kEphemeralCount));
            if (!port_in_use(candidate, socket)) {
                port = candidate;
                break;
            }
        }
        if (port == 0) {
            return kNetErrEaddrinuse;
        }
    } else if (port_in_use(port, socket)) {
        return kNetErrEaddrinuse;
    }
    sock->local_port = port;
    return 0;
}

int udp_close(int socket) {
    UdpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    memset(sock, 0, sizeof(*sock));
    return 0;
}

unsigned udp_socket_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxUdpSockets; i++) {
        if (s_sockets[i].used) {
            count++;
        }
    }
    return count;
}

uint16_t udp_local_port(int socket) {
    UdpSocket* sock = socket_at(socket);
    return sock != nullptr ? sock->local_port : 0;
}

bool udp_readable(int socket) {
    UdpSocket* sock = socket_at(socket);
    return sock != nullptr && sock->count != 0;
}

int udp_sendto(int socket, const IpAddress& dst, uint16_t dst_port,
               const void* data, unsigned length) {
    UdpSocket* sock = socket_at(socket);
    if (sock == nullptr || (data == nullptr && length != 0) ||
        length > kUdpMaxPayload || dst_port == 0 || ip_is_zero(dst)) {
        return kNetErrInval;
    }
    if (sock->local_port == 0) {
        const int bound = udp_bind(socket, 0);
        if (bound < 0) {
            return bound;
        }
    }

    unsigned char segment[kUdpHeaderLen + kUdpMaxPayload];
    UdpHeader* udp = reinterpret_cast<UdpHeader*>(segment);
    udp->src_port = to_be16(sock->local_port);
    udp->dst_port = to_be16(dst_port);
    udp->length = to_be16(static_cast<uint16_t>(kUdpHeaderLen + length));
    udp->checksum = 0;
    if (length != 0) {
        memcpy(segment + kUdpHeaderLen, data, length);
    }
    const Ipv4Config* config = ipv4_config(primary_physical_interface());
    /* M10.20：广播目的（DHCPDISCOVER）允许接口未配置，源地址用 0.0.0.0
     * （Linux 同样从 0.0.0.0:68 发）。 */
    const bool bcast = ip_is_broadcast(dst);
    if (config == nullptr && !ip_is_loopback(dst) && !bcast) {
        return kNetErrEnetunreach;
    }
    const IpAddress src = ip_is_loopback(dst)
                              ? ip_from_host(0x7F000001u)
                              : (config != nullptr ? config->address
                                                   : IpAddress{});
    udp->checksum = to_be16(udp_checksum(src, dst, segment, kUdpHeaderLen + length));

    const int result = ipv4_send(dst, kIpProtoUdp, segment,
                                 kUdpHeaderLen + length);
    if (result < 0) {
        return result;
    }
    s_stats.sent++;
    return 0;
}

int udp_recvfrom(int socket, IpAddress* src, uint16_t* src_port, void* buffer,
                 unsigned capacity, unsigned* out_len, unsigned timeout_polls) {
    UdpSocket* sock = socket_at(socket);
    if (sock == nullptr || (buffer == nullptr && capacity != 0)) {
        return kNetErrInval;
    }

    if (sock->count == 0) {
        if (timeout_polls == 0) {
            return kNetErrAgain;
        }
        for (unsigned i = 0; i < timeout_polls && sock->count == 0; i++) {
            net::poll();
            __asm__ volatile("pause");
        }
        if (sock->count == 0) {
            /* M10.28：timeout_polls<=1 是 Rust 侧可中断等待（recv_wait_poll）
             * 的单次试探，返回 -EAGAIN 让外层 yield 后重试（tick 只在让出处
             * 推进，SIGALRM/ITIMER_REAL 才有机会触发）；只有多次自旋耗尽
             * 才算真正的超时。与 icmp_recvfrom 的 M10.27 语义一致。 */
            if (timeout_polls <= 1) {
                return kNetErrAgain;
            }
            s_stats.timeouts++;
            return kNetErrEtimedout;
        }
    }

    UdpDatagram& datagram = sock->queue[sock->head];
    const unsigned copied = datagram.length < capacity ? datagram.length : capacity;
    if (copied != 0) {
        memcpy(buffer, datagram.data, copied);
    }
    if (src != nullptr) {
        *src = datagram.src;
    }
    if (src_port != nullptr) {
        *src_port = datagram.src_port;
    }
    if (out_len != nullptr) {
        *out_len = datagram.length;
    }
    sock->head = (sock->head + 1) % kUdpRxQueueDepth;
    sock->count--;
    return 0;
}

void udp_input(const IpAddress& src, const IpAddress& dst, const void* segment,
               unsigned length) {
    if (!s_initialized || segment == nullptr || length < kUdpHeaderLen) {
        s_stats.invalid++;
        return;
    }
    UdpHeader header{};
    memcpy(&header, segment, sizeof(header));
    const unsigned udp_len = from_be16(header.length);
    if (udp_len < kUdpHeaderLen || udp_len > length) {
        s_stats.invalid++;
        return;
    }
    if (header.checksum != 0 &&
        udp_checksum_raw(src, dst, segment, udp_len) != 0) {
        s_stats.checksum_errors++;
        return;
    }

    const uint16_t dst_port = from_be16(header.dst_port);
    UdpSocket* target = nullptr;
    for (unsigned i = 0; i < kMaxUdpSockets; i++) {
        if (s_sockets[i].used && s_sockets[i].local_port == dst_port) {
            target = &s_sockets[i];
            break;
        }
    }
    if (target == nullptr) {
        s_stats.no_port++;
        return;
    }
    const unsigned payload_len = udp_len - kUdpHeaderLen;
    if (payload_len > kUdpMaxPayload) {
        s_stats.invalid++;
        return;
    }
    if (target->count >= kUdpRxQueueDepth) {
        s_stats.queue_drops++;
        return;
    }

    UdpDatagram& datagram = target->queue[target->tail];
    datagram.length = payload_len;
    datagram.src = src;
    datagram.src_port = from_be16(header.src_port);
    if (payload_len != 0) {
        memcpy(datagram.data,
               static_cast<const uint8_t*>(segment) + kUdpHeaderLen,
               payload_len);
    }
    target->tail = (target->tail + 1) % kUdpRxQueueDepth;
    target->count++;
    s_stats.received++;
}

#if WENKERNEL_SELFTEST
int udp_selftest() {
    if (!s_initialized) {
        return -1;
    }
    const unsigned lo = static_cast<unsigned>(net::if_find("lo"));
    NetInterface* lo_iface = net::if_at(lo);
    if (lo_iface == nullptr) {
        return 0;
    }

    bool ok = true;
    const int server = udp_open();
    const int client = udp_open();
    if (server < 0 || client < 0) {
        if (server >= 0) {
            udp_close(server);
        }
        if (client >= 0) {
            udp_close(client);
        }
        return 0;
    }
    constexpr uint16_t kServerPort = 45000;
    ok = ok && udp_bind(server, kServerPort) == 0;
    ok = ok && udp_bind(client, 0) == 0;

    const char payload[] = "wenkernel-udp-loopback";
    ok = ok && udp_sendto(client, ip_from_host(0x7F000001u), kServerPort,
                          payload, sizeof(payload)) == 0;

    unsigned char received[64];
    unsigned received_len = 0;
    IpAddress src{};
    uint16_t src_port = 0;
    ok = ok && udp_recvfrom(server, &src, &src_port, received,
                            sizeof(received), &received_len, 1000) == 0;
    ok = ok && received_len == sizeof(payload) &&
         bytes_equal(received, payload, sizeof(payload));
    ok = ok && ip_is_loopback(src) && src_port != 0;
    serial_write_str("[net] udp loopback -> ");
    serial_puts_line(ok ? "PASS" : "FAIL");

    /* UDP 校验和错误必须丢弃，且不能进入已绑定端口的队列。 */
    const uint64_t checksum_before = s_stats.checksum_errors;
    const unsigned queue_before = s_sockets[server].count;
    unsigned char frame[kEthHeaderLen + kIpv4HeaderLen + kUdpHeaderLen + 8];
    const char bad_payload[] = "bad-csum";
    build_udp_test_frame(frame, lo_iface->mac, ip_from_host(0x7F000001u),
                         ip_from_host(0x7F000001u), 12345, kServerPort,
                         bad_payload, sizeof(bad_payload) - 1, true);
    net::receive(lo, frame, sizeof(frame));
    const bool checksum_ok = s_stats.checksum_errors == checksum_before + 1 &&
                             s_sockets[server].count == queue_before;
    serial_write_str("[net] udp checksum drop -> ");
    serial_puts_line(checksum_ok ? "PASS" : "FAIL");
    ok = ok && checksum_ok;

    /* 接收超时：向未绑定端口发送后等待，应返回 -ETIMEDOUT 并计数。 */
    constexpr uint16_t kWaitPort = 45001;
    constexpr uint16_t kNoPort = 45002;
    const int waiter = udp_open();
    bool timeout_ok = waiter >= 0 && udp_bind(waiter, kWaitPort) == 0;
    if (timeout_ok) {
        const uint64_t timeouts_before = s_stats.timeouts;
        const char byte = 'x';
        timeout_ok = udp_sendto(client, ip_from_host(0x7F000001u), kNoPort,
                                &byte, 1) == 0;
        timeout_ok = timeout_ok &&
            udp_recvfrom(waiter, nullptr, nullptr, &received, sizeof(received),
                         nullptr, 100) == kNetErrEtimedout;
        timeout_ok = timeout_ok && s_stats.timeouts == timeouts_before + 1;
    }
    if (waiter >= 0) {
        udp_close(waiter);
    }
    serial_write_str("[net] udp recv timeout -> ");
    serial_puts_line(timeout_ok ? "PASS" : "FAIL");
    ok = ok && timeout_ok;

    /* QEMU user-net：向 10.0.2.3:53 发一个最小 DNS 查询并等待响应。
     * 这条路径覆盖 ARP -> IPv4 -> UDP 的真实网卡收发。 */
    const unsigned physical = primary_physical_interface();
    if (physical == kMaxInterfaces) {
        serial_puts_line("[net] udp qemu dns -> SKIP (no link)");
    } else {
        static const uint8_t kDnsQuery[] = {
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
            0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01};
        const IpAddress dns = ip_from_host(0x0A000203u); /* 10.0.2.3 */
        unsigned char response[256];
        unsigned response_len = 0;
        IpAddress response_src{};
        uint16_t response_port = 0;
        bool dns_ok = udp_sendto(client, dns, 53, kDnsQuery,
                                 sizeof(kDnsQuery)) == 0;
        dns_ok = dns_ok &&
            udp_recvfrom(client, &response_src, &response_port, response,
                         sizeof(response), &response_len, 2000000) == 0;
        dns_ok = dns_ok && response_len >= 12 &&
                 ip_equal(response_src, dns) && response_port == 53 &&
                 response[0] == 0x12 && response[1] == 0x34;
        serial_write_str("[net] udp qemu dns -> ");
        serial_puts_line(dns_ok ? "PASS" : "FAIL");
        ok = ok && dns_ok;
    }

    udp_close(server);
    udp_close(client);
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net

