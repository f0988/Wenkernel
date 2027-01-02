/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/udp6.h"

#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "net/checksum.h"

namespace wenkernel::net {
namespace {

struct Udp6Datagram {
    unsigned length;
    Ipv6Address src;
    uint16_t src_port;
    int scope_ifindex;
    uint8_t data[kUdp6MaxPayload];
};

struct Udp6Socket {
    bool used;
    uint16_t local_port;
    Udp6Datagram queue[kUdp6RxQueueDepth];
    unsigned head;
    unsigned tail;
    unsigned count;
};

Udp6Socket s_sockets[kMaxUdp6Sockets];
Udp6Stats s_stats;
bool s_initialized = false;
uint16_t s_ephemeral = 49152;

uint16_t udp6_checksum_raw(const Ipv6Address& src, const Ipv6Address& dst,
                           const void* segment, unsigned length) {
    return ipv6_pseudo_checksum(src, dst, kIpv6NextUdp, segment, length);
}

uint16_t udp6_checksum(const Ipv6Address& src, const Ipv6Address& dst,
                       const void* segment, unsigned length) {
    const uint16_t value = udp6_checksum_raw(src, dst, segment, length);
    /* IPv6 上 UDP 校验和为 0 表示「已计算且结果为 0」，必须写成 0xFFFF。 */
    return value == 0 ? 0xFFFF : value;
}

Udp6Socket* socket_at(int handle) {
    if (handle < 0 || handle >= static_cast<int>(kMaxUdp6Sockets)) return nullptr;
    Udp6Socket* socket = &s_sockets[handle];
    return socket->used ? socket : nullptr;
}

bool port_in_use(uint16_t port, int except) {
    for (unsigned i = 0; i < kMaxUdp6Sockets; ++i) {
        if (!s_sockets[i].used) continue;
        if (static_cast<int>(i) == except) continue;
        if (s_sockets[i].local_port == port) return true;
    }
    return false;
}

} // namespace

bool udp6_init() {
    memset(s_sockets, 0, sizeof(s_sockets));
    memset(&s_stats, 0, sizeof(s_stats));
    s_ephemeral = 49152;
    s_initialized = true;
    return true;
}

const Udp6Stats& udp6_stats() { return s_stats; }

int udp6_open() {
    if (!s_initialized) return kNetErrNoDev;
    for (unsigned i = 0; i < kMaxUdp6Sockets; ++i) {
        if (s_sockets[i].used) continue;
        memset(&s_sockets[i], 0, sizeof(Udp6Socket));
        s_sockets[i].used = true;
        return static_cast<int>(i);
    }
    return kNetErrNoBufs;
}

int udp6_bind(int handle, uint16_t port) {
    Udp6Socket* socket = socket_at(handle);
    if (socket == nullptr) return kNetErrNoDev;
    if (port == 0) {
        for (unsigned attempt = 0; attempt < 16384; ++attempt) {
            const uint16_t candidate = s_ephemeral++;
            if (s_ephemeral < 49152) s_ephemeral = 49152;
            if (candidate == 0) continue;
            if (port_in_use(candidate, handle)) continue;
            socket->local_port = candidate;
            return 0;
        }
        return kNetErrEaddrinuse;
    }
    if (port_in_use(port, handle)) return kNetErrEaddrinuse;
    socket->local_port = port;
    return 0;
}

int udp6_close(int handle) {
    Udp6Socket* socket = socket_at(handle);
    if (socket == nullptr) return kNetErrNoDev;
    memset(socket, 0, sizeof(Udp6Socket));
    return 0;
}

unsigned udp6_socket_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxUdp6Sockets; ++i) {
        if (s_sockets[i].used) ++count;
    }
    return count;
}

uint16_t udp6_local_port(int handle) {
    Udp6Socket* socket = socket_at(handle);
    return socket == nullptr ? 0 : socket->local_port;
}

bool udp6_readable(int handle) {
    Udp6Socket* socket = socket_at(handle);
    return socket != nullptr && socket->count != 0;
}

int udp6_sendto(int handle, const Ipv6Address& dst, uint16_t dst_port,
                const void* data, unsigned length, int scope_ifindex) {
    if (!s_initialized) return kNetErrNoDev;
    Udp6Socket* socket = socket_at(handle);
    if (socket == nullptr || data == nullptr) return kNetErrNoDev;
    if (length > kUdp6MaxPayload) return kNetErrEmsgsize;
    if (dst_port == 0) return kNetErrInval;
    if (ipv6_is_zero(dst)) return kNetErrInval;
    if (socket->local_port == 0) {
        const int bound = udp6_bind(handle, 0);
        if (bound < 0) return bound;
    }

    Ipv6Address src{};
    int ifindex = -1;
    const int selected = ipv6_select_source(dst, scope_ifindex, &src, &ifindex);
    if (selected < 0) return selected;

    unsigned char segment[8 + kUdp6MaxPayload];
    Udp6Header header{};
    header.src_port = to_be16(socket->local_port);
    header.dst_port = to_be16(dst_port);
    header.length = to_be16(static_cast<uint16_t>(8 + length));
    header.checksum = 0;
    memcpy(segment, &header, sizeof(header));
    if (length != 0) memcpy(segment + sizeof(header), data, length);
    const unsigned total = 8 + length;

    const uint16_t checksum = udp6_checksum(src, dst, segment, total);
    /* 校验和字段按网络字节序落盘（本机小端时不能直接 memcpy）。 */
    segment[6] = static_cast<unsigned char>(checksum >> 8);
    segment[7] = static_cast<unsigned char>(checksum & 0xFFu);

    const int sent = ipv6_send_from(src, dst, kIpv6NextUdp, segment, total,
                                    ifindex);
    if (sent < 0) return sent;
    s_stats.sent++;
    return 0;
}

int udp6_recvfrom(int handle, Ipv6Address* src, uint16_t* src_port,
                  int* out_scope, void* buffer, unsigned capacity,
                  unsigned* out_len, unsigned timeout_polls) {
    if (!s_initialized) return kNetErrNoDev;
    Udp6Socket* socket = socket_at(handle);
    if (socket == nullptr) return kNetErrNoDev;
    if (buffer == nullptr && capacity != 0) return kNetErrInval;
    if (out_len != nullptr) *out_len = 0;
    if (socket->count == 0 && timeout_polls == 0) return kNetErrAgain;

    for (unsigned i = 0; i < timeout_polls && socket->count == 0; ++i) {
        poll();
        __asm__ volatile("pause");
    }
    if (socket->count == 0) {
        if (timeout_polls <= 1) return kNetErrAgain;
        s_stats.timeouts++;
        return kNetErrEtimedout;
    }

    const Udp6Datagram& datagram = socket->queue[socket->head];
    const unsigned copied = datagram.length < capacity ? datagram.length
                                                       : capacity;
    if (copied != 0) memcpy(buffer, datagram.data, copied);
    if (src != nullptr) *src = datagram.src;
    if (src_port != nullptr) *src_port = datagram.src_port;
    if (out_scope != nullptr) *out_scope = datagram.scope_ifindex;
    if (out_len != nullptr) *out_len = datagram.length;
    socket->head = (socket->head + 1) % kUdp6RxQueueDepth;
    socket->count--;
    return 0;
}

void udp6_input(const Ipv6Address& src, const Ipv6Address& dst,
                const void* segment, unsigned length, int scope_ifindex) {
    if (!s_initialized || segment == nullptr || length < sizeof(Udp6Header)) {
        s_stats.invalid++;
        return;
    }
    Udp6Header header{};
    memcpy(&header, segment, sizeof(header));
    const uint16_t udp_len = from_be16(header.length);
    if (udp_len < sizeof(Udp6Header) || udp_len > length) {
        s_stats.invalid++;
        return;
    }
    const uint16_t want = udp6_checksum_raw(src, dst, segment, udp_len);
    if (want != 0) {
        s_stats.checksum_errors++;
        return;
    }
    const uint16_t dst_port = from_be16(header.dst_port);
    Udp6Socket* target = nullptr;
    for (unsigned i = 0; i < kMaxUdp6Sockets; ++i) {
        if (!s_sockets[i].used) continue;
        if (s_sockets[i].local_port == dst_port) {
            target = &s_sockets[i];
            break;
        }
    }
    if (target == nullptr) {
        s_stats.no_port++;
        return;
    }
    const unsigned payload_len = udp_len - sizeof(Udp6Header);
    if (payload_len > kUdp6MaxPayload) {
        s_stats.invalid++;
        return;
    }
    if (target->count >= kUdp6RxQueueDepth) {
        s_stats.queue_drops++;
        return;
    }
    Udp6Datagram& slot = target->queue[target->tail];
    slot.length = payload_len;
    slot.src = src;
    slot.src_port = from_be16(header.src_port);
    slot.scope_ifindex = scope_ifindex;
    if (payload_len != 0) {
        memcpy(slot.data, static_cast<const uint8_t*>(segment) + sizeof(header),
               payload_len);
    }
    target->tail = (target->tail + 1) % kUdp6RxQueueDepth;
    target->count++;
    s_stats.received++;
}

#if WENKERNEL_SELFTEST
int udp6_selftest() {
    if (!s_initialized) return -1;
    const char* payload = "wenkernel-ipv6-udp";
    const unsigned payload_len = 14;

    const int server = udp6_open();
    const int client = udp6_open();
    if (server < 0 || client < 0) return 0;
    if (udp6_bind(server, 46000) != 0 || udp6_bind(client, 0) != 0) {
        udp6_close(server);
        udp6_close(client);
        return 0;
    }

    Ipv6Address loopback{};
    loopback.bytes[15] = 1; /* ::1 */
    const int sent = udp6_sendto(client, loopback, 46000, payload, payload_len,
                                 -1);
    unsigned char buffer[64];
    Ipv6Address src{};
    uint16_t src_port = 0;
    unsigned out_len = 0;
    const int received =
        sent == 0 ? udp6_recvfrom(server, &src, &src_port, nullptr, buffer,
                                  sizeof(buffer), &out_len, 2000)
                  : sent;
    bool ok = sent == 0 && received == 0 && out_len == payload_len &&
              memcmp(buffer, payload, payload_len) == 0 &&
              ipv6_is_loopback(src) && src_port == udp6_local_port(client);
    serial_write_str("[net] udp6 loopback -> ");
    serial_puts_line(ok ? "PASS" : "FAIL");

    udp6_close(server);
    udp6_close(client);
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net
