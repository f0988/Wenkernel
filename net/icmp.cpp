/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/icmp.h"

#include "config/serial.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/memory.h"
#include "net/checksum.h"
#include "net/link.h"

/* M10.24：ICMP echo 代答 + SOCK_RAW(IPPROTO_ICMP) 收包队列。 */

namespace wenkernel::net {

namespace {

/* 收包记录：合成 IPv4 头 + ICMP 段（Linux raw socket 语义，ping 程序
 * 自己解析 IP 头取源地址与 TTL）。 */
struct RawDatagram {
    unsigned length; /* kIpv4HeaderLen + 段长 */
    uint8_t data[kIpv4HeaderLen + kIpv4MaxPayload];
};

struct RawSocket {
    bool used;
    RawDatagram queue[kRawRxQueueDepth];
    unsigned head;
    unsigned tail;
    unsigned count;
};

RawSocket s_sockets[kMaxRawSockets] = {};
IcmpStats s_stats = {};
bool s_initialized = false;

/* ICMP 校验和：整段累加（无伪头部）。返回 0 表示整段校验通过。 */
uint16_t icmp_checksum_raw(const void* segment, unsigned length) {
    return checksum_finish(checksum_accumulate(0, segment, length));
}

uint16_t icmp_checksum(const void* segment, unsigned length) {
    const uint16_t result = icmp_checksum_raw(segment, length);
    return result == 0 ? 0xFFFF : result;
}

RawSocket* socket_at(int socket) {
    if (socket < 0 || static_cast<unsigned>(socket) >= kMaxRawSockets) {
        return nullptr;
    }
    return s_sockets[socket].used ? &s_sockets[socket] : nullptr;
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

/* 把「合成 IP 头 + ICMP 段」投给所有打开的 raw socket（Linux 语义：
 * 每个 raw socket 各得一份副本，队列满则丢弃该 socket 的这份）。 */
void deliver_to_sockets(const IpAddress& src, const IpAddress& dst,
                        const void* segment, unsigned length) {
    if (length > kIpv4MaxPayload) {
        s_stats.invalid++;
        return;
    }
    uint8_t record[kIpv4HeaderLen + kIpv4MaxPayload];
    Ipv4Header* ip = reinterpret_cast<Ipv4Header*>(record);
    memset(record, 0, kIpv4HeaderLen + length);
    ip->version_ihl = 0x45;
    ip->total_len = to_be16(static_cast<uint16_t>(kIpv4HeaderLen + length));
    ip->ttl = 64;
    ip->protocol = kIpProtoIcmp;
    ip->src = src;
    ip->dst = dst;
    ip->checksum = to_be16(checksum_finish(
        checksum_accumulate(0, ip, kIpv4HeaderLen)));
    if (length != 0) {
        memcpy(record + kIpv4HeaderLen, segment, length);
    }

    for (unsigned i = 0; i < kMaxRawSockets; i++) {
        RawSocket* sock = &s_sockets[i];
        if (!sock->used) {
            continue;
        }
        if (sock->count >= kRawRxQueueDepth) {
            KDBG("net", "raw queue full: socket=%u drop", i);
            s_stats.queue_drops++;
            continue;
        }
        RawDatagram& datagram = sock->queue[sock->tail];
        datagram.length = kIpv4HeaderLen + length;
        memcpy(datagram.data, record, datagram.length);
        sock->tail = (sock->tail + 1) % kRawRxQueueDepth;
        sock->count++;
    }
    s_stats.received++;
}

/* ICMP 头：type/code/checksum。echo 族后接 id/seq/payload。 */
struct IcmpHeader {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
} __attribute__((packed));

/* 自测辅助：构造 loopback 以太网帧（IP 头 + ICMP echo request）。 */
#if WENKERNEL_SELFTEST
void build_icmp_test_frame(unsigned char* frame, const MacAddress& mac,
                           const IpAddress& src, const IpAddress& dst,
                           uint8_t type, const void* payload,
                           unsigned payload_len, bool corrupt_checksum) {
    const unsigned segment_len = kIcmpEchoHeaderLen + payload_len;
    memset(frame, 0, kEthHeaderLen + kIpv4HeaderLen + segment_len);
    EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(frame);
    eth->dst = mac;
    eth->src = mac;
    eth->type = to_be16(kEtherTypeIpv4);

    Ipv4Header* ip = reinterpret_cast<Ipv4Header*>(frame + kEthHeaderLen);
    ip->version_ihl = 0x45;
    ip->total_len =
        to_be16(static_cast<uint16_t>(kIpv4HeaderLen + segment_len));
    ip->id = to_be16(0x5678);
    ip->ttl = 64;
    ip->protocol = kIpProtoIcmp;
    ip->src = src;
    ip->dst = dst;
    ip->checksum = to_be16(checksum_finish(
        checksum_accumulate(0, ip, kIpv4HeaderLen)));

    uint8_t* segment = frame + kEthHeaderLen + kIpv4HeaderLen;
    segment[0] = type;
    segment[1] = 0;
    if (payload_len != 0) {
        memcpy(segment + kIcmpEchoHeaderLen, payload, payload_len);
    }
    const uint16_t sum = icmp_checksum(segment, segment_len);
    segment[2] = static_cast<uint8_t>(sum >> 8);
    segment[3] = static_cast<uint8_t>(sum & 0xFF);
    if (corrupt_checksum) {
        segment[3] ^= 0xFF;
    }
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

bool icmp_init() {
    if (s_initialized) {
        return true;
    }
    memset(s_sockets, 0, sizeof(s_sockets));
    memset(&s_stats, 0, sizeof(s_stats));
    s_initialized = true;
    return true;
}

const IcmpStats& icmp_stats() {
    return s_stats;
}

int icmp_open() {
    for (unsigned i = 0; i < kMaxRawSockets; i++) {
        if (!s_sockets[i].used) {
            memset(&s_sockets[i], 0, sizeof(s_sockets[i]));
            s_sockets[i].used = true;
            return static_cast<int>(i);
        }
    }
    return kNetErrNoBufs;
}

int icmp_close(int socket) {
    RawSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    memset(sock, 0, sizeof(*sock));
    return 0;
}

unsigned icmp_socket_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxRawSockets; i++) {
        if (s_sockets[i].used) {
            count++;
        }
    }
    return count;
}

bool icmp_readable(int socket) {
    RawSocket* sock = socket_at(socket);
    return sock != nullptr && sock->count != 0;
}

int icmp_sendto(int socket, const IpAddress& dst, const void* data,
                unsigned length) {
    RawSocket* sock = socket_at(socket);
    if (sock == nullptr || (data == nullptr && length != 0) ||
        length < kIcmpEchoHeaderLen || length > kIpv4MaxPayload ||
        ip_is_zero(dst)) {
        return kNetErrInval;
    }
    if (!ip_is_loopback(dst) && net::link_up_count() == 0) {
        return kNetErrEnetdown;
    }

    /* 用户已构造 ICMP 头；校验和字段为 0 时内核补算（busybox ping
     * 会自己算好，此处是宽容路径）。 */
    uint8_t segment[kIpv4MaxPayload];
    memcpy(segment, data, length);
    if (segment[2] == 0 && segment[3] == 0) {
        segment[2] = 0;
        segment[3] = 0;
        const uint16_t sum = icmp_checksum(segment, length);
        segment[2] = static_cast<uint8_t>(sum >> 8);
        segment[3] = static_cast<uint8_t>(sum & 0xFF);
    }

    return ipv4_send(dst, kIpProtoIcmp, segment, length);
}

int icmp_recvfrom(int socket, IpAddress* src, void* buffer, unsigned capacity,
                  unsigned* out_len, unsigned timeout_polls) {
    RawSocket* sock = socket_at(socket);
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
            /* M10.27：timeout_polls<=1 是 Rust 侧可中断等待的单次试探，
             * 返回 -EAGAIN 让外层 yield 后重试（tick 只在让出处推进，
             * SIGALRM/ITIMER_REAL 才有机会触发）；只有多次自旋耗尽
             * 才算真正的超时。 */
            if (timeout_polls <= 1) {
                return kNetErrAgain;
            }
            s_stats.timeouts++;
            return kNetErrEtimedout;
        }
    }

    RawDatagram& datagram = sock->queue[sock->head];
    const unsigned copied =
        datagram.length < capacity ? datagram.length : capacity;
    if (copied != 0) {
        memcpy(buffer, datagram.data, copied);
    }
    if (src != nullptr) {
        const Ipv4Header* ip =
            reinterpret_cast<const Ipv4Header*>(datagram.data);
        *src = ip->src;
    }
    if (out_len != nullptr) {
        *out_len = datagram.length;
    }
    sock->head = (sock->head + 1) % kRawRxQueueDepth;
    sock->count--;
    return 0;
}

void icmp_input(const IpAddress& src, const IpAddress& dst, const void* segment,
                unsigned length) {
    if (!s_initialized || segment == nullptr || length < sizeof(IcmpHeader)) {
        s_stats.invalid++;
        return;
    }
    /* 收方向校验和必须正确（0 也按无效拒绝？不——0 是合法的"未算"值，
     * QEMU slirp 不会发；按 Linux 一样照收）。 */
    if (icmp_checksum_raw(segment, length) != 0) {
        KDBG("net", "icmp_input drop: checksum error (len=%u)", length);
        s_stats.checksum_errors++;
        return;
    }

    const IcmpHeader* header = static_cast<const IcmpHeader*>(segment);
    KDBG("net", "icmp_input type=%u code=%u len=%u", header->type,
         header->code, length);
    if (header->type == kIcmpTypeEchoRequest && header->code == 0 &&
        length >= kIcmpEchoHeaderLen) {
        /* 内核代答 echo reply：复制整段改 type=0 重算校验和，原路回 src。
         * ipv4_send 按路由自行选源地址（loopback 即 127.0.0.1）。 */
        uint8_t reply[kIpv4MaxPayload];
        memcpy(reply, segment, length);
        reply[0] = kIcmpTypeEchoReply;
        reply[1] = 0;
        reply[2] = 0;
        reply[3] = 0;
        const uint16_t sum = icmp_checksum(reply, length);
        reply[2] = static_cast<uint8_t>(sum >> 8);
        reply[3] = static_cast<uint8_t>(sum & 0xFF);
        if (ipv4_send(src, kIpProtoIcmp, reply, length) == 0) {
            s_stats.echo_replies_sent++;
        }
        s_stats.echo_requests_received++;
    }

    deliver_to_sockets(src, dst, segment, length);
}

#if WENKERNEL_SELFTEST
int icmp_selftest() {
    if (!s_initialized) {
        return -1;
    }
    const int lo = net::if_find("lo");
    NetInterface* lo_iface = net::if_at(static_cast<unsigned>(lo));
    if (lo < 0 || lo_iface == nullptr) {
        return 0;
    }

    bool ok = true;
    const int sock = icmp_open();
    if (sock < 0) {
        return 0;
    }

    /* loopback ping：发 echo request，收到的队列里先有 request 副本、
     * 后有内核代答的 reply；跳过 request 直到 type==0。 */
    const char payload[] = "wenkernel-icmp-ping";
    uint8_t request[kIcmpEchoHeaderLen + sizeof(payload)];
    memset(request, 0, sizeof(request));
    request[0] = kIcmpTypeEchoRequest;
    request[4] = 0x12; /* id */
    request[5] = 0x34;
    request[6] = 0;    /* seq */
    request[7] = 1;
    memcpy(request + kIcmpEchoHeaderLen, payload, sizeof(payload));
    const uint16_t sum = icmp_checksum(request, sizeof(request));
    request[2] = static_cast<uint8_t>(sum >> 8);
    request[3] = static_cast<uint8_t>(sum & 0xFF);

    const IpAddress target = ip_from_host(0x7F000001u); /* 127.0.0.1 */
    bool ping_ok = icmp_sendto(sock, target, request, sizeof(request)) == 0;

    unsigned char received[kIpv4HeaderLen + sizeof(request)];
    unsigned received_len = 0;
    IpAddress src{};
    unsigned attempts = 0;
    bool saw_reply = false;
    uint8_t reply_type = 0xFF;
    while (ping_ok && attempts < 4 && icmp_recvfrom(sock, &src, received,
                                                    sizeof(received),
                                                    &received_len,
                                                    200000) == 0) {
        attempts++;
        if (received_len >= kIpv4HeaderLen + kIcmpEchoHeaderLen) {
            reply_type = received[kIpv4HeaderLen];
            if (reply_type == kIcmpTypeEchoReply) {
                saw_reply = true;
                break;
            }
        }
    }
    ping_ok = ping_ok && saw_reply && ip_is_loopback(src);
    ping_ok = ping_ok && received_len == kIpv4HeaderLen + sizeof(request) &&
              bytes_equal(received + kIpv4HeaderLen + kIcmpEchoHeaderLen,
                          payload, sizeof(payload));
    serial_write_str("[net] icmp loopback ping -> ");
    serial_puts_line(ping_ok ? "PASS" : "FAIL");
    ok = ok && ping_ok;

    /* 注入 echo request 帧验证内核代答 + 校验和错误丢弃。 */
    const uint64_t replies_before = s_stats.echo_replies_sent;
    const uint64_t csum_before = s_stats.checksum_errors;
    unsigned char frame[kEthHeaderLen + kIpv4HeaderLen + kIcmpEchoHeaderLen +
                       sizeof(payload)];
    build_icmp_test_frame(frame, lo_iface->mac, target, target,
                          kIcmpTypeEchoRequest, payload, sizeof(payload),
                          false);
    net::receive(static_cast<unsigned>(lo), frame, sizeof(frame));
    bool reply_ok = s_stats.echo_replies_sent == replies_before + 1;
    serial_write_str("[net] icmp echo auto-reply -> ");
    serial_puts_line(reply_ok ? "PASS" : "FAIL");
    ok = ok && reply_ok;

    build_icmp_test_frame(frame, lo_iface->mac, target, target,
                          kIcmpTypeEchoRequest, payload, sizeof(payload),
                          true);
    net::receive(static_cast<unsigned>(lo), frame, sizeof(frame));
    const bool drop_ok = s_stats.checksum_errors == csum_before + 1;
    serial_write_str("[net] icmp checksum drop -> ");
    serial_puts_line(drop_ok ? "PASS" : "FAIL");
    ok = ok && drop_ok;

    /* 清空队列里剩余的 request 副本再关闭。 */
    unsigned char sink[kIpv4HeaderLen + kIpv4MaxPayload];
    unsigned sink_len = 0;
    while (icmp_recvfrom(sock, nullptr, sink, sizeof(sink), &sink_len, 0) ==
           0) {
    }
    icmp_close(sock);
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net

