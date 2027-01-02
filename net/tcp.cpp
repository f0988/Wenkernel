/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/tcp.h"

#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/signal.h"
#include "net/checksum.h"

namespace wenkernel::net {

namespace {

constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpAck = 0x10;

/* M10.34：EPIPE 伴随 SIGPIPE（与 net/unix.cpp 同语义，si_code=SI_KERNEL）。 */
void tcp_raise_sigpipe() {
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t != nullptr) {
        (void)wenkernel::sched::signal_send(t, 13 /* SIGPIPE */, 0x80, 0);
    }
}

constexpr unsigned kTcpRetryPolls = 200000;
constexpr unsigned kTcpMaxRetransmits = 5;
constexpr unsigned kTcpKeepaliveIdle = 6000000;
constexpr unsigned kTcpKeepaliveProbe = 500000;
constexpr unsigned kTcpMaxKeepaliveProbes = 3;
constexpr unsigned kTcpTimeWaitPolls = 1000000;
constexpr uint16_t kTcpEphemeralFirst = 49152;
/* M10.29：单次试探 connect 的真超时（polls），与 Rust 侧
 * socket_timeout()/kSocketTimeoutPolls 的阻塞额度（5M）同量级；
 * 以 connect_start 为起点，由 tcp_poll() 全局推进。 */
constexpr unsigned kTcpConnectProbePolls = 5000000;

struct TcpSocket {
    bool used;
    TcpState state;
    IpAddress local_addr;
    IpAddress remote_addr;
    uint16_t local_port;
    uint16_t remote_port;
    int listener;
    bool pending_accept;

    uint32_t iss;
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    uint16_t snd_mss;
    uint16_t snd_wnd;

    uint8_t rx[kTcpRxCapacity];
    unsigned rx_head;
    unsigned rx_tail;
    unsigned rx_count;
    bool peer_closed;
    bool local_read_closed;
    bool local_write_closed;
    /* fd 已关闭但 TCB 仍需走完 FIN_WAIT/TIME_WAIT：只有它为 true 时
     * tcp_poll 才允许回收槽位。否则应用仍持有 fd，槽位复用会让旧 fd
     * 指向新连接（ABA）。 */
    bool fd_closed;
    /* close() 时还有未 ACK 的数据：等 ACK 后再补发 FIN。 */
    bool close_after_ack;
    int error;

    bool tx_pending;
    uint32_t tx_seq;
    uint8_t tx_flags;
    unsigned tx_len;
    uint8_t tx_payload[kTcpMaxData];
    unsigned tx_retries;
    unsigned last_tx_poll;

    bool keepalive_waiting;
    unsigned keepalive_retries;
    unsigned keepalive_sent_poll;
    unsigned last_activity;
    unsigned time_wait_poll;
    /* M10.29：SYN 发出时刻（s_polls 刻度），单次试探 connect 的真超时
     * 起点；以及单次试探 send 的续传游标（已入队字节数，0=无进行中
     * 发送）。两者随 free_socket() 的 memset 清零。 */
    unsigned connect_start;
    unsigned send_resume;
};

TcpSocket s_sockets[kMaxTcpSockets] = {};
TcpStats s_stats = {};
bool s_initialized = false;
uint32_t s_iss = 0x13572468u;
unsigned s_polls = 0;
unsigned s_ephemeral = 0;

uint32_t swap32(uint32_t value) {
    return ((value & 0x000000FFu) << 24) | ((value & 0x0000FF00u) << 8) |
           ((value & 0x00FF0000u) >> 8) | ((value & 0xFF000000u) >> 24);
}

inline uint32_t from_be32(uint32_t value) {
    return swap32(value);
}

inline uint32_t to_be32(uint32_t value) {
    return swap32(value);
}

uint16_t tcp_checksum_raw(const IpAddress& src, const IpAddress& dst,
                          const void* segment, unsigned length) {
    uint32_t sum = 0;
    sum = checksum_accumulate(sum, src.bytes, sizeof(src.bytes));
    sum = checksum_accumulate(sum, dst.bytes, sizeof(dst.bytes));
    sum += static_cast<uint32_t>(kIpProtoTcp);
    sum += length;
    sum = checksum_accumulate(sum, segment, length);
    return checksum_finish(sum);
}

uint16_t tcp_checksum(const IpAddress& src, const IpAddress& dst,
                      const void* segment, unsigned length) {
    const uint16_t result = tcp_checksum_raw(src, dst, segment, length);
    return result == 0 ? 0xFFFF : result;
}

bool bytes_equal(const void* a, const void* b, unsigned length) {
    const uint8_t* x = static_cast<const uint8_t*>(a);
    const uint8_t* y = static_cast<const uint8_t*>(b);
    for (unsigned i = 0; i < length; i++) {
        if (x[i] != y[i]) {
            return false;
        }
    }
    return true;
}

bool seq_lt(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) < 0;
}

bool seq_le(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) <= 0;
}

TcpSocket* socket_at(int socket) {
    if (socket < 0 || static_cast<unsigned>(socket) >= kMaxTcpSockets) {
        return nullptr;
    }
    return s_sockets[socket].used ? &s_sockets[socket] : nullptr;
}

int alloc_socket() {
    for (unsigned i = 0; i < kMaxTcpSockets; i++) {
        if (!s_sockets[i].used) {
            memset(&s_sockets[i], 0, sizeof(s_sockets[i]));
            s_sockets[i].used = true;
            s_sockets[i].state = kTcpClosed;
            s_sockets[i].listener = -1;
            return static_cast<int>(i);
        }
    }
    return kNetErrNoBufs;
}

void free_socket(int socket) {
    if (socket < 0 || static_cast<unsigned>(socket) >= kMaxTcpSockets) {
        return;
    }
    memset(&s_sockets[socket], 0, sizeof(s_sockets[socket]));
}

uint32_t next_iss() {
    s_iss += 0x00010000u;
    if (s_iss == 0) {
        s_iss = 0x13572468u;
    }
    return s_iss;
}

IpAddress loopback_address() {
    return ip_from_host(0x7F000001u);
}

IpAddress source_address_for(const IpAddress& peer) {
    if (ip_is_loopback(peer)) {
        return loopback_address();
    }
    for (unsigned i = 0; i < net::if_count(); i++) {
        NetInterface* iface = net::if_at(i);
        if (iface == nullptr || !iface->used || iface->loopback ||
            !iface->link_up || iface->admin_down) {
            continue;
        }
        const Ipv4Config* config = ipv4_config(i);
        if (config != nullptr && config->configured) {
            return config->address;
        }
    }
    return IpAddress{};
}

uint16_t receive_window(const TcpSocket* sock) {
    const unsigned free = kTcpRxCapacity - sock->rx_count;
    return static_cast<uint16_t>(free > 65535u ? 65535u : free);
}

int tcp_emit_raw(TcpSocket* sock, uint32_t seq, uint8_t flags,
                 const void* data, unsigned length) {
    if (sock == nullptr || length > kTcpMaxData ||
        (data == nullptr && length != 0)) {
        return kNetErrInval;
    }
    const unsigned segment_len = sizeof(TcpHeader) + length;
    if (segment_len > kIpv4MaxPayload) {
        return kNetErrEmsgsize;
    }

    uint8_t segment[kIpv4MaxPayload];
    TcpHeader* header = reinterpret_cast<TcpHeader*>(segment);
    memset(header, 0, sizeof(*header));
    header->src_port = to_be16(sock->local_port);
    header->dst_port = to_be16(sock->remote_port);
    header->seq = to_be32(seq);
    header->ack = to_be32(sock->rcv_nxt);
    header->data_offset = static_cast<uint8_t>((sizeof(TcpHeader) / 4) << 4);
    header->flags = flags;
    header->window = to_be16(receive_window(sock));
    header->checksum = 0;
    if (length != 0) {
        memcpy(segment + sizeof(TcpHeader), data, length);
    }
    header->checksum = to_be16(tcp_checksum(sock->local_addr, sock->remote_addr,
                                            segment, segment_len));

    const int rc =
        ipv4_send(sock->remote_addr, kIpProtoTcp, segment, segment_len);
    if (rc == 0) {
        s_stats.sent++;
    }
    return rc;
}

bool tcp_track(TcpSocket* sock, uint32_t seq, uint8_t flags, const void* data,
               unsigned length) {
    if (length > kTcpMaxData) {
        return false;
    }
    sock->tx_seq = seq;
    sock->tx_flags = flags;
    sock->tx_len = length;
    if (length != 0) {
        memcpy(sock->tx_payload, data, length);
    }
    sock->tx_pending = true;
    sock->tx_retries = 0;
    sock->last_tx_poll = s_polls;
    return true;
}

int tcp_transmit_tracked(TcpSocket* sock, uint32_t seq, uint8_t flags,
                         const void* data, unsigned length) {
    if (!tcp_track(sock, seq, flags, data, length)) {
        return kNetErrEmsgsize;
    }
    return tcp_emit_raw(sock, seq, flags, data, length);
}

int tcp_send_ack(TcpSocket* sock) {
    return tcp_emit_raw(sock, sock->snd_nxt, kTcpAck, nullptr, 0);
}

void tcp_send_reset(const IpAddress& src, const IpAddress& dst,
                    uint16_t src_port, uint16_t dst_port, uint32_t seq,
                    uint32_t ack, bool ack_valid) {
    uint8_t segment[sizeof(TcpHeader)];
    TcpHeader* header = reinterpret_cast<TcpHeader*>(segment);
    memset(header, 0, sizeof(*header));
    header->src_port = to_be16(src_port);
    header->dst_port = to_be16(dst_port);
    header->seq = to_be32(seq);
    header->ack = to_be32(ack_valid ? ack : 0);
    header->data_offset = static_cast<uint8_t>((sizeof(TcpHeader) / 4) << 4);
    header->flags = static_cast<uint8_t>(kTcpRst | (ack_valid ? kTcpAck : 0));
    header->window = 0;
    header->checksum = 0;
    header->checksum =
        to_be16(tcp_checksum(dst, src, segment, sizeof(TcpHeader)));
    (void)ipv4_send(src, kIpProtoTcp, segment, sizeof(TcpHeader));
    s_stats.resets++;
}

TcpSocket* find_connection(const IpAddress& src, const IpAddress& dst,
                           uint16_t src_port, uint16_t dst_port) {
    for (unsigned i = 0; i < kMaxTcpSockets; i++) {
        TcpSocket* sock = &s_sockets[i];
        if (!sock->used || sock->state == kTcpListen ||
            sock->local_port != dst_port || sock->remote_port != src_port) {
            continue;
        }
        if (!ip_equal(sock->remote_addr, src)) {
            continue;
        }
        if (!ip_is_zero(sock->local_addr) && !ip_equal(sock->local_addr, dst)) {
            continue;
        }
        return sock;
    }
    return nullptr;
}

TcpSocket* find_listener(uint16_t dst_port, const IpAddress& dst) {
    for (unsigned i = 0; i < kMaxTcpSockets; i++) {
        TcpSocket* sock = &s_sockets[i];
        if (!sock->used || sock->state != kTcpListen ||
            sock->local_port != dst_port) {
            continue;
        }
        if (!ip_is_zero(sock->local_addr) &&
            !ip_equal(sock->local_addr, dst)) {
            continue;
        }
        return sock;
    }
    return nullptr;
}

bool port_in_use(uint16_t port, int except_socket) {
    for (unsigned i = 0; i < kMaxTcpSockets; i++) {
        if (static_cast<int>(i) == except_socket) {
            continue;
        }
        if (s_sockets[i].used && s_sockets[i].local_port == port) {
            return true;
        }
    }
    return false;
}

int allocate_ephemeral_port(int socket) {
    for (unsigned attempt = 0; attempt < 16384; attempt++) {
        uint16_t candidate = static_cast<uint16_t>(s_ephemeral++ +
                                                   kTcpEphemeralFirst);
        if (candidate < kTcpEphemeralFirst) {
            s_ephemeral = 0;
            candidate = kTcpEphemeralFirst;
        }
        if (!port_in_use(candidate, socket)) {
            return candidate;
        }
    }
    return kNetErrEaddrinuse;
}

uint16_t parse_mss(const uint8_t* segment, unsigned header_len,
                   unsigned length) {
    if (header_len <= sizeof(TcpHeader) || header_len > length) {
        return static_cast<uint16_t>(kTcpDefaultMss);
    }
    unsigned offset = sizeof(TcpHeader);
    while (offset < header_len) {
        const uint8_t kind = segment[offset];
        if (kind == 0) {
            break;
        }
        if (kind == 1) {
            offset++;
            continue;
        }
        if (offset + 1 >= header_len) {
            break;
        }
        const uint8_t option_len = segment[offset + 1];
        if (option_len < 2 || offset + option_len > header_len) {
            break;
        }
        if (kind == 2 && option_len == 4) {
            uint16_t mss = static_cast<uint16_t>(
                (static_cast<uint16_t>(segment[offset + 2]) << 8) |
                segment[offset + 3]);
            if (mss < kTcpDefaultMss) {
                mss = kTcpDefaultMss;
            }
            if (mss > kTcpMaxData) {
                mss = kTcpMaxData;
            }
            return mss;
        }
        offset += option_len;
    }
    return static_cast<uint16_t>(kTcpDefaultMss);
}

void reset_keepalive(TcpSocket* sock) {
    sock->keepalive_waiting = false;
    sock->keepalive_retries = 0;
    sock->last_activity = s_polls;
}

void ack_advance(TcpSocket* sock, uint32_t ack) {
    if (seq_lt(sock->snd_una, ack) && seq_le(ack, sock->snd_nxt)) {
        sock->snd_una = ack;
    }
    if (seq_le(sock->snd_nxt, sock->snd_una)) {
        sock->tx_pending = false;
        sock->tx_retries = 0;
        /* close() 时还有未确认数据：现在数据已全部 ACK，补发 FIN。 */
        if (sock->close_after_ack &&
            (sock->state == kTcpEstablished || sock->state == kTcpCloseWait)) {
            sock->close_after_ack = false;
            const uint32_t seq = sock->snd_nxt;
            if (tcp_transmit_tracked(sock, seq,
                                     static_cast<uint8_t>(kTcpFin | kTcpAck),
                                     nullptr, 0) == 0) {
                sock->snd_nxt = seq + 1;
                sock->state = kTcpFinWait1;
                sock->last_activity = s_polls;
            } else {
                sock->state = kTcpClosed;
            }
        }
    }
}

void peer_fin(TcpSocket* sock) {
    sock->peer_closed = true;
    switch (sock->state) {
    case kTcpEstablished:
        sock->state = kTcpCloseWait;
        break;
    case kTcpFinWait1:
        sock->state = sock->tx_pending ? kTcpClosing : kTcpTimeWait;
        if (sock->state == kTcpTimeWait) {
            sock->time_wait_poll = s_polls;
        }
        break;
    case kTcpFinWait2:
        sock->state = kTcpTimeWait;
        sock->time_wait_poll = s_polls;
        break;
    default:
        break;
    }
}

void ack_state_transition(TcpSocket* sock, uint32_t ack) {
    if (!seq_le(sock->snd_nxt, ack)) {
        return;
    }
    switch (sock->state) {
    case kTcpSynReceived:
        sock->state = kTcpEstablished;
        sock->pending_accept = true;
        s_stats.accepts++;
        break;
    case kTcpFinWait1:
        sock->state = sock->peer_closed ? kTcpTimeWait : kTcpFinWait2;
        if (sock->state == kTcpTimeWait) {
            sock->time_wait_poll = s_polls;
        }
        break;
    case kTcpClosing:
        sock->state = kTcpTimeWait;
        sock->time_wait_poll = s_polls;
        break;
    case kTcpLastAck:
        sock->state = kTcpClosed;
        break;
    default:
        break;
    }
}

void handle_syn(TcpSocket* listener, const IpAddress& src, const IpAddress& dst,
                uint16_t src_port, uint16_t dst_port, uint32_t seq,
                uint16_t window, const uint8_t* segment, unsigned header_len,
                unsigned length) {
    const int child_id = alloc_socket();
    if (child_id < 0) {
        tcp_send_reset(dst, src, dst_port, src_port, 0,
                       seq + 1, (segment[13] & kTcpAck) != 0);
        return;
    }
    TcpSocket* child = &s_sockets[child_id];
    child->state = kTcpSynReceived;
    child->local_addr = dst;
    child->remote_addr = src;
    child->local_port = dst_port;
    child->remote_port = src_port;
    child->listener = static_cast<int>(listener - s_sockets);
    child->pending_accept = false;
    child->rcv_nxt = seq + 1;
    child->snd_mss = parse_mss(segment, header_len, length);
    child->snd_wnd = window;
    child->iss = next_iss();
    child->snd_una = child->iss;
    child->snd_nxt = child->iss + 1;
    child->last_activity = s_polls;
    s_stats.connections++;

    const int rc = tcp_transmit_tracked(child, child->iss, kTcpSyn | kTcpAck,
                                        nullptr, 0);
    if (rc < 0 && rc != kNetErrEnetunreach && rc != kNetErrEtimedout &&
        rc != kNetErrIo) {
        free_socket(child_id);
        return;
    }
}

void handle_syn_sent(TcpSocket* sock, uint8_t flags, uint32_t seq,
                     uint32_t ack, uint16_t window, const uint8_t* segment,
                     unsigned header_len, unsigned length) {
    if ((flags & kTcpRst) != 0) {
        sock->error = -111; /* ECONNREFUSED */
        sock->state = kTcpClosed;
        sock->tx_pending = false;
        s_stats.resets++;
        return;
    }
    if ((flags & kTcpSyn) == 0 || (flags & kTcpAck) == 0 ||
        ack != sock->snd_nxt) {
        return;
    }
    sock->snd_una = ack;
    sock->tx_pending = false;
    sock->tx_retries = 0;
    sock->snd_wnd = window;
    sock->snd_mss = parse_mss(segment, header_len, length);
    sock->rcv_nxt = seq + 1;
    sock->state = kTcpEstablished;
    reset_keepalive(sock);
    s_stats.connections++;
    (void)tcp_send_ack(sock);
}

void handle_segment(TcpSocket* sock, uint8_t flags, uint32_t seq, uint32_t ack,
                    uint16_t window, const uint8_t* segment,
                    unsigned header_len, unsigned length) {
    if ((flags & kTcpRst) != 0) {
        sock->error = sock->state == kTcpSynSent ? -111 : -104;
        sock->state = kTcpClosed;
        sock->peer_closed = true;
        sock->tx_pending = false;
        s_stats.resets++;
        return;
    }

    sock->snd_wnd = window;

    /* SYN 重传：SYN|ACK 可能丢失，收到同一 SEQ 的 SYN 时重发，不新建子连接。 */
    if (sock->state == kTcpSynReceived && (flags & kTcpSyn) != 0 &&
        (flags & kTcpAck) == 0 && seq + 1 == sock->rcv_nxt) {
        (void)tcp_emit_raw(sock, sock->iss, kTcpSyn | kTcpAck, nullptr, 0);
        return;
    }

    if (sock->state == kTcpSynReceived) {
        if ((flags & kTcpAck) != 0 && ack == sock->snd_nxt) {
            ack_advance(sock, ack);
            ack_state_transition(sock, ack);
        }
        if (sock->state != kTcpEstablished) {
            if ((flags & kTcpSyn) != 0 && seq + 1 == sock->rcv_nxt) {
                (void)tcp_emit_raw(sock, sock->iss, kTcpSyn | kTcpAck,
                                   nullptr, 0);
            }
            return;
        }
    }

    const unsigned data_len = length - header_len;
    if ((flags & kTcpAck) != 0) {
        reset_keepalive(sock);
        if (seq_le(ack, sock->snd_nxt)) {
            ack_advance(sock, ack);
            ack_state_transition(sock, ack);
        }
    } else if (sock->state != kTcpSynReceived) {
        return;
    }

    if (data_len != 0) {
        if (seq == sock->rcv_nxt && sock->rx_count + data_len <= kTcpRxCapacity) {
            unsigned room = kTcpRxCapacity - sock->rx_tail;
            unsigned first = data_len < room ? data_len : room;
            memcpy(sock->rx + sock->rx_tail, segment + header_len, first);
            if (first < data_len) {
                memcpy(sock->rx, segment + header_len + first,
                       data_len - first);
            }
            sock->rx_tail = (sock->rx_tail + data_len) % kTcpRxCapacity;
            sock->rx_count += data_len;
            sock->rcv_nxt += data_len;
            s_stats.received++;
        } else if (seq_lt(seq, sock->rcv_nxt)) {
            /* 重复数据：只回 ACK，交给对端重传。 */
        } else {
            s_stats.rx_dropped++;
        }
        (void)tcp_send_ack(sock);
    }

    if ((flags & kTcpFin) != 0 && seq + data_len == sock->rcv_nxt) {
        sock->rcv_nxt++;
        peer_fin(sock);
        (void)tcp_send_ack(sock);
    }
}

} // namespace

bool tcp_init() {
    memset(s_sockets, 0, sizeof(s_sockets));
    memset(&s_stats, 0, sizeof(s_stats));
    s_initialized = true;
    s_iss = 0x13572468u;
    s_polls = 0;
    s_ephemeral = 0;
    return true;
}

const TcpStats& tcp_stats() {
    return s_stats;
}

int tcp_open() {
    if (!s_initialized) {
        return kNetErrNoDev;
    }
    return alloc_socket();
}

int tcp_bind(int socket, const IpAddress& address, uint16_t port) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    if (sock->state != kTcpClosed) {
        return kNetErrInval;
    }
    uint16_t bound = port;
    if (bound == 0) {
        const int allocated = allocate_ephemeral_port(socket);
        if (allocated < 0) {
            return allocated;
        }
        bound = static_cast<uint16_t>(allocated);
    } else if (port_in_use(bound, socket)) {
        return kNetErrEaddrinuse;
    }
    if (!ip_is_zero(address) && !ipv4_is_local(address)) {
        return -99; /* EADDRNOTAVAIL */
    }
    sock->local_addr = address;
    sock->local_port = bound;
    return 0;
}

int tcp_connect(int socket, const IpAddress& peer, uint16_t port,
                unsigned timeout_polls) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr || port == 0) {
        return kNetErrInval;
    }
    if (sock->state == kTcpSynSent && timeout_polls == 1) {
        /* M10.29：单次试探重入——SYN 已在途（connect_start 记录起点），
         * 不重发、不重新初始化，直接进下面的等待循环：一轮只做一次
         * net::poll()+tcp_poll() 推进，然后按状态出结果（成功/-EAGAIN/
         * 错误/超时清理）。Rust 侧 recv_wait_poll 在 -EAGAIN 时 yield
         * 后重试，SYN-ACK 的处理发生在让出处。 */
    } else {
        if (sock->state != kTcpClosed) {
            return -106; /* EISCONN */
        }
        if (sock->local_port == 0) {
            const int rc = tcp_bind(socket, IpAddress{}, 0);
            if (rc < 0) {
                return rc;
            }
        }
        if (ip_is_zero(sock->local_addr)) {
            const IpAddress source = source_address_for(peer);
            if (ip_is_zero(source)) {
                return kNetErrEnetdown;
            }
            sock->local_addr = source;
        }

        sock->remote_addr = peer;
        sock->remote_port = port;
        sock->iss = next_iss();
        sock->snd_una = sock->iss;
        sock->snd_nxt = sock->iss + 1;
        sock->rcv_nxt = 0;
        sock->snd_mss = kTcpDefaultMss;
        sock->snd_wnd = 65535;
        sock->error = 0;
        sock->peer_closed = false;
        sock->local_write_closed = false;
        sock->local_read_closed = false;
        sock->state = kTcpSynSent;
        sock->last_activity = s_polls;
        sock->connect_start = s_polls;

        (void)tcp_transmit_tracked(sock, sock->iss, kTcpSyn, nullptr, 0);
        if (timeout_polls == 0) {
            return kNetErrAgain;
        }
    }

    const unsigned start = s_polls;
    while (sock->state == kTcpSynSent) {
        if (sock->error < 0) {
            const int error = sock->error;
            sock->state = kTcpClosed;
            return error;
        }
        if (s_polls - start >= timeout_polls) {
            if (timeout_polls <= 1 &&
                s_polls - sock->connect_start < kTcpConnectProbePolls) {
                /* M10.29：单次试探返 -EAGAIN 让 Rust 外层 yield 重试；
                 * 真超时以 connect_start 为起点累计（本轮 start 是单轮
                 * 刻度，恒先命中），与旧阻塞语义等量级。 */
                return kNetErrAgain;
            }
            sock->error = kNetErrEtimedout;
            sock->state = kTcpClosed;
            sock->tx_pending = false;
            s_stats.timeouts++;
            return kNetErrEtimedout;
        }
        net::poll();
        tcp_poll();
        __asm__ volatile("pause");
    }
    return sock->state == kTcpEstablished ? 0 : sock->error;
}

void tcp_send_cancel(int socket) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return;
    }
    sock->send_resume = 0;
}

int tcp_listen(int socket, int backlog) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    if (sock->state == kTcpListen) {
        return 0;
    }
    if (sock->state != kTcpClosed) {
        return kNetErrInval;
    }
    if (sock->local_port == 0) {
        const int rc = tcp_bind(socket, IpAddress{}, 0);
        if (rc < 0) {
            return rc;
        }
    }
    (void)backlog;
    sock->state = kTcpListen;
    return 0;
}

int tcp_accept(int socket, unsigned timeout_polls) {
    TcpSocket* listener = socket_at(socket);
    if (listener == nullptr || listener->state != kTcpListen) {
        return kNetErrInval;
    }
    const unsigned start = s_polls;
    for (;;) {
        for (unsigned i = 0; i < kMaxTcpSockets; i++) {
            TcpSocket* child = &s_sockets[i];
            if (!child->used || child->listener != socket ||
                !child->pending_accept) {
                continue;
            }
            if (child->state == kTcpEstablished) {
                child->pending_accept = false;
                child->listener = -1;
                return static_cast<int>(i);
            }
        }
        if (timeout_polls == 0) {
            return kNetErrAgain;
        }
        if (s_polls - start >= timeout_polls) {
            /* M10.28：单次试探（Rust 侧 recv_wait_poll 传 timeout=1）返
             * -EAGAIN 让外层 yield 重试；多次自旋耗尽才算真超时。 */
            if (timeout_polls <= 1) {
                return kNetErrAgain;
            }
            s_stats.timeouts++;
            return kNetErrEtimedout;
        }
        net::poll();
        tcp_poll();
        __asm__ volatile("pause");
    }
}

int tcp_send(int socket, const void* data, unsigned length,
             unsigned timeout_polls) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr || (data == nullptr && length != 0)) {
        return kNetErrInval;
    }
    /* M10.29：单次试探（timeout_polls==1，Rust 侧 recv_wait_poll 的
     * 可中断等待）按 send_resume 续传——上次试探已入队的字节数不再
     * 重复发送，重试从游标处继续；非试探路径（0=非阻塞、>1=阻塞自旋）
     * 与原语义一致，不读游标。 */
    const bool probe = timeout_polls == 1;
    if (sock->error < 0) {
        sock->send_resume = 0;
        if (sock->error == -32) {
            tcp_raise_sigpipe();
        }
        return sock->error;
    }
    if (sock->local_write_closed) {
        sock->send_resume = 0;
        tcp_raise_sigpipe(); /* M10.34：EPIPE 伴随 SIGPIPE */
        return -32; /* EPIPE */
    }
    if (sock->state != kTcpEstablished && sock->state != kTcpCloseWait) {
        sock->send_resume = 0;
        return -107; /* ENOTCONN */
    }

    const unsigned start = s_polls;
    unsigned sent = probe ? sock->send_resume : 0;
    while (sent < length) {
        while (sock->tx_pending) {
            if (sock->error < 0) {
                sock->send_resume = 0;
                return sent != 0 ? static_cast<int>(sent) : sock->error;
            }
            if (timeout_polls == 0) {
                sock->send_resume = 0;
                return sent != 0 ? static_cast<int>(sent) : kNetErrAgain;
            }
            if (s_polls - start >= timeout_polls) {
                if (timeout_polls <= 1) {
                    /* 单次试探：保住游标返 -EAGAIN，外层 yield 后重试。 */
                    sock->send_resume = sent;
                    return kNetErrAgain;
                }
                s_stats.timeouts++;
                return sent != 0 ? static_cast<int>(sent) : kNetErrEtimedout;
            }
            net::poll();
            tcp_poll();
            __asm__ volatile("pause");
        }
        if (sock->state != kTcpEstablished && sock->state != kTcpCloseWait) {
            sock->send_resume = 0;
            return sent != 0 ? static_cast<int>(sent) : -107;
        }

        unsigned chunk = length - sent;
        if (chunk > sock->snd_mss) {
            chunk = sock->snd_mss;
        }
        if (sock->snd_wnd != 0 && chunk > sock->snd_wnd) {
            chunk = sock->snd_wnd;
        }
        if (chunk == 0) {
            chunk = 1;
        }
        const uint32_t seq = sock->snd_nxt;
        sock->snd_nxt = seq + chunk;
        const int rc = tcp_transmit_tracked(
            sock, seq, static_cast<uint8_t>(kTcpAck | kTcpPsh),
            static_cast<const uint8_t*>(data) + sent, chunk);
        if (rc < 0) {
            sock->snd_nxt = seq;
            sock->tx_pending = false;
            sock->send_resume = 0;
            return sent != 0 ? static_cast<int>(sent) : rc;
        }
        sent += chunk;
        if (probe) {
            /* 每入队一段就持久化游标：外层重试按累计值续传。 */
            sock->send_resume = sent;
        }
    }

    /* 停等发送：返回前等待最后一段被 ACK，避免 close 立即释放后丢数据。 */
    while (sock->tx_pending) {
        if (sock->error < 0) {
            sock->send_resume = 0;
            return static_cast<int>(sent);
        }
        if (timeout_polls == 0) {
            sock->send_resume = 0;
            return static_cast<int>(sent);
        }
        if (s_polls - start >= timeout_polls) {
            if (timeout_polls <= 1) {
                /* 尾段未 ACK：保住游标返 -EAGAIN 让外层重试；数据已全部
                 * 入队，重试只会走本尾等分支（重传超限由 tcp_poll 置
                 * error 后按 sent 返回）。 */
                sock->send_resume = sent;
                return kNetErrAgain;
            }
            s_stats.timeouts++;
            return static_cast<int>(sent);
        }
        net::poll();
        tcp_poll();
        __asm__ volatile("pause");
    }
    sock->send_resume = 0;
    return static_cast<int>(sent);
}

int tcp_recv(int socket, void* buffer, unsigned capacity, unsigned* out_len,
             unsigned timeout_polls) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr || (buffer == nullptr && capacity != 0)) {
        return kNetErrInval;
    }
    if (out_len != nullptr) {
        *out_len = 0;
    }
    if (sock->error < 0) {
        return sock->error;
    }
    if (sock->local_read_closed) {
        return 0;
    }
    const unsigned start = s_polls;
    for (;;) {
        if (sock->rx_count != 0) {
            unsigned copied = sock->rx_count < capacity ? sock->rx_count
                                                        : capacity;
            unsigned room = kTcpRxCapacity - sock->rx_head;
            unsigned first = copied < room ? copied : room;
            memcpy(buffer, sock->rx + sock->rx_head, first);
            if (first < copied) {
                memcpy(static_cast<uint8_t*>(buffer) + first, sock->rx,
                       copied - first);
            }
            sock->rx_head = (sock->rx_head + copied) % kTcpRxCapacity;
            sock->rx_count -= copied;
            if (out_len != nullptr) {
                *out_len = copied;
            }
            (void)tcp_send_ack(sock);
            return 0;
        }
        if (sock->peer_closed || sock->state == kTcpClosed ||
            sock->state == kTcpTimeWait) {
            return 0;
        }
        if (sock->error < 0) {
            return sock->error;
        }
        if (timeout_polls == 0) {
            return kNetErrAgain;
        }
        if (s_polls - start >= timeout_polls) {
            /* M10.28：单次试探（Rust 侧 recv_wait_poll 传 timeout=1）返
             * -EAGAIN 让外层 yield 重试；多次自旋耗尽才算真超时。 */
            if (timeout_polls <= 1) {
                return kNetErrAgain;
            }
            s_stats.timeouts++;
            return kNetErrEtimedout;
        }
        net::poll();
        tcp_poll();
        __asm__ volatile("pause");
    }
}

int tcp_shutdown(int socket, int how) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr || how < 0 || how > 2) {
        return kNetErrInval;
    }
    if (sock->state == kTcpClosed) {
        return -107; /* ENOTCONN */
    }
    if (how == 0 || how == 2) {
        sock->local_read_closed = true;
    }
    if (how == 1 || how == 2) {
        if (sock->local_write_closed) {
            return 0;
        }
        if (sock->tx_pending) {
            return kNetErrAgain;
        }
        if (sock->state == kTcpEstablished) {
            const uint32_t seq = sock->snd_nxt++;
            (void)tcp_transmit_tracked(
                sock, seq, static_cast<uint8_t>(kTcpFin | kTcpAck), nullptr, 0);
            sock->state = kTcpFinWait1;
            sock->local_write_closed = true;
            return 0;
        }
        if (sock->state == kTcpCloseWait) {
            const uint32_t seq = sock->snd_nxt++;
            (void)tcp_transmit_tracked(
                sock, seq, static_cast<uint8_t>(kTcpFin | kTcpAck), nullptr, 0);
            sock->state = kTcpLastAck;
            sock->local_write_closed = true;
            return 0;
        }
        if (sock->state == kTcpFinWait1 || sock->state == kTcpFinWait2 ||
            sock->state == kTcpLastAck || sock->state == kTcpTimeWait ||
            sock->state == kTcpClosing) {
            sock->local_write_closed = true;
            return 0;
        }
        return -107;
    }
    return 0;
}

int tcp_close(int socket) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    if (sock->state == kTcpListen) {
        for (unsigned i = 0; i < kMaxTcpSockets; i++) {
            TcpSocket* child = &s_sockets[i];
            if (child->used && child->listener == socket) {
                if (child->state != kTcpClosed) {
                    tcp_send_reset(child->local_addr, child->remote_addr,
                                   child->local_port, child->remote_port,
                                   child->snd_nxt, child->rcv_nxt, true);
                }
                free_socket(static_cast<int>(i));
            }
        }
        free_socket(socket);
        return 0;
    }
    if (sock->state == kTcpTimeWait || sock->state == kTcpClosed) {
        /* 对端已关闭/已进入 TIME_WAIT：fd 是最后一个引用，直接回收。 */
        free_socket(socket);
        return 0;
    }
    if (sock->state == kTcpFinWait1 || sock->state == kTcpFinWait2 ||
        sock->state == kTcpClosing || sock->state == kTcpLastAck) {
        /* 本端已经发过 FIN，只需标记 fd 关闭；TCB 由 tcp_poll 走完
         * FIN_WAIT/TIME_WAIT 后再回收。 */
        sock->fd_closed = true;
        sock->local_write_closed = true;
        return 0;
    }
    if (sock->state == kTcpEstablished || sock->state == kTcpCloseWait) {
        sock->fd_closed = true;
        sock->local_write_closed = true;
        if (sock->tx_pending) {
            /* 还有未确认数据：不能立刻销毁 TCB（对端的 ACK 会被回 RST）。
             * 等 ack_advance 把 tx_pending 清掉后补发 FIN。 */
            sock->close_after_ack = true;
            return 0;
        }
        const uint32_t seq = sock->snd_nxt;
        if (tcp_transmit_tracked(sock, seq,
                                 static_cast<uint8_t>(kTcpFin | kTcpAck),
                                 nullptr, 0) == 0) {
            sock->snd_nxt = seq + 1;
            sock->state = kTcpFinWait1;
            sock->last_activity = s_polls;
            return 0;
        }
        /* 连 FIN 都发不出去：退回 abortive close，避免 TCB 泄漏。 */
        sock->tx_pending = false;
        tcp_send_reset(sock->local_addr, sock->remote_addr, sock->local_port,
                       sock->remote_port, sock->snd_nxt, sock->rcv_nxt, true);
        free_socket(socket);
        return 0;
    }
    if (sock->state == kTcpSynSent || sock->state == kTcpSynReceived) {
        tcp_send_reset(sock->local_addr, sock->remote_addr, sock->local_port,
                       sock->remote_port, sock->snd_nxt, sock->rcv_nxt, true);
    }
    free_socket(socket);
    return 0;
}

void tcp_abort(int socket) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return;
    }
    if (sock->state != kTcpClosed && sock->state != kTcpListen) {
        tcp_send_reset(sock->local_addr, sock->remote_addr, sock->local_port,
                       sock->remote_port, sock->snd_nxt, sock->rcv_nxt, true);
    }
    free_socket(socket);
}

int tcp_getsockname(int socket, IpAddress* address, uint16_t* port) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    if (address != nullptr) {
        *address = sock->local_addr;
    }
    if (port != nullptr) {
        *port = sock->local_port;
    }
    return 0;
}

int tcp_getpeername(int socket, IpAddress* address, uint16_t* port) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return kNetErrInval;
    }
    if (sock->remote_port == 0) {
        return -107; /* ENOTCONN */
    }
    if (address != nullptr) {
        *address = sock->remote_addr;
    }
    if (port != nullptr) {
        *port = sock->remote_port;
    }
    return 0;
}

unsigned tcp_socket_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxTcpSockets; i++) {
        if (s_sockets[i].used) {
            count++;
        }
    }
    return count;
}

TcpState tcp_state(int socket) {
    TcpSocket* sock = socket_at(socket);
    return sock != nullptr ? sock->state : kTcpClosed;
}

/* Linux poll 位：POLLIN=1, POLLOUT=4, POLLERR=8, POLLHUP=0x10, POLLNVAL=0x20。 */
int tcp_poll_events(int socket, unsigned events) {
    TcpSocket* sock = socket_at(socket);
    if (sock == nullptr) {
        return 0x20;
    }
    int revents = 0;
    if (sock->error < 0) {
        revents |= 0x08;
    }
    if (sock->peer_closed && sock->rx_count == 0) {
        revents |= 0x10;
    }
    if ((events & 0x01u) != 0) {
        if (sock->rx_count != 0 || sock->peer_closed ||
            sock->error < 0 || sock->state == kTcpClosed ||
            sock->state == kTcpTimeWait) {
            revents |= 0x01;
        }
        if (sock->state == kTcpListen) {
            for (unsigned i = 0; i < kMaxTcpSockets; i++) {
                if (s_sockets[i].used && s_sockets[i].listener == socket &&
                    s_sockets[i].pending_accept &&
                    s_sockets[i].state == kTcpEstablished) {
                    revents |= 0x01;
                    break;
                }
            }
        }
    }
    if ((events & 0x04u) != 0) {
        if ((sock->state == kTcpEstablished ||
             sock->state == kTcpCloseWait) &&
            !sock->tx_pending && !sock->local_write_closed) {
            revents |= 0x04;
        }
    }
    if (sock->local_write_closed) {
        revents |= 0x08; /* 对端关闭后继续写会产生 EPIPE。 */
    }
    return revents;
}

void tcp_input(const IpAddress& src, const IpAddress& dst, const void* segment,
               unsigned length) {
    if (!s_initialized) {
        return;
    }
    if (segment == nullptr || length < sizeof(TcpHeader) ||
        length > kIpv4MaxPayload) {
        s_stats.invalid++;
        return;
    }
    const uint8_t* bytes = static_cast<const uint8_t*>(segment);
    TcpHeader header{};
    memcpy(&header, segment, sizeof(header));
    const unsigned header_len =
        static_cast<unsigned>((header.data_offset >> 4) & 0x0F) * 4;
    if (header_len < sizeof(TcpHeader) || header_len > length) {
        s_stats.invalid++;
        return;
    }
    if (tcp_checksum_raw(src, dst, segment, length) != 0) {
        s_stats.checksum_errors++;
        return;
    }

    const uint16_t src_port = from_be16(header.src_port);
    const uint16_t dst_port = from_be16(header.dst_port);
    const uint32_t seq = from_be32(header.seq);
    const uint32_t ack = from_be32(header.ack);
    const uint16_t window = from_be16(header.window);
    const uint8_t flags = header.flags;

    TcpSocket* sock = find_connection(src, dst, src_port, dst_port);
    if (sock == nullptr) {
        if ((flags & kTcpRst) != 0) {
            s_stats.no_socket++;
            return;
        }
        TcpSocket* listener = find_listener(dst_port, dst);
        if (listener != nullptr && (flags & kTcpSyn) != 0 &&
            (flags & kTcpAck) == 0) {
            handle_syn(listener, src, dst, src_port, dst_port, seq, window,
                       bytes, header_len, length);
            return;
        }
        s_stats.no_socket++;
        uint32_t reset_ack = seq + (length - header_len);
        if ((flags & kTcpSyn) != 0) {
            reset_ack++;
        }
        if ((flags & kTcpFin) != 0) {
            reset_ack++;
        }
        if ((flags & kTcpAck) != 0) {
            /* RFC 793：对携带 ACK 的未知段发 RST（不置 ACK），SEQ=ACK。 */
            tcp_send_reset(dst, src, dst_port, src_port, ack, 0, false);
        } else {
            tcp_send_reset(dst, src, dst_port, src_port, 0, reset_ack, true);
        }
        return;
    }

    if (sock->state == kTcpListen) {
        if ((flags & kTcpSyn) != 0 && (flags & kTcpAck) == 0) {
            handle_syn(sock, src, dst, src_port, dst_port, seq, window, bytes,
                       header_len, length);
        } else {
            tcp_send_reset(dst, src, dst_port, src_port, 0, seq + 1, true);
        }
        return;
    }

    if (sock->state == kTcpSynSent) {
        handle_syn_sent(sock, flags, seq, ack, window, bytes, header_len,
                        length);
        return;
    }

    s_stats.received++;
    handle_segment(sock, flags, seq, ack, window, bytes, header_len, length);
}

void tcp_poll() {
    if (!s_initialized) {
        return;
    }
    s_polls++;
    for (unsigned i = 0; i < kMaxTcpSockets; i++) {
        TcpSocket* sock = &s_sockets[i];
        if (!sock->used) {
            continue;
        }
        if (sock->state == kTcpTimeWait && sock->fd_closed &&
            s_polls - sock->time_wait_poll >= kTcpTimeWaitPolls) {
            free_socket(static_cast<int>(i));
            continue;
        }
        if (sock->state == kTcpClosed) {
            /* 只有 fd 已关闭才允许复用槽位；应用仍持有 fd 时保留 TCB，
             * 避免旧 fd 被新连接“顶替”（ABA）。 */
            if (sock->fd_closed) {
                free_socket(static_cast<int>(i));
            }
            continue;
        }
        /* FIN_WAIT2 可能永远等不到对端 FIN；fd 已关闭时用 TIME_WAIT
         * 同量级的超时兜底回收，避免 TCB 泄漏。 */
        if (sock->state == kTcpFinWait2 && sock->fd_closed &&
            s_polls - sock->last_activity >= kTcpTimeWaitPolls) {
            free_socket(static_cast<int>(i));
            continue;
        }
        if (sock->tx_pending &&
            s_polls - sock->last_tx_poll >= kTcpRetryPolls) {
            if (sock->tx_retries >= kTcpMaxRetransmits) {
                sock->error = kNetErrEtimedout;
                sock->state = kTcpClosed;
                sock->tx_pending = false;
                s_stats.timeouts++;
            } else {
                sock->tx_retries++;
                sock->last_tx_poll = s_polls;
                s_stats.retransmits++;
                (void)tcp_emit_raw(sock, sock->tx_seq, sock->tx_flags,
                                   sock->tx_payload, sock->tx_len);
            }
        }
        if (sock->state == kTcpEstablished && !sock->tx_pending &&
            s_polls - sock->last_activity >= kTcpKeepaliveIdle) {
            if (!sock->keepalive_waiting) {
                sock->keepalive_waiting = true;
                sock->keepalive_retries = 0;
                sock->keepalive_sent_poll = s_polls;
                (void)tcp_emit_raw(sock, sock->snd_nxt - 1, kTcpAck, nullptr,
                                   0);
            } else if (s_polls - sock->keepalive_sent_poll >=
                       kTcpKeepaliveProbe) {
                if (sock->keepalive_retries >= kTcpMaxKeepaliveProbes) {
                    sock->error = kNetErrEtimedout;
                    sock->state = kTcpClosed;
                    sock->tx_pending = false;
                    s_stats.timeouts++;
                } else {
                    sock->keepalive_retries++;
                    sock->keepalive_sent_poll = s_polls;
                    (void)tcp_emit_raw(sock, sock->snd_nxt - 1, kTcpAck,
                                       nullptr, 0);
                }
            }
        }
    }
}

#if WENKERNEL_SELFTEST
int tcp_selftest() {
    if (!s_initialized) {
        return -1;
    }
    bool ok = true;
    constexpr uint16_t kServerPort = 46000;
    const IpAddress loopback = loopback_address();
    const int listener = tcp_open();
    const int client = tcp_open();
    if (listener < 0 || client < 0) {
        if (listener >= 0) {
            tcp_close(listener);
        }
        if (client >= 0) {
            tcp_close(client);
        }
        return 0;
    }

    ok = ok && tcp_bind(listener, loopback, kServerPort) == 0;
    ok = ok && tcp_listen(listener, 4) == 0;
    ok = ok && tcp_bind(client, loopback, 0) == 0;
    ok = ok && tcp_connect(client, loopback, kServerPort, 100000) == 0;
    const int accepted = tcp_accept(listener, 100000);
    ok = ok && accepted >= 0;
    serial_write_str("[net] tcp loopback connect -> ");
    serial_puts_line(ok ? "PASS" : "FAIL");

    bool transfer_ok = accepted >= 0;
    if (transfer_ok) {
        static const char kPayload[] = "wenkernel-tcp-loopback";
        transfer_ok =
            tcp_send(client, kPayload, sizeof(kPayload), 100000) ==
            static_cast<int>(sizeof(kPayload));
        unsigned char received[64];
        unsigned received_len = 0;
        transfer_ok =
            transfer_ok &&
            tcp_recv(accepted, received, sizeof(received), &received_len,
                     100000) == 0 &&
            received_len == sizeof(kPayload) &&
            bytes_equal(received, kPayload, sizeof(kPayload));

        transfer_ok = transfer_ok && tcp_shutdown(client, 1) == 0;
        transfer_ok = transfer_ok && tcp_shutdown(accepted, 1) == 0;
        unsigned eof_len = 0;
        transfer_ok = transfer_ok &&
                      tcp_recv(accepted, received, sizeof(received), &eof_len,
                               100000) == 0 &&
                      eof_len == 0;
    }
    serial_write_str("[net] tcp loopback half-close -> ");
    serial_puts_line(transfer_ok ? "PASS" : "FAIL");
    ok = ok && transfer_ok;

    tcp_close(client);
    if (accepted >= 0) {
        tcp_close(accepted);
    }
    tcp_close(listener);

    /* RST 路径：建立连接后主动 abort 客户端，服务端 recv 应返回 ECONNRESET。 */
    bool reset_ok = true;
    constexpr uint16_t kResetPort = 46001;
    const int reset_listener = tcp_open();
    const int reset_client = tcp_open();
    reset_ok = reset_ok && reset_listener >= 0 && reset_client >= 0;
    reset_ok = reset_ok && tcp_bind(reset_listener, loopback, kResetPort) == 0;
    reset_ok = reset_ok && tcp_listen(reset_listener, 4) == 0;
    reset_ok = reset_ok && tcp_bind(reset_client, loopback, 0) == 0;
    reset_ok =
        reset_ok && tcp_connect(reset_client, loopback, kResetPort, 100000) == 0;
    const int reset_accepted = reset_ok ? tcp_accept(reset_listener, 100000) : -1;
    reset_ok = reset_ok && reset_accepted >= 0;
    if (reset_ok) {
        tcp_abort(reset_client);
        unsigned char received[8];
        unsigned received_len = 0;
        reset_ok = tcp_recv(reset_accepted, received, sizeof(received),
                            &received_len, 100000) == -104;
    } else if (reset_client >= 0) {
        tcp_abort(reset_client);
    }
    if (reset_accepted >= 0) {
        tcp_close(reset_accepted);
    }
    if (reset_listener >= 0) {
        tcp_close(reset_listener);
    }
    serial_write_str("[net] tcp rst -> ");
    serial_puts_line(reset_ok ? "PASS" : "FAIL");
    ok = ok && reset_ok;

    /* 重传超时：把未使用的连接指向不可达地址，轮询到重传次数耗尽。
     * 无物理链路时无法构造 ARP/重传路径，明确跳过而不是误报 PASS。 */
    bool timeout_ok = true;
    if (net::link_up_count() == 0) {
        serial_puts_line("[net] tcp connect timeout -> SKIP (no link)");
    } else {
        const int dead = tcp_open();
        timeout_ok = dead >= 0;
        if (dead >= 0) {
            const uint64_t before = s_stats.timeouts;
            timeout_ok =
                tcp_connect(dead, ip_from_host(0x0A000263u), 9, 10000000) ==
                    kNetErrEtimedout &&
                s_stats.timeouts == before + 1;
            tcp_close(dead);
        }
        serial_write_str("[net] tcp connect timeout -> ");
        serial_puts_line(timeout_ok ? "PASS" : "FAIL");
    }
    ok = ok && timeout_ok;

    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net


