/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/ipv6.h"

#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "net/checksum.h"
#include "net/udp6.h"

namespace wenkernel::net {
namespace {

/* 邻居缓存：地址 -> MAC。不做 DAD，条目直接进入 resolved 状态。 */
struct NeighborEntry {
    bool used;
    bool resolved;
    unsigned ifindex;
    Ipv6Address address;
    MacAddress mac;
};

/* ICMPv6 raw socket 记录：只存 ICMPv6 段（Linux 语义），不含 IPv6 头。 */
struct Icmpv6Record {
    unsigned length;
    Ipv6Address src;
    int scope_ifindex;
    uint8_t data[kIpv6MaxPayload];
};

struct Icmpv6Socket {
    bool used;
    Icmpv6Record queue[kIcmpv6RxQueueDepth];
    unsigned head;
    unsigned tail;
    unsigned count;
};

Ipv6Config s_configs[kMaxInterfaces];
NeighborEntry s_neighbors[kIpv6NeighborEntries];
unsigned s_neighbor_cursor = 0;
Ipv6Stats s_stats;
bool s_initialized = false;
Icmpv6Socket s_icmp_sockets[kMaxIcmpv6Sockets];

/* 发送内核（带 Hop Limit 参数）：邻居发现回程需要 255，普通报文 64。 */
int ipv6_send_from_hop_limit(const Ipv6Address& src, const Ipv6Address& dst,
                             uint8_t next_header, const void* payload,
                             unsigned length, int scope_ifindex,
                             uint8_t hop_limit);

uint16_t be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

void put_be16(uint8_t* p, uint16_t value) {
    p[0] = static_cast<uint8_t>(value >> 8);
    p[1] = static_cast<uint8_t>(value);
}

void put_be32(uint8_t* p, uint32_t value) {
    p[0] = static_cast<uint8_t>(value >> 24);
    p[1] = static_cast<uint8_t>(value >> 16);
    p[2] = static_cast<uint8_t>(value >> 8);
    p[3] = static_cast<uint8_t>(value);
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool text_equal(const char* a, const char* b) {
    while (*a != 0 && *a == *b) {
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

int first_physical_up() {
    for (unsigned i = 0; i < kMaxInterfaces; ++i) {
        const NetInterface* iface = if_at(i);
        if (iface == nullptr) continue;
        if (iface->loopback || iface->admin_down) continue;
        if (!iface->link_up) continue;
        return static_cast<int>(i);
    }
    return -1;
}

bool iface_prefix_match(unsigned ifindex, const Ipv6Address& address) {
    const Ipv6Config* cfg = ipv6_config(ifindex);
    if (cfg == nullptr) return false;
    for (unsigned i = 0; i < kMaxIpv6Addrs; ++i) {
        if (!cfg->addresses[i].used) continue;
        if (ipv6_prefix_match(cfg->addresses[i].address, address,
                              cfg->addresses[i].prefix_len)) {
            return true;
        }
    }
    return false;
}

/* 在指定接口上挑一个源地址：优先前缀匹配，其次按目的作用域选择
 * 链路本地/全局地址。 */
bool pick_source_on_iface(unsigned ifindex, const Ipv6Address& dst,
                          Ipv6Address* out) {
    const Ipv6Config* cfg = ipv6_config(ifindex);
    if (cfg == nullptr) return false;
    const bool want_link_local =
        ipv6_is_link_local(dst) ||
        (ipv6_is_multicast(dst) && dst.bytes[1] == 0x02);
    const Ipv6AddressEntry* match = nullptr;
    const Ipv6AddressEntry* link_local = nullptr;
    const Ipv6AddressEntry* global = nullptr;
    for (unsigned i = 0; i < kMaxIpv6Addrs; ++i) {
        const Ipv6AddressEntry& entry = cfg->addresses[i];
        if (!entry.used) continue;
        if (entry.link_local) {
            if (link_local == nullptr) link_local = &entry;
        } else if (global == nullptr) {
            global = &entry;
        }
        if (ipv6_prefix_match(entry.address, dst, entry.prefix_len)) {
            match = &entry;
        }
    }
    if (match != nullptr) {
        *out = match->address;
        return true;
    }
    if (want_link_local && link_local != nullptr) {
        *out = link_local->address;
        return true;
    }
    if (global != nullptr) {
        *out = global->address;
        return true;
    }
    if (link_local != nullptr) {
        *out = link_local->address;
        return true;
    }
    return false;
}

int route_lookup(const Ipv6Address& dst, bool* out_on_link,
                 Ipv6Address* out_next_hop) {
    if (ipv6_is_loopback(dst)) {
        const int lo = if_find("lo");
        if (lo >= 0) {
            *out_on_link = true;
            *out_next_hop = dst;
            return lo;
        }
    }
    if (ipv6_is_multicast(dst)) {
        int index = first_physical_up();
        if (index < 0) index = if_find("lo");
        if (index < 0) return -1;
        *out_on_link = true;
        *out_next_hop = dst;
        return index;
    }
    int best = -1;
    unsigned best_len = 0;
    for (unsigned i = 0; i < kMaxInterfaces; ++i) {
        const Ipv6Config* cfg = ipv6_config(i);
        if (cfg == nullptr || !cfg->configured) continue;
        for (unsigned j = 0; j < kMaxIpv6Addrs; ++j) {
            const Ipv6AddressEntry& entry = cfg->addresses[j];
            if (!entry.used) continue;
            if (!ipv6_prefix_match(entry.address, dst, entry.prefix_len)) {
                continue;
            }
            if (best < 0 || entry.prefix_len > best_len) {
                best = static_cast<int>(i);
                best_len = entry.prefix_len;
            }
        }
    }
    if (best >= 0) {
        *out_on_link = true;
        *out_next_hop = dst;
        return best;
    }
    for (unsigned i = 0; i < kMaxInterfaces; ++i) {
        const Ipv6Config* cfg = ipv6_config(i);
        if (cfg == nullptr || !cfg->has_gateway) continue;
        *out_on_link = false;
        *out_next_hop = cfg->gateway;
        return static_cast<int>(i);
    }
    return -1;
}

NeighborEntry* neighbor_find(const Ipv6Address& address) {
    for (unsigned i = 0; i < kIpv6NeighborEntries; ++i) {
        if (!s_neighbors[i].used) continue;
        if (ipv6_equal(s_neighbors[i].address, address)) return &s_neighbors[i];
    }
    return nullptr;
}

NeighborEntry* neighbor_alloc(const Ipv6Address& address) {
    NeighborEntry* existing = neighbor_find(address);
    if (existing != nullptr) return existing;
    for (unsigned i = 0; i < kIpv6NeighborEntries; ++i) {
        if (!s_neighbors[i].used) {
            memset(&s_neighbors[i], 0, sizeof(NeighborEntry));
            s_neighbors[i].used = true;
            s_neighbors[i].address = address;
            return &s_neighbors[i];
        }
    }
    NeighborEntry* slot = &s_neighbors[s_neighbor_cursor];
    s_neighbor_cursor = (s_neighbor_cursor + 1) % kIpv6NeighborEntries;
    memset(slot, 0, sizeof(NeighborEntry));
    slot->used = true;
    slot->address = address;
    return slot;
}

void neighbor_learn(unsigned ifindex, const Ipv6Address& address,
                    const MacAddress& mac) {
    if (ipv6_is_multicast(address) || ipv6_is_zero(address)) return;
    if (mac_is_zero(mac) || mac_is_broadcast(mac)) return;
    NeighborEntry* entry = neighbor_alloc(address);
    entry->address = address;
    entry->ifindex = ifindex;
    entry->mac = mac;
    entry->resolved = true;
}

/* 直接组帧发送：不做邻居解析，调用方已给出目的 MAC。
 * hop_limit 由调用方指定：普通数据报文用 kIpv6HopLimit，邻居发现
 * （RS/NS/NA）必须用 kIpv6NdHopLimit，否则对端按 RFC 4861 丢弃。 */
int send_frame(unsigned ifindex, const MacAddress& dst_mac,
               const Ipv6Address& src, const Ipv6Address& dst,
               uint8_t next_header, const void* payload, unsigned length,
               uint8_t hop_limit) {
    const NetInterface* iface = if_at(ifindex);
    if (iface == nullptr) return kNetErrNoDev;
    if (payload == nullptr && length != 0) return kNetErrInval;
    if (length + kIpv6HeaderLen > 0xFFFFu) return kNetErrEmsgsize;
    if (!iface->loopback && iface->mtu != 0 &&
        length + kIpv6HeaderLen > iface->mtu) {
        return kNetErrEmsgsize;
    }
    unsigned frame_len = kEthHeaderLen + kIpv6HeaderLen + length;
    if (frame_len > kEthMaxFrame) return kNetErrEmsgsize;

    unsigned char frame[kEthMaxFrame];
    memset(frame, 0, frame_len);
    EthernetHeader eth{};
    eth.dst = dst_mac;
    eth.src = iface->mac;
    eth.type = to_be16(kEtherTypeIpv6);
    memcpy(frame, &eth, sizeof(eth));

    uint8_t* ip = frame + kEthHeaderLen;
    ip[0] = 0x60; /* version 6，traffic class / flow label 为 0 */
    put_be16(ip + 4, static_cast<uint16_t>(length));
    ip[6] = next_header;
    ip[7] = hop_limit;
    memcpy(ip + 8, src.bytes, kIpv6AddrLen);
    memcpy(ip + 24, dst.bytes, kIpv6AddrLen);
    if (length != 0) memcpy(ip + kIpv6HeaderLen, payload, length);

    unsigned send_len = frame_len;
    if (send_len < kEthMinFrame) {
        memset(frame + send_len, 0, kEthMinFrame - send_len);
        send_len = kEthMinFrame;
    }
    if (!transmit(ifindex, frame, send_len)) {
        s_stats.dropped++;
        return kNetErrIo;
    }
    s_stats.tx_frames++;
    s_stats.tx_bytes += send_len;
    return 0;
}

int send_neighbor_solicit(unsigned ifindex, const Ipv6Address& src,
                          const Ipv6Address& target) {
    const NetInterface* iface = if_at(ifindex);
    if (iface == nullptr) return kNetErrNoDev;
    Ipv6Address solicit{};
    ipv6_solicited_node(target, &solicit);
    MacAddress dst_mac{};
    ipv6_multicast_mac(solicit, &dst_mac);

    uint8_t segment[32];
    memset(segment, 0, sizeof(segment));
    segment[0] = 135; /* NS */
    memcpy(segment + 8, target.bytes, kIpv6AddrLen);
    segment[24] = 1; /* source link-layer address */
    segment[25] = 1;
    memcpy(segment + 26, iface->mac.bytes, 6);
    put_be16(segment + 2, ipv6_pseudo_checksum(src, solicit,
                                               kIpv6NextIcmpv6, segment,
                                               sizeof(segment)));
    return send_frame(ifindex, dst_mac, src, solicit, kIpv6NextIcmpv6, segment,
                      sizeof(segment), kIpv6NdHopLimit);
}

int send_router_solicit(unsigned ifindex) {
    const NetInterface* iface = if_at(ifindex);
    if (iface == nullptr) return kNetErrNoDev;
    Ipv6Address src{};
    Ipv6Address link_local_dst{};
    link_local_dst.bytes[0] = 0xFE;
    link_local_dst.bytes[1] = 0x80;
    if (!pick_source_on_iface(ifindex, link_local_dst, &src)) {
        return kNetErrEnetunreach;
    }
    Ipv6Address dst{}; /* ff02::2 所有路由器 */
    dst.bytes[0] = 0xFF;
    dst.bytes[1] = 0x02;
    dst.bytes[15] = 0x02;
    MacAddress dst_mac{};
    ipv6_multicast_mac(dst, &dst_mac);

    uint8_t segment[16];
    memset(segment, 0, sizeof(segment));
    segment[0] = 133; /* RS */
    segment[8] = 1;   /* source link-layer address */
    segment[9] = 1;
    memcpy(segment + 10, iface->mac.bytes, 6);
    put_be16(segment + 2, ipv6_pseudo_checksum(src, dst, kIpv6NextIcmpv6,
                                               segment, sizeof(segment)));
    return send_frame(ifindex, dst_mac, src, dst, kIpv6NextIcmpv6, segment,
                      sizeof(segment), kIpv6NdHopLimit);
}

int neighbor_resolve(unsigned ifindex, const Ipv6Address& address,
                     MacAddress* out_mac) {
    const NetInterface* iface = if_at(ifindex);
    if (iface == nullptr) return kNetErrNoDev;
    if (ipv6_is_multicast(address)) {
        ipv6_multicast_mac(address, out_mac);
        return 0;
    }
    if (iface->loopback) {
        memset(out_mac, 0, sizeof(*out_mac));
        return 0;
    }
    NeighborEntry* entry = neighbor_find(address);
    if (entry != nullptr && entry->resolved) {
        *out_mac = entry->mac;
        return 0;
    }
    Ipv6Address src{};
    if (!pick_source_on_iface(ifindex, address, &src)) {
        return kNetErrEnetunreach;
    }
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        if (send_neighbor_solicit(ifindex, src, address) == 0) {
            s_stats.nd_sent++;
        }
        for (unsigned i = 0; i < 1000; ++i) {
            poll();
            entry = neighbor_find(address);
            if (entry != nullptr && entry->resolved) {
                *out_mac = entry->mac;
                return 0;
            }
        }
    }
    s_stats.nd_timeouts++;
    return kNetErrHostUnreach;
}

void icmpv6_queue(const Ipv6Address& src, int scope_ifindex,
                  const uint8_t* segment, unsigned length) {
    if (segment == nullptr || length == 0 || length > kIpv6MaxPayload) return;
    for (unsigned i = 0; i < kMaxIcmpv6Sockets; ++i) {
        Icmpv6Socket& socket = s_icmp_sockets[i];
        if (!socket.used) continue;
        if (socket.count >= kIcmpv6RxQueueDepth) {
            s_stats.queue_drops++;
            continue;
        }
        Icmpv6Record& record = socket.queue[socket.tail];
        record.length = length;
        record.src = src;
        record.scope_ifindex = scope_ifindex;
        memcpy(record.data, segment, length);
        socket.tail = (socket.tail + 1) % kIcmpv6RxQueueDepth;
        socket.count++;
    }
}

void handle_router_advertisement(unsigned ifindex, const Ipv6Address& src,
                                 const uint8_t* segment, unsigned length) {
    s_stats.ra_received++;
    if (length < 16) return;
    const uint16_t router_lifetime = be16(segment + 6);
    unsigned offset = 16;
    while (offset + 2 <= length) {
        const uint8_t type = segment[offset];
        const unsigned opt_len = static_cast<unsigned>(segment[offset + 1]) * 8u;
        if (opt_len == 0 || offset + opt_len > length) break;
        if (type == 1 && opt_len >= 8) {
            MacAddress mac{};
            memcpy(mac.bytes, segment + offset + 2, 6);
            neighbor_learn(ifindex, src, mac);
        } else if (type == 3 && opt_len >= 32) {
            /* Prefix Information：prefix_len 在 +2，flags 在 +3，
             * autonomous(0x40) 且 /64 时做 SLAAC。 */
            const uint8_t prefix_len = segment[offset + 2];
            const uint8_t flags = segment[offset + 3];
            if (prefix_len == 64 && (flags & 0x40) != 0) {
                Ipv6Address address{};
                memcpy(address.bytes, segment + offset + 16, 8);
                const NetInterface* iface = if_at(ifindex);
                if (iface != nullptr) {
                    Ipv6Address eui{};
                    ipv6_eui64_from_mac(iface->mac, &eui);
                    memcpy(address.bytes + 8, eui.bytes + 8, 8);
                    if (!ipv6_is_local(address)) {
                        ipv6_addr_add(ifindex, address, 64);
                    }
                }
            }
        }
        offset += opt_len;
    }
    if (router_lifetime != 0) ipv6_set_gateway(ifindex, src);
}

void icmpv6_input(const Ipv6Address& src, const Ipv6Address& dst,
                  unsigned ifindex, const MacAddress& src_mac,
                  uint8_t hop_limit, const uint8_t* segment, unsigned length) {
    if (segment == nullptr || length < 4) {
        s_stats.invalid++;
        return;
    }
    if (ipv6_pseudo_checksum(src, dst, kIpv6NextIcmpv6, segment, length) != 0) {
        s_stats.checksum_errors++;
        return;
    }
    const uint8_t type = segment[0];
    const NetInterface* iface = if_at(ifindex);

    switch (type) {
    case 128: { /* echo request：内核代答 */
        if (length < 8 || length > 8 + kIpv6MaxPayload) {
            s_stats.invalid++;
            return;
        }
        uint8_t reply[8 + kIpv6MaxPayload];
        memcpy(reply + 4, segment + 4, length - 4);
        reply[0] = 129;
        reply[1] = 0;
        reply[2] = 0;
        reply[3] = 0;
        put_be16(reply + 2, ipv6_pseudo_checksum(dst, src, kIpv6NextIcmpv6,
                                                 reply, length));
        s_stats.echo_requests++;
        if (ipv6_send_from(dst, src, kIpv6NextIcmpv6, reply, length,
                           static_cast<int>(ifindex)) == 0) {
            s_stats.echo_replies++;
        }
        return;
    }
    case 129: /* echo reply */
        s_stats.echo_replies++;
        icmpv6_queue(src, static_cast<int>(ifindex), segment, length);
        return;
    case 135: { /* neighbor solicitation */
        if (hop_limit != 255 || length < 24) {
            s_stats.invalid++;
            return;
        }
        s_stats.ns_received++;
        Ipv6Address target{};
        memcpy(target.bytes, segment + 8, kIpv6AddrLen);
        if (!ipv6_is_local(target)) return;
        if (iface == nullptr) return;

        uint8_t advertisement[32];
        memset(advertisement, 0, sizeof(advertisement));
        advertisement[0] = 136;
        put_be32(advertisement + 4, 0x60000000u); /* solicited + override */
        memcpy(advertisement + 8, target.bytes, kIpv6AddrLen);
        advertisement[24] = 2; /* target link-layer address */
        advertisement[25] = 1;
        memcpy(advertisement + 26, iface->mac.bytes, 6);

        if (ipv6_is_zero(src)) {
            /* DAD 探询：回给所有节点组播。 */
            Ipv6Address all_nodes{};
            all_nodes.bytes[0] = 0xFF;
            all_nodes.bytes[1] = 0x02;
            all_nodes.bytes[15] = 0x01;
            MacAddress dst_mac{};
            ipv6_multicast_mac(all_nodes, &dst_mac);
            put_be16(advertisement + 2,
                     ipv6_pseudo_checksum(target, all_nodes,
                                          kIpv6NextIcmpv6, advertisement,
                                          sizeof(advertisement)));
            if (send_frame(ifindex, dst_mac, target, all_nodes,
                           kIpv6NextIcmpv6, advertisement,
                           sizeof(advertisement), kIpv6NdHopLimit) == 0) {
                s_stats.na_sent++;
            }
            return;
        }
        put_be16(advertisement + 2,
                 ipv6_pseudo_checksum(target, src, kIpv6NextIcmpv6,
                                      advertisement, sizeof(advertisement)));
        if (ipv6_send_from_hop_limit(target, src, kIpv6NextIcmpv6, advertisement,
                                     sizeof(advertisement),
                                     static_cast<int>(ifindex),
                                     kIpv6NdHopLimit) == 0) {
            s_stats.na_sent++;
        }
        return;
    }
    case 136: { /* neighbor advertisement */
        if (hop_limit != 255 || length < 24) {
            s_stats.invalid++;
            return;
        }
        s_stats.nd_received++;
        Ipv6Address target{};
        memcpy(target.bytes, segment + 8, kIpv6AddrLen);
        MacAddress mac = src_mac;
        unsigned offset = 24;
        while (offset + 2 <= length) {
            const uint8_t opt_type = segment[offset];
            const unsigned opt_len =
                static_cast<unsigned>(segment[offset + 1]) * 8u;
            if (opt_len == 0 || offset + opt_len > length) break;
            if (opt_type == 2 && opt_len >= 8) {
                memcpy(mac.bytes, segment + offset + 2, 6);
                break;
            }
            offset += opt_len;
        }
        neighbor_learn(ifindex, target, mac);
        return;
    }
    case 133: /* router solicitation：本机不是路由器 */
        return;
    case 134: /* router advertisement */
        if (hop_limit != 255) {
            s_stats.invalid++;
            return;
        }
        handle_router_advertisement(ifindex, src, segment, length);
        return;
    default:
        /* 差错报文（1..4）与其他类型都投递给 raw socket。 */
        icmpv6_queue(src, static_cast<int>(ifindex), segment, length);
        return;
    }
}

} // namespace

bool ipv6_equal(const Ipv6Address& a, const Ipv6Address& b) {
    return memcmp(a.bytes, b.bytes, kIpv6AddrLen) == 0;
}

bool ipv6_is_zero(const Ipv6Address& address) {
    for (unsigned i = 0; i < kIpv6AddrLen; ++i) {
        if (address.bytes[i] != 0) return false;
    }
    return true;
}

bool ipv6_is_loopback(const Ipv6Address& address) {
    for (unsigned i = 0; i < kIpv6AddrLen - 1; ++i) {
        if (address.bytes[i] != 0) return false;
    }
    return address.bytes[kIpv6AddrLen - 1] == 1;
}

bool ipv6_is_multicast(const Ipv6Address& address) {
    return address.bytes[0] == 0xFF;
}

bool ipv6_is_link_local(const Ipv6Address& address) {
    return address.bytes[0] == 0xFE && (address.bytes[1] & 0xC0) == 0x80;
}

bool ipv6_is_solicited_node(const Ipv6Address& address) {
    return address.bytes[0] == 0xFF && address.bytes[1] == 0x02 &&
           address.bytes[11] == 0x01 && address.bytes[12] == 0xFF;
}

bool ipv6_prefix_match(const Ipv6Address& a, const Ipv6Address& b,
                       uint8_t prefix_len) {
    if (prefix_len > 128) return false;
    const unsigned full = prefix_len / 8;
    const unsigned rest = prefix_len % 8;
    if (full != 0 && memcmp(a.bytes, b.bytes, full) != 0) return false;
    if (rest != 0) {
        const uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - rest));
        if ((a.bytes[full] & mask) != (b.bytes[full] & mask)) return false;
    }
    return true;
}

void ipv6_solicited_node(const Ipv6Address& target, Ipv6Address* out) {
    if (out == nullptr) return;
    memset(out->bytes, 0, kIpv6AddrLen);
    out->bytes[0] = 0xFF;
    out->bytes[1] = 0x02;
    out->bytes[11] = 0x01;
    out->bytes[12] = 0xFF;
    out->bytes[13] = target.bytes[13];
    out->bytes[14] = target.bytes[14];
    out->bytes[15] = target.bytes[15];
}

void ipv6_eui64_from_mac(const MacAddress& mac, Ipv6Address* out) {
    if (out == nullptr) return;
    memset(out->bytes, 0, kIpv6AddrLen);
    out->bytes[0] = 0xFE;
    out->bytes[1] = 0x80;
    out->bytes[8] = static_cast<uint8_t>(mac.bytes[0] ^ 0x02);
    out->bytes[9] = mac.bytes[1];
    out->bytes[10] = mac.bytes[2];
    out->bytes[11] = 0xFF;
    out->bytes[12] = 0xFE;
    out->bytes[13] = mac.bytes[3];
    out->bytes[14] = mac.bytes[4];
    out->bytes[15] = mac.bytes[5];
}

void ipv6_multicast_mac(const Ipv6Address& address, MacAddress* out) {
    if (out == nullptr) return;
    out->bytes[0] = 0x33;
    out->bytes[1] = 0x33;
    out->bytes[2] = address.bytes[12];
    out->bytes[3] = address.bytes[13];
    out->bytes[4] = address.bytes[14];
    out->bytes[5] = address.bytes[15];
}

int ipv6_to_string(const Ipv6Address& address, char* out, unsigned capacity) {
    if (out == nullptr) return -1;
    uint16_t groups[8];
    for (unsigned i = 0; i < 8; ++i) {
        groups[i] = be16(address.bytes + i * 2);
    }
    int best_start = -1;
    int best_len = 0;
    for (unsigned i = 0; i < 8;) {
        if (groups[i] != 0) {
            ++i;
            continue;
        }
        unsigned j = i;
        while (j < 8 && groups[j] == 0) ++j;
        const int run = static_cast<int>(j - i);
        if (run > best_len) {
            best_len = run;
            best_start = static_cast<int>(i);
        }
        i = j;
    }
    if (best_len < 2) {
        best_start = -1;
        best_len = 0;
    }

    char text[48];
    unsigned n = 0;
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            text[n++] = ':';
            text[n++] = ':';
            i += best_len - 1;
            continue;
        }
        if (n != 0 && text[n - 1] != ':') text[n++] = ':';
        uint16_t value = groups[i];
        char digits[4];
        int count = 0;
        do {
            digits[count++] = "0123456789abcdef"[value & 0xF];
            value = static_cast<uint16_t>(value >> 4);
        } while (value != 0);
        while (count > 0) text[n++] = digits[--count];
    }
    if (n + 1 > capacity) return -1;
    memcpy(out, text, n);
    out[n] = 0;
    return static_cast<int>(n);
}

bool ipv6_from_string(const char* text, Ipv6Address* out) {
    if (text == nullptr || out == nullptr || *text == 0) return false;

    uint16_t groups[8];
    memset(groups, 0, sizeof(groups));
    int count = 0;
    int compress = -1;
    const char* p = text;

    if (p[0] == ':' && p[1] == ':') {
        compress = 0;
        p += 2;
        if (*p == 0) {
            memset(out->bytes, 0, kIpv6AddrLen);
            return true;
        }
    } else if (p[0] == ':') {
        return false;
    }

    while (*p != 0) {
        if (count >= 8) return false;
        const char* token = p;
        unsigned value = 0;
        int digits = 0;
        bool dotted = false;
        while (*p != 0 && *p != ':') {
            if (*p == '.') {
                dotted = true;
                break;
            }
            const int digit = hex_value(*p);
            if (digit < 0) return false;
            value = (value << 4) | static_cast<unsigned>(digit);
            if (++digits > 4) return false;
            ++p;
        }
        if (dotted) {
            /* 内嵌 IPv4 尾巴：占两个 16 位组。 */
            uint8_t quad[4];
            const char* q = token;
            for (unsigned i = 0; i < 4; ++i) {
                unsigned part = 0;
                int part_digits = 0;
                while (*q >= '0' && *q <= '9') {
                    part = part * 10 + static_cast<unsigned>(*q - '0');
                    if (part > 255) return false;
                    ++q;
                    ++part_digits;
                }
                if (part_digits == 0) return false;
                quad[i] = static_cast<uint8_t>(part);
                if (i < 3) {
                    if (*q != '.') return false;
                    ++q;
                }
            }
            if (count + 2 > 8) return false;
            groups[count++] =
                static_cast<uint16_t>((quad[0] << 8) | quad[1]);
            groups[count++] =
                static_cast<uint16_t>((quad[2] << 8) | quad[3]);
            p = q;
        } else {
            if (digits == 0) return false;
            groups[count++] = static_cast<uint16_t>(value);
        }

        if (*p == 0) break;
        ++p; /* 跳过单个 ':' */
        if (*p == ':') {
            if (compress >= 0) return false;
            compress = count;
            ++p;
            if (*p == 0) break;
        } else if (*p == 0) {
            return false; /* 尾随单个 ':' */
        }
    }

    if (compress < 0) {
        if (count != 8) return false;
    } else if (count >= 8) {
        return false; /* '::' 至少要压缩一组 */
    }

    uint16_t full[8];
    memset(full, 0, sizeof(full));
    if (compress < 0) {
        memcpy(full, groups, sizeof(full));
    } else {
        const int tail = count - compress;
        for (int i = 0; i < compress; ++i) full[i] = groups[i];
        for (int i = 0; i < tail; ++i) full[8 - tail + i] = groups[compress + i];
    }
    memset(out->bytes, 0, kIpv6AddrLen);
    for (unsigned i = 0; i < 8; ++i) put_be16(out->bytes + i * 2, full[i]);
    return true;
}

const Ipv6Config* ipv6_config(unsigned ifindex) {
    if (ifindex >= kMaxInterfaces) return nullptr;
    if (if_at(ifindex) == nullptr) return nullptr;
    return &s_configs[ifindex];
}

int ipv6_addr_add(unsigned ifindex, const Ipv6Address& address,
                  uint8_t prefix_len) {
    if (ifindex >= kMaxInterfaces || prefix_len > 128) return kNetErrInval;
    if (if_at(ifindex) == nullptr) return kNetErrNoDev;
    Ipv6Config* cfg = &s_configs[ifindex];
    for (unsigned i = 0; i < kMaxIpv6Addrs; ++i) {
        if (cfg->addresses[i].used) {
            if (ipv6_equal(cfg->addresses[i].address, address)) return 0;
            continue;
        }
        cfg->addresses[i].used = true;
        cfg->addresses[i].address = address;
        cfg->addresses[i].prefix_len = prefix_len;
        cfg->addresses[i].link_local = ipv6_is_link_local(address);
        cfg->addresses[i].tentative = false;
        cfg->configured = true;
        return 0;
    }
    return kNetErrNoBufs;
}

int ipv6_addr_del(unsigned ifindex, const Ipv6Address& address) {
    if (ifindex >= kMaxInterfaces) return kNetErrInval;
    Ipv6Config* cfg = &s_configs[ifindex];
    for (unsigned i = 0; i < kMaxIpv6Addrs; ++i) {
        if (!cfg->addresses[i].used) continue;
        if (!ipv6_equal(cfg->addresses[i].address, address)) continue;
        memset(&cfg->addresses[i], 0, sizeof(Ipv6AddressEntry));
        cfg->configured = false;
        for (unsigned j = 0; j < kMaxIpv6Addrs; ++j) {
            if (cfg->addresses[j].used) cfg->configured = true;
        }
        return 0;
    }
    return kNetErrNoEnt;
}

int ipv6_set_gateway(unsigned ifindex, const Ipv6Address& gateway) {
    if (ifindex >= kMaxInterfaces) return kNetErrInval;
    if (if_at(ifindex) == nullptr) return kNetErrNoDev;
    if (ipv6_is_zero(gateway) || ipv6_is_multicast(gateway)) {
        return kNetErrInval;
    }
    s_configs[ifindex].gateway = gateway;
    s_configs[ifindex].has_gateway = true;
    return 0;
}

bool ipv6_is_local(const Ipv6Address& address, int* out_ifindex) {
    for (unsigned i = 0; i < kMaxInterfaces; ++i) {
        const Ipv6Config* cfg = ipv6_config(i);
        if (cfg == nullptr) continue;
        for (unsigned j = 0; j < kMaxIpv6Addrs; ++j) {
            if (!cfg->addresses[j].used) continue;
            if (!ipv6_equal(cfg->addresses[j].address, address)) continue;
            if (out_ifindex != nullptr) *out_ifindex = static_cast<int>(i);
            return true;
        }
    }
    return false;
}

int ipv6_select_source(const Ipv6Address& dst, int scope_ifindex,
                       Ipv6Address* out_src, int* out_ifindex) {
    if (!s_initialized || out_src == nullptr || out_ifindex == nullptr) {
        return kNetErrNoDev;
    }
    int ifindex = -1;
    if (scope_ifindex >= 0) {
        if (if_at(static_cast<unsigned>(scope_ifindex)) == nullptr) {
            return kNetErrNoDev;
        }
        ifindex = scope_ifindex;
    } else {
        bool on_link = false;
        Ipv6Address next_hop{};
        ifindex = route_lookup(dst, &on_link, &next_hop);
        if (ifindex < 0) {
            s_stats.no_route++;
            return kNetErrEnetunreach;
        }
    }
    if (!pick_source_on_iface(static_cast<unsigned>(ifindex), dst, out_src)) {
        return kNetErrEnetunreach;
    }
    *out_ifindex = ifindex;
    return 0;
}

namespace {

int ipv6_send_from_hop_limit(const Ipv6Address& src, const Ipv6Address& dst,
                             uint8_t next_header, const void* payload,
                             unsigned length, int scope_ifindex,
                             uint8_t hop_limit) {
    if (!s_initialized) return kNetErrNoDev;
    int ifindex = -1;
    Ipv6Address next_hop{};
    if (scope_ifindex >= 0) {
        if (if_at(static_cast<unsigned>(scope_ifindex)) == nullptr) {
            return kNetErrNoDev;
        }
        ifindex = scope_ifindex;
        next_hop = dst;
        if (!ipv6_is_multicast(dst) && !ipv6_is_link_local(dst) &&
            !iface_prefix_match(static_cast<unsigned>(ifindex), dst)) {
            const Ipv6Config* cfg = ipv6_config(static_cast<unsigned>(ifindex));
            if (cfg != nullptr && cfg->has_gateway) next_hop = cfg->gateway;
        }
    } else {
        bool on_link = false;
        ifindex = route_lookup(dst, &on_link, &next_hop);
        if (ifindex < 0) {
            s_stats.no_route++;
            return kNetErrEnetunreach;
        }
    }

    Ipv6Address use_src = src;
    if (ipv6_is_zero(use_src)) {
        if (!pick_source_on_iface(static_cast<unsigned>(ifindex), dst,
                                  &use_src)) {
            return kNetErrEnetunreach;
        }
    }
    MacAddress dst_mac{};
    const int resolved = neighbor_resolve(static_cast<unsigned>(ifindex),
                                          next_hop, &dst_mac);
    if (resolved < 0) return resolved;
    return send_frame(static_cast<unsigned>(ifindex), dst_mac, use_src, dst,
                      next_header, payload, length, hop_limit);
}

} // namespace

int ipv6_send_from(const Ipv6Address& src, const Ipv6Address& dst,
                   uint8_t next_header, const void* payload, unsigned length,
                   int scope_ifindex) {
    return ipv6_send_from_hop_limit(src, dst, next_header, payload, length,
                                    scope_ifindex,
                                    static_cast<uint8_t>(kIpv6HopLimit));
}

int ipv6_send(const Ipv6Address& dst, uint8_t next_header, const void* payload,
              unsigned length) {
    Ipv6Address src{};
    return ipv6_send_from(src, dst, next_header, payload, length, -1);
}

int ipv6_send_scoped(const Ipv6Address& dst, uint8_t next_header,
                     const void* payload, unsigned length, int scope_ifindex) {
    Ipv6Address src{};
    return ipv6_send_from(src, dst, next_header, payload, length,
                          scope_ifindex);
}

uint16_t ipv6_pseudo_checksum(const Ipv6Address& src, const Ipv6Address& dst,
                              uint8_t next_header, const void* payload,
                              unsigned length) {
    uint32_t sum = 0;
    sum = checksum_accumulate(sum, src.bytes, kIpv6AddrLen);
    sum = checksum_accumulate(sum, dst.bytes, kIpv6AddrLen);
    const uint8_t lenbuf[4] = {static_cast<uint8_t>(length >> 24),
                               static_cast<uint8_t>(length >> 16),
                               static_cast<uint8_t>(length >> 8),
                               static_cast<uint8_t>(length)};
    sum = checksum_accumulate(sum, lenbuf, 4);
    sum += next_header; /* 3 字节零 + next header */
    sum = checksum_accumulate(sum, payload, length);
    return checksum_finish(sum);
}

void ipv6_receive_frame(unsigned ifindex, const void* frame, unsigned length,
                        void* ctx) {
    (void)ctx;
    if (!s_initialized) return;
    if (frame == nullptr || length < kEthHeaderLen + kIpv6HeaderLen) {
        s_stats.invalid++;
        return;
    }
    EthernetHeader eth{};
    if (!eth_parse(frame, length, &eth)) return;
    if (from_be16(eth.type) != kEtherTypeIpv6) return;

    const uint8_t* ip = static_cast<const uint8_t*>(frame) + kEthHeaderLen;
    const unsigned avail = length - kEthHeaderLen;
    if ((ip[0] >> 4) != 6) {
        s_stats.invalid++;
        return;
    }
    const uint16_t payload_len = be16(ip + 4);
    if (kIpv6HeaderLen + static_cast<unsigned>(payload_len) > avail) {
        s_stats.invalid++;
        return;
    }
    const uint8_t hop_limit = ip[7];
    uint8_t next_header = ip[6];
    Ipv6Address src{};
    Ipv6Address dst{};
    memcpy(src.bytes, ip + 8, kIpv6AddrLen);
    memcpy(dst.bytes, ip + 24, kIpv6AddrLen);

    s_stats.rx_frames++;
    s_stats.rx_bytes += length;

    const bool local = ipv6_is_local(dst);
    const bool multicast = ipv6_is_multicast(dst);
    if (!local && !multicast) {
        s_stats.not_local++;
        return;
    }
    if (multicast) {
        /* 只处理接口本地/链路本地组播（ff01::/16、ff02::/16）。 */
        if (ip[24] != 0xFF || (ip[25] != 0x01 && ip[25] != 0x02)) {
            s_stats.dropped++;
            return;
        }
    }
    neighbor_learn(ifindex, src, eth.src);

    unsigned offset = 0;
    while (true) {
        if (next_header == kIpv6NextHopByHop ||
            next_header == kIpv6NextRouting ||
            next_header == kIpv6NextDestOpts) {
            if (payload_len < offset + 2) {
                s_stats.invalid++;
                return;
            }
            const unsigned ext_len =
                (static_cast<unsigned>(ip[kIpv6HeaderLen + offset + 1]) + 1u) *
                8u;
            if (offset + ext_len > payload_len) {
                s_stats.invalid++;
                return;
            }
            next_header = ip[kIpv6HeaderLen + offset];
            offset += ext_len;
            continue;
        }
        if (next_header == kIpv6NextFragment) {
            if (payload_len < offset + 8) {
                s_stats.invalid++;
                return;
            }
            const uint16_t off_flags = be16(ip + kIpv6HeaderLen + offset + 2);
            /* 不做重组：只接受首片且不分片的报文。 */
            if ((off_flags & 0xFFF8u) != 0 || (off_flags & 0x0001u) != 0) {
                s_stats.fragments_dropped++;
                return;
            }
            next_header = ip[kIpv6HeaderLen + offset];
            offset += 8;
            continue;
        }
        if (next_header == kIpv6NextEsp || next_header == kIpv6NextAh) {
            s_stats.dropped++;
            return;
        }
        if (next_header == kIpv6NextNoNext) return;
        break;
    }

    const uint8_t* segment = ip + kIpv6HeaderLen + offset;
    const unsigned segment_len = payload_len - offset;

    if (next_header == kIpv6NextIcmpv6) {
        icmpv6_input(src, dst, ifindex, eth.src, hop_limit, segment,
                     segment_len);
        return;
    }
    if (next_header == kIpv6NextUdp) {
        udp6_input(src, dst, segment, segment_len,
                   static_cast<int>(ifindex));
        return;
    }
    /* TCP over IPv6 未实现（见 docs/net.md），其余协议同样只计数。 */
    s_stats.unknown_protocol++;
}

bool ipv6_init() {
    memset(s_configs, 0, sizeof(s_configs));
    memset(s_neighbors, 0, sizeof(s_neighbors));
    memset(&s_stats, 0, sizeof(s_stats));
    memset(s_icmp_sockets, 0, sizeof(s_icmp_sockets));
    s_neighbor_cursor = 0;
    s_initialized = false;

    if (!udp6_init()) return false;

    const int lo = if_find("lo");
    if (lo >= 0) {
        Ipv6Address loopback{};
        loopback.bytes[kIpv6AddrLen - 1] = 1;
        s_configs[lo].configured = true;
        s_configs[lo].addresses[0].used = true;
        s_configs[lo].addresses[0].address = loopback;
        s_configs[lo].addresses[0].prefix_len = 128;
        s_configs[lo].addresses[0].link_local = false;
    }

    s_initialized = true;

    /* 每个物理接口生成 EUI-64 链路本地地址。 */
    for (unsigned i = 0; i < kMaxInterfaces; ++i) {
        const NetInterface* iface = if_at(i);
        if (iface == nullptr || iface->loopback) continue;
        Ipv6Address link_local{};
        ipv6_eui64_from_mac(iface->mac, &link_local);
        ipv6_addr_add(i, link_local, 64);
    }

    /* 发 RS 并等待 RA；无全局地址时退回 QEMU slirp 的 fec0::/64 静态配置。 */
    bool sent_rs = false;
    for (unsigned i = 0; i < kMaxInterfaces; ++i) {
        const NetInterface* iface = if_at(i);
        if (iface == nullptr || iface->loopback || iface->admin_down) continue;
        if (!iface->link_up) continue;
        if (send_router_solicit(i) == 0) {
            s_stats.rs_sent++;
            sent_rs = true;
        }
    }
    if (sent_rs) {
        for (unsigned i = 0; i < 20000; ++i) {
            poll();
            bool has_global = false;
            for (unsigned j = 0; j < kMaxInterfaces && !has_global; ++j) {
                const Ipv6Config* cfg = ipv6_config(j);
                if (cfg == nullptr) continue;
                for (unsigned k = 0; k < kMaxIpv6Addrs; ++k) {
                    if (cfg->addresses[k].used &&
                        !cfg->addresses[k].link_local) {
                        has_global = true;
                        break;
                    }
                }
            }
            if (has_global) break;
        }
    }

    bool has_global = false;
    for (unsigned i = 0; i < kMaxInterfaces && !has_global; ++i) {
        const Ipv6Config* cfg = ipv6_config(i);
        if (cfg == nullptr) continue;
        for (unsigned j = 0; j < kMaxIpv6Addrs; ++j) {
            if (cfg->addresses[j].used && !cfg->addresses[j].link_local) {
                has_global = true;
                break;
            }
        }
    }
    if (!has_global) {
        const int physical = first_physical_up();
        if (physical >= 0) {
            Ipv6Address address{}; /* fec0::15 */
            address.bytes[0] = 0xFE;
            address.bytes[1] = 0xC0;
            address.bytes[15] = 0x15;
            ipv6_addr_add(static_cast<unsigned>(physical), address, 64);
            Ipv6Address gateway{}; /* fec0::2 */
            gateway.bytes[0] = 0xFE;
            gateway.bytes[1] = 0xC0;
            gateway.bytes[15] = 0x02;
            ipv6_set_gateway(static_cast<unsigned>(physical), gateway);
        }
    }
    return true;
}

const Ipv6Stats& ipv6_stats() { return s_stats; }

int icmpv6_open() {
    if (!s_initialized) return kNetErrNoDev;
    for (unsigned i = 0; i < kMaxIcmpv6Sockets; ++i) {
        if (s_icmp_sockets[i].used) continue;
        memset(&s_icmp_sockets[i], 0, sizeof(Icmpv6Socket));
        s_icmp_sockets[i].used = true;
        return static_cast<int>(i);
    }
    return kNetErrNoBufs;
}

int icmpv6_close(int handle) {
    if (handle < 0 || handle >= static_cast<int>(kMaxIcmpv6Sockets)) {
        return kNetErrNoDev;
    }
    if (!s_icmp_sockets[handle].used) return kNetErrNoDev;
    memset(&s_icmp_sockets[handle], 0, sizeof(Icmpv6Socket));
    return 0;
}

unsigned icmpv6_socket_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxIcmpv6Sockets; ++i) {
        if (s_icmp_sockets[i].used) ++count;
    }
    return count;
}

bool icmpv6_readable(int handle) {
    if (handle < 0 || handle >= static_cast<int>(kMaxIcmpv6Sockets)) {
        return false;
    }
    return s_icmp_sockets[handle].used && s_icmp_sockets[handle].count != 0;
}

int icmpv6_sendto(int handle, const Ipv6Address& dst, const void* data,
                  unsigned length, int scope_ifindex) {
    if (!s_initialized) return kNetErrNoDev;
    if (handle < 0 || handle >= static_cast<int>(kMaxIcmpv6Sockets) ||
        !s_icmp_sockets[handle].used) {
        return kNetErrNoDev;
    }
    if (data == nullptr || length < 4) return kNetErrInval;
    if (length > kIpv6MaxPayload) return kNetErrEmsgsize;

    Ipv6Address src{};
    int ifindex = -1;
    const int selected = ipv6_select_source(dst, scope_ifindex, &src, &ifindex);
    if (selected < 0) return selected;

    uint8_t segment[8 + kIpv6MaxPayload];
    memcpy(segment, data, length);
    segment[2] = 0;
    segment[3] = 0;
    /* raw ICMPv6 的校验和由内核统一计算（Linux 语义）。 */
    put_be16(segment + 2,
             ipv6_pseudo_checksum(src, dst, kIpv6NextIcmpv6, segment, length));
    return ipv6_send_from(src, dst, kIpv6NextIcmpv6, segment, length, ifindex);
}

int icmpv6_recvfrom(int handle, Ipv6Address* src, int* out_scope,
                    void* buffer, unsigned capacity, unsigned* out_len,
                    unsigned timeout_polls) {
    if (!s_initialized) return kNetErrNoDev;
    if (handle < 0 || handle >= static_cast<int>(kMaxIcmpv6Sockets) ||
        !s_icmp_sockets[handle].used) {
        return kNetErrNoDev;
    }
    if (buffer == nullptr && capacity != 0) return kNetErrInval;
    Icmpv6Socket& socket = s_icmp_sockets[handle];
    if (out_len != nullptr) *out_len = 0;
    if (socket.count == 0 && timeout_polls == 0) return kNetErrAgain;
    for (unsigned i = 0; i < timeout_polls && socket.count == 0; ++i) {
        poll();
        __asm__ volatile("pause");
    }
    if (socket.count == 0) {
        if (timeout_polls <= 1) return kNetErrAgain;
        return kNetErrEtimedout;
    }
    const Icmpv6Record& record = socket.queue[socket.head];
    const unsigned copied =
        record.length < capacity ? record.length : capacity;
    if (copied != 0) memcpy(buffer, record.data, copied);
    if (src != nullptr) *src = record.src;
    if (out_scope != nullptr) *out_scope = record.scope_ifindex;
    if (out_len != nullptr) *out_len = record.length;
    socket.head = (socket.head + 1) % kIcmpv6RxQueueDepth;
    socket.count--;
    return 0;
}

#if WENKERNEL_SELFTEST
int ipv6_selftest() {
    if (!s_initialized) return -1;
    bool ok = true;

    /* 1. 文本格式化与解析：覆盖零压缩、单组、全零。 */
    struct FormatCase {
        const char* input;
        const char* expected;
    };
    const FormatCase cases[] = {
        {"::", "::"},
        {"::1", "::1"},
        {"2001:db8::1", "2001:db8::1"},
        {"fe80::1", "fe80::1"},
        {"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
        {"ff02::1:ff00:1", "ff02::1:ff00:1"},
    };
    bool format_ok = true;
    for (const FormatCase& item : cases) {
        Ipv6Address parsed{};
        char text[48];
        Ipv6Address roundtrip{};
        if (!ipv6_from_string(item.input, &parsed)) {
            format_ok = false;
            break;
        }
        if (ipv6_to_string(parsed, text, sizeof(text)) < 0 ||
            !ipv6_from_string(text, &roundtrip) ||
            !ipv6_equal(parsed, roundtrip) ||
            !text_equal(text, item.expected)) {
            format_ok = false;
            break;
        }
    }
    serial_write_str("[net] ipv6 address format -> ");
    serial_puts_line(format_ok ? "PASS" : "FAIL");
    ok = ok && format_ok;

    /* 2. UDP over IPv6 回环。 */
    const int udp_result = udp6_selftest();
    ok = ok && udp_result == 1;

    /* 3. raw ICMPv6 echo：向 ::1 发请求，内核代答后收回显。 */
    bool echo_ok = false;
    const int raw = icmpv6_open();
    if (raw >= 0) {
        uint8_t request[17];
        memset(request, 0, sizeof(request));
        request[0] = 128; /* echo request */
        request[4] = 0x12; /* id */
        request[5] = 0x34;
        request[6] = 0x00; /* seq */
        request[7] = 0x01;
        memcpy(request + 8, "wenkernel", 9);
        Ipv6Address loopback{};
        loopback.bytes[kIpv6AddrLen - 1] = 1;
        if (icmpv6_sendto(raw, loopback, request, sizeof(request), -1) == 0) {
            uint8_t reply[64];
            Ipv6Address src{};
            unsigned out_len = 0;
            if (icmpv6_recvfrom(raw, &src, nullptr, reply, sizeof(reply),
                                &out_len, 2000) == 0) {
                echo_ok = out_len == sizeof(request) && reply[0] == 129 &&
                          memcmp(reply + 4, request + 4, sizeof(request) - 4) == 0 &&
                          ipv6_is_loopback(src);
            }
        }
        icmpv6_close(raw);
    }
    serial_write_str("[net] ipv6 icmpv6 echo -> ");
    serial_puts_line(echo_ok ? "PASS" : "FAIL");
    ok = ok && echo_ok;

    /* 4. 邻居发现：注入 NS，期待内核回 NA。 */
    bool nd_ok = false;
    const int lo = if_find("lo");
    if (lo >= 0) {
        uint8_t frame[kEthHeaderLen + kIpv6HeaderLen + 32];
        memset(frame, 0, sizeof(frame));
        EthernetHeader eth{};
        eth.type = to_be16(kEtherTypeIpv6);
        memcpy(frame, &eth, sizeof(eth));
        uint8_t* ip = frame + kEthHeaderLen;
        ip[0] = 0x60;
        put_be16(ip + 4, 32);
        ip[6] = kIpv6NextIcmpv6;
        ip[7] = 255; /* ND 要求 hop limit = 255 */
        ip[23] = 1;  /* src ::1 */
        ip[39] = 1;  /* dst ::1 */
        uint8_t* icmp = ip + kIpv6HeaderLen;
        icmp[0] = 135; /* NS */
        icmp[23] = 0x01; /* target ::1 的最后一个字节 */
        icmp[24] = 1; /* source link-layer address */
        icmp[25] = 1;
        Ipv6Address self{};
        self.bytes[kIpv6AddrLen - 1] = 1;
        put_be16(icmp + 2,
                 ipv6_pseudo_checksum(self, self, kIpv6NextIcmpv6, icmp, 32));
        const uint64_t before = s_stats.na_sent;
        receive(static_cast<unsigned>(lo), frame, sizeof(frame));
        nd_ok = s_stats.na_sent > before;
    }
    serial_write_str("[net] ipv6 nd na reply -> ");
    serial_puts_line(nd_ok ? "PASS" : "FAIL");
    ok = ok && nd_ok;

    /* 5. 链路对端可达（有物理链路且配了默认网关才跑）：向网关发 ICMPv6
     * echo，验证「NS/NA 解析 → 报文出线 → 对端回显」这条真实路径。
     * QEMU slirp 的 IPv6 网段是 fec0::/64（网关 fec0::2），没有网卡时 SKIP。 */
    bool wire_ran = false;
    bool wire_ok = true;
    const int wire_ifindex = first_physical_up();
    if (wire_ifindex >= 0) {
        const Ipv6Config* wire_cfg =
            ipv6_config(static_cast<unsigned>(wire_ifindex));
        if (wire_cfg != nullptr && wire_cfg->has_gateway &&
            !ipv6_is_link_local(wire_cfg->gateway)) {
            const Ipv6Address gateway = wire_cfg->gateway;
            const int sock = icmpv6_open();
            if (sock >= 0) {
                uint8_t request[17];
                memset(request, 0, sizeof(request));
                request[0] = 128; /* echo request */
                request[4] = 0x57; /* id */
                request[5] = 0x36;
                request[6] = 0x00; /* seq */
                request[7] = 0x02;
                memcpy(request + 8, "wenkernel", 9);
                wire_ran = true;
                wire_ok = false;
                if (icmpv6_sendto(sock, gateway, request, sizeof(request),
                                  wire_ifindex) == 0) {
                    uint8_t reply[64];
                    Ipv6Address src{};
                    unsigned out_len = 0;
                    if (icmpv6_recvfrom(sock, &src, nullptr, reply,
                                        sizeof(reply), &out_len, 3000) == 0) {
                        wire_ok = out_len == sizeof(request) &&
                                  reply[0] == 129 &&
                                  memcmp(reply + 4, request + 4, sizeof(request) - 4) == 0 &&
                                  ipv6_equal(src, gateway);
                    }
                }
                icmpv6_close(sock);
            }
        }
    }
    serial_write_str("[net] ipv6 ping6 gateway -> ");
    serial_puts_line(wire_ran ? (wire_ok ? "PASS" : "FAIL") : "SKIP");
    ok = ok && (!wire_ran || wire_ok);

    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net
