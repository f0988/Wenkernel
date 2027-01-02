/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/ipv4.h"

#include "config/serial.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/memory.h"
#include "kernel/time/timer.h"
#include "net/arp.h"
#include "net/checksum.h"
#include "net/dhcp.h"
#include "net/icmp.h"
#include "net/ipv6.h"
#include "net/tcp.h"
#include "net/udp.h"

namespace wenkernel::net {

namespace {

constexpr uint8_t kIpv4Version = 4;
constexpr uint8_t kIpv4DefaultTtl = 64;
constexpr uint16_t kIpv4FlagMoreFragments = 0x2000;
constexpr uint16_t kIpv4FragmentMask = 0x3FFF; /* MF + fragment offset */

Ipv4Config s_configs[kMaxInterfaces] = {};

/* M10.31：静态路由表（SIOCADDRT/SIOCDELRT 写面）。不参与 DHCP/静态
 * 配置的自动路由；find_route 先按最长前缀匹配这里，再落回原有的
 * 「接口子网 + 配置网关」逻辑。 */
struct StaticRoute {
    bool used;
    unsigned ifindex;
    IpAddress dst;
    IpAddress netmask;
    IpAddress gateway; /* 全零 = 直连（next_hop = dst） */
};

constexpr unsigned kMaxStaticRoutes = 8;
StaticRoute s_routes[kMaxStaticRoutes] = {};
Ipv4Stats s_stats = {};
bool s_initialized = false;
uint16_t s_next_id = 1;

/* ---- M34：IPv4 分片重组（接收侧） ----
 *
 * 此前收到任何带 MF/offset 的包都直接丢弃并计入 fragment_dropped：对端
 * 发大于 MTU 的 UDP 报文（DNS EDNS、NFSv3 大读、部分 DHCP 选项）全部
 * 丢失。这里实现一个 4 槽、按 8 字节偏移位图的重组表：
 *  - 键 = {src, dst, id, proto}；超时 30 s 丢弃（Linux 的默认口径）；
 *  - 重叠分片「先到先得」（已覆盖的 8 字节单元不再被后来的覆盖），
 *    与 Linux 的保守策略一致；
 *  - 只有同时具备「MF=0 的末片」与「0..total 全单元覆盖」才投递上层。
 * 槽位与缓冲都是静态的（4 × 64 KiB），不做动态分配：分片路径不能失败。 */
constexpr unsigned kReasmSlots = 4;
constexpr unsigned kReasmMaxPayload = 65536;
constexpr unsigned kReasmUnits = kReasmMaxPayload / 8; /* 8192 个 8 字节单元 */

struct ReasmSlot {
    bool used;
    bool have_last;
    uint8_t proto;
    uint16_t id;
    IpAddress src;
    IpAddress dst;
    uint64_t stamp;
    unsigned total; /* 完整负载长度（由末片确定） */
    unsigned bytes; /* 已覆盖字节数 */
    uint8_t bitmap[kReasmUnits / 8];
    uint8_t data[kReasmMaxPayload];
};

ReasmSlot s_reasm[kReasmSlots] = {};

unsigned reasm_timeout_ticks() {
    const uint64_t hz = wenkernel::time::timer_frequency();
    return static_cast<unsigned>(hz * 30 == 0 ? 1 : hz * 30);
}

void reasm_reset(ReasmSlot* s) {
    s->used = false;
    s->have_last = false;
    s->proto = 0;
    s->id = 0;
    s->stamp = 0;
    s->total = 0;
    s->bytes = 0;
    memset(s->bitmap, 0, sizeof(s->bitmap));
}

ReasmSlot* reasm_find(const Ipv4Header& h, bool create) {
    const uint64_t now = wenkernel::time::timer_ticks();
    const unsigned timeout = reasm_timeout_ticks();
    ReasmSlot* free_slot = nullptr;
    ReasmSlot* oldest = nullptr;
    for (unsigned i = 0; i < kReasmSlots; ++i) {
        ReasmSlot& s = s_reasm[i];
        if (!s.used) {
            if (free_slot == nullptr) {
                free_slot = &s;
            }
            continue;
        }
        if (now > s.stamp + timeout) {
            /* 超时丢弃：半个数据报永远等不到剩下的分片。 */
            s_stats.fragment_timeout++;
            reasm_reset(&s);
            if (free_slot == nullptr) {
                free_slot = &s;
            }
            continue;
        }
        if (s.id == from_be16(h.id) && s.proto == h.protocol &&
            memcmp(&s.src, &h.src, sizeof(IpAddress)) == 0 &&
            memcmp(&s.dst, &h.dst, sizeof(IpAddress)) == 0) {
            s.stamp = now;
            return &s;
        }
        if (oldest == nullptr || s.stamp < oldest->stamp) {
            oldest = &s;
        }
    }
    if (!create) {
        return nullptr;
    }
    ReasmSlot* s = free_slot != nullptr ? free_slot : oldest;
    if (s == nullptr) {
        return nullptr;
    }
    if (s->used) {
        s_stats.fragment_evicted++; /* 表满：淘汰最老的一组 */
    }
    reasm_reset(s);
    s->used = true;
    s->proto = h.protocol;
    s->id = from_be16(h.id);
    s->src = h.src;
    s->dst = h.dst;
    s->stamp = now;
    return s;
}

/* 把 [off, off+len) 写进重组缓冲，返回本次新覆盖的字节数。
 * 单元粒度是 8 字节（IPv4 分片偏移的单位）。非末片的长度必须是 8 的
 * 倍数（RFC 791 要求），调用方已校验，因此「标记整单元」是精确的；
 * 末片的最后一个单元可能不足 8 字节，但检查只覆盖到 ceil(total/8)，
 * 不会把不存在的字节算成已到。 */
unsigned reasm_store(ReasmSlot* s, unsigned off, const uint8_t* data, unsigned len) {
    unsigned fresh = 0;
    const unsigned first_unit = off / 8;
    const unsigned end_unit = (off + len + 7) / 8;
    for (unsigned unit = first_unit; unit < end_unit; ++unit) {
        const unsigned byte = unit / 8;
        const uint8_t mask = static_cast<uint8_t>(1u << (unit % 8));
        if ((s->bitmap[byte] & mask) != 0) {
            continue; /* 先到先得：已覆盖的单元不覆盖、不重复计数 */
        }
        const unsigned ustart = unit * 8;
        const unsigned uend = ustart + 8;
        const unsigned from = ustart > off ? ustart : off;
        const unsigned to = uend < off + len ? uend : off + len;
        if (from >= to) {
            continue;
        }
        memcpy(s->data + from, data + (from - off), to - from);
        s->bitmap[byte] = static_cast<uint8_t>(s->bitmap[byte] | mask);
        fresh += to - from;
    }
    return fresh;
}

/* 是否 0..total 的所有 8 字节单元都已到达。 */
bool reasm_complete(const ReasmSlot* s) {
    if (!s->have_last || s->total == 0) {
        return false;
    }
    const unsigned units = (s->total + 7) / 8;
    for (unsigned unit = 0; unit < units; ++unit) {
        const uint8_t mask = static_cast<uint8_t>(1u << (unit % 8));
        if ((s->bitmap[unit / 8] & mask) == 0) {
            return false;
        }
    }
    return true;
}

/* 上层协议投递（正常路径与重组完成共用）。 */
void ipv4_dispatch(uint8_t protocol, const IpAddress& src, const IpAddress& dst,
                   const uint8_t* payload, unsigned len) {
    if (protocol == kIpProtoUdp) {
        udp_input(src, dst, payload, len);
    } else if (protocol == kIpProtoTcp) {
        tcp_input(src, dst, payload, len);
    } else if (protocol == kIpProtoIcmp) {
        icmp_input(src, dst, payload, len);
    } else {
        s_stats.unknown_protocol++;
    }
}

/* 处理一个分片；凑齐时直接投递上层。 */
void ipv4_handle_fragment(const Ipv4Header& h, const uint8_t* payload, unsigned plen,
                          unsigned frag_off, bool more) {
    if (plen == 0 || frag_off + plen > kReasmMaxPayload) {
        s_stats.fragment_dropped++;
        return;
    }
    if (more && (plen % 8) != 0) {
        /* RFC 791：非末片的负载长度必须是 8 的倍数，否则偏移无法表达。 */
        s_stats.fragment_dropped++;
        return;
    }
    ReasmSlot* s = reasm_find(h, true);
    if (s == nullptr) {
        s_stats.fragment_dropped++;
        return;
    }
    if (s->have_last && frag_off + plen > s->total) {
        s_stats.fragment_dropped++; /* 超出已确定的报文长度：非法分片 */
        return;
    }
    const unsigned fresh = reasm_store(s, frag_off, payload, plen);
    if (fresh < plen) {
        s_stats.fragment_overlap++;
    }
    s->bytes += fresh;
    if (!more) {
        s->have_last = true;
        s->total = frag_off + plen;
    }
    if (!reasm_complete(s)) {
        return;
    }
    /* 投递必须在 reset 之前：上层可能同步回包（ICMP echo 直接构造应答）。 */
    const uint8_t proto = s->proto;
    const IpAddress src = s->src;
    const IpAddress dst = s->dst;
    const unsigned total = s->total;
    ipv4_dispatch(proto, src, dst, s->data, total);
    reasm_reset(s);
    s_stats.fragment_reassembled++;
}

uint32_t prefix_to_mask(unsigned prefix_len) {
    if (prefix_len == 0) {
        return 0;
    }
    if (prefix_len >= 32) {
        return 0xFFFFFFFFu;
    }
    return 0xFFFFFFFFu << (32 - prefix_len);
}

void append_decimal(char* out, unsigned& pos, unsigned value) {
    char digits[3];
    unsigned count = 0;
    if (value == 0) {
        out[pos++] = '0';
        return;
    }
    while (value != 0 && count < sizeof(digits)) {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    }
    while (count > 0) {
        out[pos++] = digits[--count];
    }
}

/* 性能（M11 perf 轮）：回环路由每次查找都做字符串比较；"lo" 在
 * link::init 最先注册且接口表此后只增不改名，首查后缓存索引即可。 */
unsigned lo_ifindex() {
    static unsigned s_lo_index = kMaxInterfaces;
    static bool s_lo_resolved = false;
    if (!s_lo_resolved) {
        const int index = net::if_find("lo");
        s_lo_index = index >= 0 ? static_cast<unsigned>(index) : kMaxInterfaces;
        s_lo_resolved = true;
    }
    return s_lo_index;
}

struct Route {
    unsigned ifindex;
    IpAddress next_hop;
};

bool find_route(const IpAddress& dst, Route* out) {
    if (out == nullptr) {
        return false;
    }
    if (ip_is_loopback(dst)) {
        const unsigned lo = lo_ifindex();
        if (lo >= kMaxInterfaces || !s_configs[lo].configured) {
            return false;
        }
        out->ifindex = lo;
        out->next_hop = dst;
        return true;
    }

    /* M10.31：静态路由表优先，最长前缀（掩码主机序数值最大）胜出；
     * 出接口链路 down 或管理态 down 的条目跳过。 */
    {
        const StaticRoute* best = nullptr;
        uint32_t best_mask = 0;
        const uint32_t dst_host = ip_to_host(dst);
        for (unsigned i = 0; i < kMaxStaticRoutes; i++) {
            const StaticRoute& r = s_routes[i];
            if (!r.used) {
                continue;
            }
            const NetInterface* iface = net::if_at(r.ifindex);
            if (iface == nullptr || !iface->used || !iface->link_up ||
                iface->admin_down) {
                continue;
            }
            const uint32_t mask = ip_to_host(r.netmask);
            if ((dst_host & mask) != (ip_to_host(r.dst) & mask)) {
                continue;
            }
            if (best == nullptr || mask > best_mask) {
                best = &r;
                best_mask = mask;
            }
        }
        if (best != nullptr) {
            out->ifindex = best->ifindex;
            out->next_hop = ip_is_zero(best->gateway) ? dst : best->gateway;
            return true;
        }
    }

    /* M10.20：受限广播不需要接口已配置——DHCP DISCOVER 阶段接口还没有
     * 地址。取第一个 link_up 的物理接口，next_hop 记广播地址，发送侧
     * 据此直接用以太网广播 MAC，不做 ARP。 */
    if (ip_is_broadcast(dst)) {
        for (unsigned i = 0; i < kMaxInterfaces; i++) {
            NetInterface* iface = net::if_at(i);
            if (iface == nullptr || iface->loopback) {
                continue;
            }
            if (!iface->link_up || iface->admin_down) {
                continue;
            }
            out->ifindex = i;
            out->next_hop = dst;
            return true;
        }
        return false;
    }

    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        NetInterface* iface = net::if_at(i);
        if (iface == nullptr || iface->loopback || !s_configs[i].configured) {
            continue;
        }
        if (!iface->link_up || iface->admin_down) {
            continue;
        }
        const uint32_t dst_host = ip_to_host(dst);
        const uint32_t local_host = ip_to_host(s_configs[i].address);
        const uint32_t mask = ip_to_host(s_configs[i].netmask);
        if ((dst_host & mask) == (local_host & mask)) {
            out->ifindex = i;
            out->next_hop = dst;
            return true;
        }
        if (!ip_is_zero(s_configs[i].gateway)) {
            out->ifindex = i;
            out->next_hop = s_configs[i].gateway;
            return true;
        }
    }
    return false;
}

void ipv4_receive_frame(unsigned ifindex, const void* frame, unsigned length,
                        void* ctx) {
    (void)ctx;
    if (frame == nullptr || length < kEthHeaderLen) {
        return;
    }
    EthernetHeader eth{};
    if (!eth_parse(frame, length, &eth)) {
        return;
    }
    const uint16_t ether_type = from_be16(eth.type);
    if (ether_type == kEtherTypeArp) {
        arp_receive(ifindex, static_cast<const uint8_t*>(frame) + kEthHeaderLen,
                    length - kEthHeaderLen);
        return;
    }
    /* M35：IPv6 与 IPv4 共用同一个 RX handler，按 EtherType 分流。 */
    if (ether_type == kEtherTypeIpv6) {
        ipv6_receive_frame(ifindex, frame, length, ctx);
        return;
    }
    if (ether_type != kEtherTypeIpv4 ||
        length < kEthHeaderLen + kIpv4HeaderLen) {
        return;
    }

    const uint8_t* packet = static_cast<const uint8_t*>(frame) + kEthHeaderLen;
    const unsigned packet_len = length - kEthHeaderLen;
    Ipv4Header header{};
    memcpy(&header, packet, sizeof(header));

    const unsigned ihl = static_cast<unsigned>(header.version_ihl & 0x0F) * 4;
    if ((header.version_ihl >> 4) != kIpv4Version ||
        ihl < kIpv4HeaderLen || ihl > packet_len) {
        KDBG("net", "rx drop: bad ihl/version (ihl=%u v=%u)", ihl,
             header.version_ihl >> 4);
        s_stats.rx_dropped++;
        return;
    }
    const unsigned total_len = from_be16(header.total_len);
    if (total_len < ihl || total_len > packet_len) {
        KDBG("net", "rx drop: bad total_len (%u ihl=%u plen=%u)", total_len,
             ihl, packet_len);
        s_stats.rx_dropped++;
        return;
    }
    if (checksum16(packet, ihl) != 0) {
        KDBG("net", "rx drop: ip checksum error");
        s_stats.checksum_errors++;
        return;
    }
    /* DF（0x4000）不影响接收：本机不做转发，带 DF 的包照常投递。
     * MF 与偏移在下面统一交给分片重组处理。 */
    if (header.ttl == 0) {
        KDBG("net", "rx drop: ttl=0");
        s_stats.rx_dropped++;
        return;
    }
    if (!ipv4_is_local(header.dst)) {
        /* 不实现路由器转发：目的不是本机的包直接丢弃。 */
        char dst_text[16];
        if (ip_to_string(header.dst, dst_text, sizeof(dst_text)) == nullptr) {
            dst_text[0] = '?';
            dst_text[1] = '\0';
        }
        KDBG("net", "rx drop: not local (dst=%s)", dst_text);
        s_stats.not_local++;
        return;
    }

    s_stats.rx_packets++;
    s_stats.rx_bytes += total_len;
    if (header.protocol == kIpProtoUdp || header.protocol == kIpProtoTcp ||
        header.protocol == kIpProtoIcmp) {
        char src_text[16];
        if (ip_to_string(header.src, src_text, sizeof(src_text)) == nullptr) {
            src_text[0] = '?';
            src_text[1] = '\0';
        }
        KDBG("net", "rx proto=%u len=%u src=%s", header.protocol, total_len,
             src_text);
    }
    const uint16_t flags_frag = from_be16(header.flags_frag);
    const bool more_fragments = (flags_frag & kIpv4FlagMoreFragments) != 0;
    const unsigned frag_offset = static_cast<unsigned>(flags_frag & 0x1FFF) * 8u;
    if (more_fragments || frag_offset != 0) {
        ipv4_handle_fragment(header, packet + ihl, total_len - ihl, frag_offset,
                             more_fragments);
        return;
    }
    ipv4_dispatch(header.protocol, header.src, header.dst, packet + ihl,
                  total_len - ihl);
}

#if WENKERNEL_SELFTEST
void build_selftest_frame(unsigned char* frame, const MacAddress& mac,
                          uint8_t protocol, const IpAddress& src,
                          const IpAddress& dst, uint16_t flags_frag,
                          bool corrupt_checksum, unsigned payload_len) {
    memset(frame, 0, kEthHeaderLen + kIpv4HeaderLen + payload_len);
    EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(frame);
    eth->dst = mac;
    eth->src = mac;
    eth->type = to_be16(kEtherTypeIpv4);

    Ipv4Header* ip = reinterpret_cast<Ipv4Header*>(frame + kEthHeaderLen);
    ip->version_ihl = 0x45;
    ip->tos = 0;
    ip->total_len = to_be16(static_cast<uint16_t>(kIpv4HeaderLen + payload_len));
    ip->id = to_be16(0x1234);
    ip->flags_frag = to_be16(flags_frag);
    ip->ttl = kIpv4DefaultTtl;
    ip->protocol = protocol;
    ip->src = src;
    ip->dst = dst;
    ip->checksum = to_be16(checksum16(ip, kIpv4HeaderLen));
    if (corrupt_checksum) {
        ip->checksum = static_cast<uint16_t>(ip->checksum ^ 0xFFFFu);
    }
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

uint32_t ip_to_host(const IpAddress& address) {
    return (static_cast<uint32_t>(address.bytes[0]) << 24) |
           (static_cast<uint32_t>(address.bytes[1]) << 16) |
           (static_cast<uint32_t>(address.bytes[2]) << 8) |
           static_cast<uint32_t>(address.bytes[3]);
}

IpAddress ip_from_host(uint32_t address) {
    IpAddress out{};
    out.bytes[0] = static_cast<uint8_t>((address >> 24) & 0xFF);
    out.bytes[1] = static_cast<uint8_t>((address >> 16) & 0xFF);
    out.bytes[2] = static_cast<uint8_t>((address >> 8) & 0xFF);
    out.bytes[3] = static_cast<uint8_t>(address & 0xFF);
    return out;
}

bool ip_equal(const IpAddress& a, const IpAddress& b) {
    for (unsigned i = 0; i < 4; i++) {
        if (a.bytes[i] != b.bytes[i]) {
            return false;
        }
    }
    return true;
}

bool ip_is_zero(const IpAddress& address) {
    return address.bytes[0] == 0 && address.bytes[1] == 0 &&
           address.bytes[2] == 0 && address.bytes[3] == 0;
}

bool ip_is_loopback(const IpAddress& address) {
    return address.bytes[0] == 127;
}

/* M10.20：受限广播。DHCP DISCOVER 发往这里，OFFER/ACK 的目的地址也是
 * 这里（客户端尚未有地址，服务器只能广播回）。子网定向广播
 * （all-ones 主机部分）不做——本内核单接口场景用不到。 */
bool ip_is_broadcast(const IpAddress& address) {
    return address.bytes[0] == 255 && address.bytes[1] == 255 &&
           address.bytes[2] == 255 && address.bytes[3] == 255;
}

const char* ip_to_string(const IpAddress& address, char* out, unsigned out_len) {
    if (out == nullptr || out_len < 16) {
        return nullptr;
    }
    unsigned pos = 0;
    for (unsigned i = 0; i < 4; i++) {
        append_decimal(out, pos, address.bytes[i]);
        if (i < 3) {
            out[pos++] = '.';
        }
    }
    out[pos] = '\0';
    return out;
}

bool ipv4_init() {
    if (s_initialized) {
        return true;
    }
    memset(s_configs, 0, sizeof(s_configs));
    memset(s_routes, 0, sizeof(s_routes));
    memset(&s_stats, 0, sizeof(s_stats));
    s_next_id = 1;

    const int lo = net::if_find("lo");
    if (lo < 0) {
        return false;
    }
    const IpAddress loopback = ip_from_host(0x7F000001u); /* 127.0.0.1 */
    if (!ipv4_configure(static_cast<unsigned>(lo), loopback, 8, IpAddress{})) {
        return false;
    }

    /* M10.20：物理接口先跑 DHCP（slirp 有内置服务器；真机从网络拿
     * 地址），失败退回 QEMU user-net 的固定客户机地址，零回归。
     * dhcp_run 依赖已注册的 RX handler 与已初始化的 UDP 层，故
     * s_initialized 提前到 tcp_init 之后置位（send 路径要检查它）。 */
    unsigned phys = kMaxInterfaces;
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        NetInterface* iface = net::if_at(i);
        if (iface == nullptr || iface->loopback) {
            continue;
        }
        phys = i;
        break;
    }

    net::set_rx_handler(ipv4_receive_frame, nullptr);
    arp_init();
    udp_init();
    tcp_init();
    icmp_init();
    s_initialized = true;

    bool configured = false;
    if (phys < kMaxInterfaces) {
        configured = dhcp_run(phys);
    }
    if (phys < kMaxInterfaces && !configured) {
        const IpAddress guest = ip_from_host(0x0A00020Fu);     /* 10.0.2.15 */
        const IpAddress gateway = ip_from_host(0x0A000202u);   /* 10.0.2.2 */
        (void)ipv4_configure(phys, guest, 24, gateway);
        char text[16];
        if (ip_to_string(guest, text, sizeof(text)) != nullptr) {
            serial_write_str("[net] ipv4 ");
            serial_write_str(net::if_at(phys)->name);
            serial_write_str(": ");
            serial_write_str(text);
            serial_puts_line("/24 gw=10.0.2.2 (static fallback)");
        }
    }

    return true;
}

bool ipv4_configure(unsigned ifindex, const IpAddress& address,
                    unsigned prefix_len, const IpAddress& gateway) {
    if (ifindex >= kMaxInterfaces || prefix_len > 32) {
        return false;
    }
    Ipv4Config& config = s_configs[ifindex];
    config.configured = true;
    config.address = address;
    config.netmask = ip_from_host(prefix_to_mask(prefix_len));
    config.gateway = gateway;
    return true;
}

const Ipv4Config* ipv4_config(unsigned ifindex) {
    if (ifindex >= kMaxInterfaces || !s_configs[ifindex].configured) {
        return nullptr;
    }
    return &s_configs[ifindex];
}

/* ---- M10.31：配置写面 ---- */

namespace {

constexpr int kErrSrch = -3;    /* ESRCH：route del 无匹配 */
constexpr int kErrExist = -17;  /* EEXIST：route add 重复 */

} // namespace

int ipv4_set_address(unsigned ifindex, const IpAddress& address) {
    const NetInterface* iface = net::if_at(ifindex);
    if (iface == nullptr || !iface->used) {
        return kNetErrNoDev;
    }
    Ipv4Config& config = s_configs[ifindex];
    if (ip_is_zero(address)) {
        /* ifconfig eth0 0.0.0.0：撤销地址（Linux 等价删除该 ifa）。 */
        config.configured = false;
        config.address = IpAddress{};
        config.netmask = IpAddress{};
        config.gateway = IpAddress{};
        arp_cache_flush();
        return 0;
    }
    if (!config.configured) {
        config = Ipv4Config{};
        config.configured = true;
        /* 类别掩码推导（Linux SIOCSIFADDR 同款 classful 缺省）。 */
        const uint8_t first = address.bytes[0];
        if (first < 128) {
            config.netmask = IpAddress{{255, 0, 0, 0}};
        } else if (first < 192) {
            config.netmask = IpAddress{{255, 255, 0, 0}};
        } else {
            config.netmask = IpAddress{{255, 255, 255, 0}};
        }
    }
    config.address = address;
    arp_cache_flush();
    return 0;
}

int ipv4_set_netmask(unsigned ifindex, const IpAddress& netmask) {
    const NetInterface* iface = net::if_at(ifindex);
    if (iface == nullptr || !iface->used) {
        return kNetErrNoDev;
    }
    if (!s_configs[ifindex].configured) {
        return kNetErrInval;
    }
    s_configs[ifindex].netmask = netmask;
    arp_cache_flush();
    return 0;
}

int ipv4_route_add(const IpAddress& dst, const IpAddress& netmask,
                   const IpAddress& gateway, unsigned ifindex) {
    const NetInterface* iface = net::if_at(ifindex);
    if (iface == nullptr || !iface->used) {
        return kNetErrNoDev;
    }
    for (unsigned i = 0; i < kMaxStaticRoutes; i++) {
        const StaticRoute& r = s_routes[i];
        if (r.used && r.ifindex == ifindex && ip_equal(r.dst, dst) &&
            ip_equal(r.netmask, netmask) && ip_equal(r.gateway, gateway)) {
            return kErrExist;
        }
    }
    for (unsigned i = 0; i < kMaxStaticRoutes; i++) {
        StaticRoute& r = s_routes[i];
        if (!r.used) {
            r.used = true;
            r.ifindex = ifindex;
            r.dst = dst;
            r.netmask = netmask;
            r.gateway = gateway;
            return 0;
        }
    }
    return kNetErrNoBufs;
}

int ipv4_route_del(const IpAddress& dst, const IpAddress& netmask,
                   const IpAddress& gateway, int ifindex) {
    for (unsigned i = 0; i < kMaxStaticRoutes; i++) {
        StaticRoute& r = s_routes[i];
        if (!r.used) {
            continue;
        }
        if (!ip_equal(r.dst, dst) || !ip_equal(r.netmask, netmask)) {
            continue;
        }
        if (!ip_is_zero(gateway) && !ip_equal(r.gateway, gateway)) {
            continue;
        }
        if (ifindex >= 0 && r.ifindex != static_cast<unsigned>(ifindex)) {
            continue;
        }
        r = StaticRoute{};
        arp_cache_flush();
        return 0;
    }
    /* 回退：默认路由删除请求命中「接口配置网关」（本实现里配置网关
     * 不在静态路由表内），清除之，保证 route del default 幂等。 */
    if (ip_is_zero(dst) && ip_is_zero(netmask)) {
        for (unsigned i = 0; i < kMaxInterfaces; i++) {
            if (!s_configs[i].configured || ip_is_zero(s_configs[i].gateway)) {
                continue;
            }
            if (!ip_is_zero(gateway) && !ip_equal(s_configs[i].gateway, gateway)) {
                continue;
            }
            if (ifindex >= 0 && i != static_cast<unsigned>(ifindex)) {
                continue;
            }
            s_configs[i].gateway = IpAddress{};
            arp_cache_flush();
            return 0;
        }
    }
    return kErrSrch;
}

bool ipv4_is_local(const IpAddress& address) {
    /* M10.20：受限广播目的（DHCP OFFER/ACK）一律收下，交给 UDP 按端口
     * 匹配；否则无地址阶段的服务器回包会在 not_local 分支被丢。 */
    if (ip_is_broadcast(address)) {
        return true;
    }
    if (ip_is_loopback(address)) {
        const unsigned lo = lo_ifindex();
        if (lo < kMaxInterfaces && s_configs[lo].configured) {
            return true;
        }
    }
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        if (s_configs[i].configured && ip_equal(s_configs[i].address, address)) {
            return true;
        }
    }
    return false;
}

int ipv4_send(const IpAddress& dst, uint8_t protocol, const void* payload,
              unsigned length) {
    if (!s_initialized || (payload == nullptr && length != 0)) {
        return kNetErrInval;
    }
    if (length > kIpv4MaxPayload) {
        return kNetErrEmsgsize;
    }
    {
        char dst_text[16];
        if (ip_to_string(dst, dst_text, sizeof(dst_text)) == nullptr) {
            dst_text[0] = '?';
            dst_text[1] = '\0';
        }
        KDBG("net", "tx proto=%u len=%u dst=%s", protocol, length, dst_text);
    }

    Route route{};
    if (!find_route(dst, &route)) {
        return kNetErrEnetunreach;
    }
    NetInterface* iface = net::if_at(route.ifindex);
    const Ipv4Config* config = ipv4_config(route.ifindex);
    if (iface == nullptr) {
        return kNetErrNoDev;
    }
    /* M10.20：广播目的允许接口未配置（DHCP 阶段源地址用 0.0.0.0，
     * 与 Linux 的 DHCPDISCOVER 语义一致）。 */
    if (config == nullptr && !ip_is_broadcast(dst)) {
        return kNetErrNoDev;
    }
    if (!iface->loopback && (!iface->link_up || iface->admin_down)) {
        return kNetErrEnetdown;
    }
    if (kIpv4HeaderLen + length > iface->mtu) {
        return kNetErrEmsgsize;
    }

    MacAddress dst_mac{};
    if (iface->loopback) {
        dst_mac = iface->mac;
    } else if (ip_is_broadcast(route.next_hop)) {
        /* M10.20：受限广播不做 ARP，直接以太网广播 MAC。 */
        memset(&dst_mac, 0xFF, sizeof(dst_mac));
    } else {
        int resolved = arp_resolve(route.ifindex, route.next_hop, &dst_mac);
        if (resolved < 0 && config != nullptr && !ip_is_zero(config->gateway) &&
            !ip_equal(route.next_hop, config->gateway)) {
            /* QEMU user-net 的 DNS/虚拟主机可能不单独应答 ARP；退回网关
             * MAC 发送，IP 目的地址保持不变。 */
            resolved = arp_resolve(route.ifindex, config->gateway, &dst_mac);
        }
        if (resolved < 0) {
            KDBG("net", "tx drop: arp unresolved");
            return resolved;
        }
    }

    unsigned char frame[kEthMaxFrame];
    EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(frame);
    eth->dst = dst_mac;
    eth->src = iface->mac;
    eth->type = to_be16(kEtherTypeIpv4);

    Ipv4Header* ip = reinterpret_cast<Ipv4Header*>(frame + kEthHeaderLen);
    memset(ip, 0, sizeof(*ip));
    ip->version_ihl = 0x45;
    ip->total_len = to_be16(static_cast<uint16_t>(kIpv4HeaderLen + length));
    ip->id = to_be16(s_next_id++);
    ip->ttl = kIpv4DefaultTtl;
    ip->protocol = protocol;
    ip->src = config != nullptr ? config->address : IpAddress{};
    ip->dst = dst;
    ip->checksum = to_be16(checksum16(ip, kIpv4HeaderLen));
    if (length != 0) {
        memcpy(frame + kEthHeaderLen + kIpv4HeaderLen, payload, length);
    }

    unsigned frame_len = kEthHeaderLen + kIpv4HeaderLen + length;
    if (frame_len < kEthMinFrame) {
        memset(frame + frame_len, 0, kEthMinFrame - frame_len);
        frame_len = kEthMinFrame;
    }

    s_stats.tx_packets++;
    s_stats.tx_bytes += kIpv4HeaderLen + length;
    if (!net::transmit(route.ifindex, frame, frame_len)) {
        s_stats.tx_dropped++;
        return kNetErrIo;
    }
    return 0;
}

const Ipv4Stats& ipv4_stats() {
    return s_stats;
}

#if WENKERNEL_SELFTEST
bool ipv4_selftest() {
    if (!s_initialized) {
        return false;
    }
    const unsigned lo = lo_ifindex();
    NetInterface* iface = net::if_at(lo);
    const Ipv4Config* config = ipv4_config(lo);
    if (iface == nullptr || config == nullptr) {
        return false;
    }

    char text[16];
    if (ip_to_string(config->address, text, sizeof(text)) == nullptr) {
        return false;
    }
    const char* expected = "127.0.0.1";
    /* 上限取两者较小值：text 是 16 字节，expected 是 10 字节字面量，
     * 用 sizeof(text) 作上限会在 text 没有 NUL 时读过 expected 末尾。 */
    const unsigned expected_len = sizeof("127.0.0.1");
    for (unsigned i = 0; i < sizeof(text) && i < expected_len; i++) {
        if (text[i] != expected[i]) {
            return false;
        }
        if (expected[i] == '\0') {
            break;
        }
    }

    unsigned char frame[kEthHeaderLen + kIpv4HeaderLen + 8];
    bool ok = true;

    const uint64_t checksum_before = s_stats.checksum_errors;
    build_selftest_frame(frame, iface->mac, kIpProtoUdp, config->address,
                         config->address, 0, true, 8);
    net::receive(lo, frame, sizeof(frame));
    ok = ok && s_stats.checksum_errors == checksum_before + 1;

    /* M34：分片重组。发两片（首片 MF=1 偏移 0，末片偏移 8）后应当凑齐并
     * 投递上层，而不是像旧实现那样把每个分片都丢掉。 */
    const uint64_t reasm_before = s_stats.fragment_reassembled;
    const uint64_t drop_before = s_stats.fragment_dropped;
    build_selftest_frame(frame, iface->mac, kIpProtoUdp, config->address,
                         config->address, kIpv4FlagMoreFragments, false, 8);
    net::receive(lo, frame, sizeof(frame));
    build_selftest_frame(frame, iface->mac, kIpProtoUdp, config->address,
                         config->address, 1 /* offset = 1 * 8 */, false, 8);
    net::receive(lo, frame, sizeof(frame));
    ok = ok && s_stats.fragment_reassembled == reasm_before + 1;
    ok = ok && s_stats.fragment_dropped == drop_before;

    const uint64_t not_local_before = s_stats.not_local;
    const IpAddress remote = ip_from_host(0xC0000201u); /* 192.0.2.1 */
    build_selftest_frame(frame, iface->mac, kIpProtoUdp, config->address,
                         remote, 0, false, 8);
    net::receive(lo, frame, sizeof(frame));
    ok = ok && s_stats.not_local == not_local_before + 1;

    const uint64_t rx_before = s_stats.rx_packets;
    build_selftest_frame(frame, iface->mac, kIpProtoUdp, config->address,
                         config->address, 0, false, 8);
    net::receive(lo, frame, sizeof(frame));
    ok = ok && s_stats.rx_packets == rx_before + 1;

    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net

