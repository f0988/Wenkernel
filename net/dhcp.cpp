/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/dhcp.h"

#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "net/link.h"
#include "net/udp.h"

namespace wenkernel::net {

namespace {

/* RFC 2131 定长头 236 字节 + magic cookie 4 字节，其后是 TLV 选项。 */
constexpr unsigned kDhcpFixedHeader = 236;
constexpr unsigned kDhcpMagicLen = 4;
constexpr unsigned kDhcpMaxMessage = 576;

constexpr uint8_t kBootRequest = 1;
constexpr uint8_t kBootReply = 2;
constexpr uint8_t kHtypeEthernet = 1;

constexpr uint16_t kDhcpServerPort = 67;
constexpr uint16_t kDhcpClientPort = 68;

const uint8_t kDhcpMagic[kDhcpMagicLen] = {0x63, 0x82, 0x53, 0x63};

/* DHCP 选项号（RFC 2132）。 */
constexpr uint8_t kOptSubnetMask = 1;
constexpr uint8_t kOptRouter = 3;
constexpr uint8_t kOptDnsServer = 6;
constexpr uint8_t kOptRequestedIp = 50;
constexpr uint8_t kOptMessageType = 53;
constexpr uint8_t kOptParamRequestList = 55;
constexpr uint8_t kOptEnd = 255;

/* DHCP 消息类型（选项 53 的值）。 */
constexpr uint8_t kMsgDiscover = 1;
constexpr uint8_t kMsgOffer = 2;
constexpr uint8_t kMsgRequest = 3;
constexpr uint8_t kMsgDecline = 4;
constexpr uint8_t kMsgAck = 5;
constexpr uint8_t kMsgNak = 6;

/* 停等参数：与 udp_selftest 的 QEMU DNS 用例同量级（2000000 polls
 * 约 2 秒）；DISCOVER 最多 3 轮，REQUEST 阶段每轮重发一次。 */
constexpr unsigned kWaitPolls = 3000000;
constexpr unsigned kAttempts = 3;

/* xid 生成：LCG，与接口 MAC 无关（本实现单接口交互，xid 只需本次
 * 交互内一致且非零）。 */
uint32_t s_xid_seed = 0x57454E4Fu; /* "WENO" */

uint32_t gen_xid() {
    s_xid_seed = s_xid_seed * 1664525u + 1013904223u;
    return s_xid_seed;
}

void put_u16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

void put_u32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

uint32_t get_u32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void put_ip(uint8_t* p, const IpAddress& ip) {
    memcpy(p, ip.bytes, 4);
}

/* kernel/lib/memory.h 只提供 memcpy/memset；逐字节比较自写。 */
bool bytes_equal(const uint8_t* a, const uint8_t* b, unsigned n) {
    for (unsigned i = 0; i < n; ++i) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

IpAddress get_ip(const uint8_t* p) {
    IpAddress ip{};
    memcpy(ip.bytes, p, 4);
    return ip;
}

unsigned prefix_from_mask(const IpAddress& mask) {
    unsigned bits = 0;
    for (unsigned b = 0; b < 4; ++b) {
        uint8_t v = mask.bytes[b];
        while ((v & 0x80u) != 0) {
            ++bits;
            v = static_cast<uint8_t>(v << 1);
        }
    }
    return bits;
}

struct Lease {
    IpAddress address;   /* yiaddr */
    IpAddress netmask;   /* 选项 1；缺省 255.255.255.0 */
    IpAddress gateway;   /* 选项 3；可空 */
    IpAddress dns;       /* 选项 6 第一项；可空 */
    bool have_mask;
    bool have_gateway;
    bool have_dns;
};

/* 解析服务器回包：op=BOOTREPLY、xid 匹配、magic cookie、选项 53。
 * 返回消息类型（53 的值）；任何校验失败返回 0。lease 可为 null（只看
 * 消息类型时用）。xid 匹配放这里，调用方就无须再防串扰。 */
uint8_t parse_message(const uint8_t* data, unsigned len, uint32_t xid,
                      Lease* out) {
    if (data == nullptr || len < kDhcpFixedHeader + kDhcpMagicLen) {
        return 0;
    }
    if (data[0] != kBootReply) {
        return 0;
    }
    if (get_u32(data + 4) != xid) {
        return 0;
    }
    if (!bytes_equal(data + kDhcpFixedHeader, kDhcpMagic, kDhcpMagicLen)) {
        return 0;
    }

    uint8_t msg_type = 0;
    unsigned off = kDhcpFixedHeader + kDhcpMagicLen;
    while (off < len) {
        const uint8_t opt = data[off];
        if (opt == 0) { /* PAD */
            ++off;
            continue;
        }
        if (opt == kOptEnd) {
            break;
        }
        if (off + 1 >= len) {
            break;
        }
        const uint8_t olen = data[off + 1];
        if (off + 2u + olen > len) {
            break;
        }
        const uint8_t* val = data + off + 2;
        switch (opt) {
        case kOptMessageType:
            if (olen >= 1) {
                msg_type = val[0];
            }
            break;
        case kOptSubnetMask:
            if (olen >= 4 && out != nullptr) {
                out->netmask = get_ip(val);
                out->have_mask = true;
            }
            break;
        case kOptRouter:
            if (olen >= 4 && out != nullptr) {
                out->gateway = get_ip(val);
                out->have_gateway = true;
            }
            break;
        case kOptDnsServer:
            if (olen >= 4 && out != nullptr) {
                out->dns = get_ip(val);
                out->have_dns = true;
            }
            break;
        default:
            break;
        }
        off += 2u + olen;
    }
    if (msg_type == kMsgOffer || msg_type == kMsgAck) {
        if (out != nullptr) {
            out->address = get_ip(data + 16); /* yiaddr */
        }
    }
    return msg_type;
}

/* 构造 DISCOVER 或 REQUEST。返回报文总长（含 255 结束选项）。 */
unsigned build_message(uint8_t* out, unsigned cap, uint8_t msg_type,
                       uint32_t xid, const MacAddress& mac,
                       const IpAddress* requested_ip) {
    memset(out, 0, cap < kDhcpFixedHeader ? cap : kDhcpFixedHeader);
    out[0] = kBootRequest;
    out[1] = kHtypeEthernet;
    out[2] = 6; /* hlen：MAC 长度 */
    put_u32(out + 4, xid);
    memcpy(out + 28, mac.bytes, kEthAddrLen); /* chaddr */

    unsigned off = kDhcpFixedHeader;
    if (off + kDhcpMagicLen > cap) {
        return 0;
    }
    memcpy(out + off, kDhcpMagic, kDhcpMagicLen);
    off += kDhcpMagicLen;

    /* 选项 53：消息类型。 */
    if (off + 3 > cap) {
        return 0;
    }
    out[off++] = kOptMessageType;
    out[off++] = 1;
    out[off++] = msg_type;

    if (msg_type == kMsgDiscover) {
        /* 选项 55：参数请求列表（掩码/网关/DNS）。 */
        static const uint8_t params[3] = {kOptSubnetMask, kOptRouter,
                                          kOptDnsServer};
        if (off + 2 + sizeof(params) > cap) {
            return 0;
        }
        out[off++] = kOptParamRequestList;
        out[off++] = static_cast<uint8_t>(sizeof(params));
        memcpy(out + off, params, sizeof(params));
        off += sizeof(params);
    } else if (msg_type == kMsgRequest && requested_ip != nullptr) {
        /* 选项 50：请求的 IP（OFFER 的 yiaddr）。 */
        if (off + 6 > cap) {
            return 0;
        }
        out[off++] = kOptRequestedIp;
        out[off++] = 4;
        put_ip(out + off, *requested_ip);
        off += 4;
    }

    if (off + 1 > cap) {
        return 0;
    }
    out[off++] = kOptEnd;
    return off;
}

/* 一次停等收包：等 msg_type（忽略 OFFER 重发），超时返回 0。 */
uint8_t wait_message(int sock, uint32_t xid, Lease* out) {
    uint8_t buf[kDhcpMaxMessage];
    IpAddress src{};
    uint16_t src_port = 0;
    unsigned len = 0;
    const int r = udp_recvfrom(sock, &src, &src_port, buf, sizeof(buf), &len,
                               kWaitPolls);
    if (r != 0) {
        return 0;
    }
    if (src_port != kDhcpServerPort) {
        return 0;
    }
    return parse_message(buf, len, xid, out);
}

} // namespace

bool dhcp_run(unsigned ifindex) {
    NetInterface* ni = if_at(ifindex);
    if (ni == nullptr || !ni->used || ni->loopback) {
        return false;
    }
    const MacAddress mac = ni->mac;

    const int sock = udp_open();
    if (sock < 0) {
        return false;
    }
    if (udp_bind(sock, kDhcpClientPort) < 0) {
        udp_close(sock);
        return false;
    }

    const IpAddress bcast = ip_from_host(0xFFFFFFFFu);
    const uint32_t xid = gen_xid();

    char text[16];
    serial_write_str("[dhcp] DISCOVER on ");
    serial_write_str(ni->name);
    serial_write_str(" xid=");
    serial_write_hex(xid);
    serial_write_str("\r\n");

    Lease lease{};
    bool offered = false;
    for (unsigned attempt = 0; attempt < kAttempts && !offered; ++attempt) {
        uint8_t msg[kDhcpMaxMessage];
        const unsigned len =
            build_message(msg, sizeof(msg), kMsgDiscover, xid, mac, nullptr);
        if (len == 0 || udp_sendto(sock, bcast, kDhcpServerPort, msg, len) != 0) {
            break;
        }
        if (wait_message(sock, xid, &lease) == kMsgOffer) {
            offered = true;
        }
    }
    if (!offered) {
        serial_puts_line("[dhcp] no OFFER -> static fallback");
        udp_close(sock);
        return false;
    }

    if (ip_to_string(lease.address, text, sizeof(text)) != nullptr) {
        serial_write_str("[dhcp] OFFER ");
        serial_write_str(text);
        serial_write_str("\r\n");
    }

    bool acked = false;
    for (unsigned attempt = 0; attempt < kAttempts && !acked; ++attempt) {
        uint8_t msg[kDhcpMaxMessage];
        const unsigned len = build_message(msg, sizeof(msg), kMsgRequest, xid,
                                           mac, &lease.address);
        if (len == 0 ||
            udp_sendto(sock, bcast, kDhcpServerPort, msg, len) != 0) {
            break;
        }
        const uint8_t reply = wait_message(sock, xid, &lease);
        if (reply == kMsgAck) {
            acked = true;
        } else if (reply == kMsgNak) {
            break; /* 服务器拒绝：立即放弃，退静态 */
        }
        /* OFFER 重发（服务器见 DISCOVER 重复）忽略，进入下一轮重发。 */
    }
    udp_close(sock);

    if (!acked) {
        serial_puts_line("[dhcp] no ACK -> static fallback");
        return false;
    }

    /* 生效。无掩码选项时按 /24（slirp 总会带选项 1，这是防御）。 */
    const IpAddress mask =
        lease.have_mask ? lease.netmask : ip_from_host(0xFFFFFF00u);
    const unsigned prefix = prefix_from_mask(mask);
    const IpAddress gateway = lease.have_gateway ? lease.gateway : IpAddress{};
    ipv4_configure(ifindex, lease.address, prefix, gateway);

    if (ip_to_string(lease.address, text, sizeof(text)) != nullptr) {
        serial_write_str("[net] ipv4 ");
        serial_write_str(ni->name);
        serial_write_str(": ");
        serial_write_str(text);
        serial_write_str("/");
        serial_write_dec(prefix);
    }
    if (lease.have_gateway) {
        char gw[16];
        if (ip_to_string(gateway, gw, sizeof(gw)) != nullptr) {
            serial_write_str(" gw=");
            serial_write_str(gw);
        }
    }
    serial_puts_line(" (dhcp)");

    /* DNS 选项仅打印（内核无 resolver 存储；resolv.conf 由镜像注入）。 */
    if (lease.have_dns) {
        char dns[16];
        if (ip_to_string(lease.dns, dns, sizeof(dns)) != nullptr) {
            serial_write_str("[dhcp] dns ");
            serial_write_str(dns);
            serial_write_str("\r\n");
        }
    }
    return true;
}

#if WENKERNEL_SELFTEST
int dhcp_selftest() {
    /* 1) DISCOVER 构造：定长头 + magic + 53 + 55 + 255。 */
    uint8_t msg[kDhcpMaxMessage];
    const MacAddress mac{{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}};
    const uint32_t xid = 0x12345678u;
    const unsigned dlen =
        build_message(msg, sizeof(msg), kMsgDiscover, xid, mac, nullptr);
    bool ok = dlen == kDhcpFixedHeader + kDhcpMagicLen + 3 + 5 + 1;
    ok = ok && msg[0] == kBootRequest && msg[1] == kHtypeEthernet &&
         msg[2] == 6 && get_u32(msg + 4) == xid &&
         bytes_equal(msg + 28, mac.bytes, 6) &&
         bytes_equal(msg + kDhcpFixedHeader, kDhcpMagic, kDhcpMagicLen);

    /* 2) REQUEST 构造：选项 50 存在且值为请求 IP。 */
    const IpAddress want{{10, 0, 2, 15}};
    const unsigned rlen =
        build_message(msg, sizeof(msg), kMsgRequest, xid, mac, &want);
    ok = ok && rlen == kDhcpFixedHeader + kDhcpMagicLen + 3 + 6 + 1;
    ok = ok && msg[kDhcpFixedHeader + kDhcpMagicLen + 3] == kOptRequestedIp;

    /* 3) 合成 OFFER：yiaddr=10.0.2.15 + 53=2 + 1/3/6，解析应完整回读。 */
    uint8_t offer[kDhcpFixedHeader + kDhcpMagicLen + 32];
    memset(offer, 0, sizeof(offer));
    offer[0] = kBootReply;
    put_u32(offer + 4, xid);
    put_ip(offer + 16, want); /* yiaddr */
    unsigned off = kDhcpFixedHeader;
    memcpy(offer + off, kDhcpMagic, kDhcpMagicLen);
    off += kDhcpMagicLen;
    offer[off++] = kOptMessageType;
    offer[off++] = 1;
    offer[off++] = kMsgOffer;
    offer[off++] = kOptSubnetMask;
    offer[off++] = 4;
    put_ip(offer + off, IpAddress{{255, 255, 255, 0}});
    off += 4;
    offer[off++] = kOptRouter;
    offer[off++] = 4;
    put_ip(offer + off, IpAddress{{10, 0, 2, 2}});
    off += 4;
    offer[off++] = kOptDnsServer;
    offer[off++] = 4;
    put_ip(offer + off, IpAddress{{10, 0, 2, 3}});
    off += 4;
    offer[off++] = kOptEnd;

    Lease lease{};
    const uint8_t type = parse_message(offer, off, xid, &lease);
    ok = ok && type == kMsgOffer && ip_equal(lease.address, want) &&
         lease.have_mask &&
         ip_equal(lease.netmask, IpAddress{{255, 255, 255, 0}}) &&
         lease.have_gateway && ip_equal(lease.gateway, IpAddress{{10, 0, 2, 2}}) &&
         lease.have_dns && ip_equal(lease.dns, IpAddress{{10, 0, 2, 3}});

    /* 4) xid 不匹配、op 错误、magic 错误都必须拒收。 */
    ok = ok && parse_message(offer, off, xid + 1, nullptr) == 0;
    offer[0] = kBootRequest;
    ok = ok && parse_message(offer, off, xid, nullptr) == 0;
    offer[0] = kBootReply;
    offer[kDhcpFixedHeader] = 0x00; /* 破坏 magic */
    ok = ok && parse_message(offer, off, xid, nullptr) == 0;

    /* 5) 掩码 -> 前缀长度换算。 */
    ok = ok && prefix_from_mask(IpAddress{{255, 255, 255, 0}}) == 24 &&
         prefix_from_mask(IpAddress{{255, 255, 255, 255}}) == 32 &&
         prefix_from_mask(IpAddress{{255, 255, 0, 0}}) == 16;

    /* 结果由 kmain 统一打印（[dhcp] self-test -> PASS/FAIL）。这里不再重复
     * 输出，否则同一行会在串口出现两次。 */
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net

