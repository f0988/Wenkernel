/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_IPV4_H
#define WENKERNEL_NET_IPV4_H

#include <stdint.h>

#include "net/link.h"

/* M9.6：IPv4/ARP/UDP 协议栈的最小实现。
 *
 * 范围：ARP 缓存与请求/应答、IPv4 收发（不做分片与路由器转发）、UDP
 * 套接字与校验和。没有 socket 系统调用，M9.7 再接入用户态接口。
 * 单线程轮询模型，所有阻塞等待都通过 net::poll() 推进。 */

namespace wenkernel::net {

constexpr unsigned kIpv4HeaderLen = 20;
constexpr unsigned kIpv4MinMtu = 576;
constexpr unsigned kIpv4MaxPayload = 1480;
constexpr unsigned kUdpHeaderLen = 8;
constexpr unsigned kUdpMaxPayload = 1472;
constexpr uint8_t kIpProtoIcmp = 1; /* M10.24：ICMP echo 代答 + raw socket */
constexpr uint8_t kIpProtoUdp = 17;
constexpr uint16_t kEtherTypeIpv4 = 0x0800;
constexpr uint16_t kEtherTypeArp = 0x0806;

/* 统一的负 errno 返回值，避免内核引入 libc errno。 */
constexpr int kNetErrNoEnt = -2;
constexpr int kNetErrIo = -5;
constexpr int kNetErrAgain = -11;
constexpr int kNetErrNoDev = -19;
constexpr int kNetErrInval = -22;
constexpr int kNetErrEmsgsize = -90;
constexpr int kNetErrEaddrinuse = -98;
constexpr int kNetErrEnetdown = -100;
constexpr int kNetErrEnetunreach = -101;
constexpr int kNetErrNoBufs = -105;
constexpr int kNetErrEtimedout = -110;

struct IpAddress {
    uint8_t bytes[4];
};

struct Ipv4Header {
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    IpAddress src;
    IpAddress dst;
} __attribute__((packed));

static_assert(sizeof(Ipv4Header) == kIpv4HeaderLen,
              "ipv4 header must be 20 bytes");

struct Ipv4Config {
    bool configured;
    IpAddress address;
    IpAddress netmask;
    IpAddress gateway;
};

struct Ipv4Stats {
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_dropped;
    uint64_t checksum_errors;
    uint64_t fragment_dropped;
    /* M34 分片重组计数：reassembled=成功还原并投递，timeout=超时丢弃，
     * evicted=表满淘汰最老的一组，overlap=重叠分片（先到先得）。 */
    uint64_t fragment_reassembled;
    uint64_t fragment_timeout;
    uint64_t fragment_evicted;
    uint64_t fragment_overlap;
    uint64_t not_local;
    uint64_t unknown_protocol;
    uint64_t tx_dropped;
};

inline uint16_t ipv4_from_be16(uint16_t value) {
    return from_be16(value);
}

inline uint16_t ipv4_to_be16(uint16_t value) {
    return to_be16(value);
}

uint32_t ip_to_host(const IpAddress& address);
IpAddress ip_from_host(uint32_t address);
bool ip_equal(const IpAddress& a, const IpAddress& b);
bool ip_is_zero(const IpAddress& address);
bool ip_is_loopback(const IpAddress& address);
/* M10.20：受限广播 255.255.255.255（DHCP 收发用；子网定向广播不支持）。 */
bool ip_is_broadcast(const IpAddress& address);

/* 格式化为 "a.b.c.d"；out 至少 16 字节。返回 out。 */
const char* ip_to_string(const IpAddress& address, char* out, unsigned out_len);

/* 初始化协议栈：注册 RX handler、配置 loopback、初始化 ARP/UDP，
 * 并给第一个物理接口配置 QEMU user-net 的静态地址 10.0.2.15/24。
 * 必须在 net::init() 与 device_init() 之后调用。 */
bool ipv4_init();

bool ipv4_configure(unsigned ifindex, const IpAddress& address,
                    unsigned prefix_len, const IpAddress& gateway);
const Ipv4Config* ipv4_config(unsigned ifindex);
bool ipv4_is_local(const IpAddress& address);

/* ---- M10.31：配置写面（SIOCSIFADDR/SIOCSIFNETMASK/SIOC[AD|DEL]RT 用） ---- */

/* 设置接口 IPv4 地址：未配置过的接口按类别推导掩码（<128→/8、
 * <192→/16、其余→/24）并保留零网关；已配置的保留掩码与网关。
 * 地址全零 = 撤销配置（configured=false）。成功后刷 ARP 缓存。
 * 返回 0 / -ENODEV。 */
int ipv4_set_address(unsigned ifindex, const IpAddress& address);

/* 设置接口掩码；要求已配置（否则 -EINVAL）。成功后刷 ARP 缓存。
 * 返回 0 / -ENODEV / -EINVAL。 */
int ipv4_set_netmask(unsigned ifindex, const IpAddress& netmask);

/* 静态路由表（8 条）。add：完全重复（dst/mask/gw/ifindex 全同）返
 * -EEXIST；表满返 -ENOBUFS；接口无效返 -ENODEV。gateway 全零 =
 * 直连路由（next_hop=dst）。del：ifindex<0 表示不限出接口，gateway
 * 全零表示不限网关；无匹配静态路由且请求是默认路由（dst/mask 全零）
 * 时回退清除首个（匹配网关/接口的）接口配置网关——与 Linux「默认
 * 路由是路由表一员」的行为对齐（本实现配置网关不在路由表里，记偏差）；
 * 仍无匹配返 -ESRCH。find_route 优先按最长前缀匹配静态路由，
 * 管理态 down/链路 down 的路由跳过。 */
int ipv4_route_add(const IpAddress& dst, const IpAddress& netmask,
                   const IpAddress& gateway, unsigned ifindex);
int ipv4_route_del(const IpAddress& dst, const IpAddress& netmask,
                   const IpAddress& gateway, int ifindex);

/* 发送 IPv4 包；返回 0 或负 errno。超过 MTU 直接返回 -EMSGSIZE，不分片。 */
int ipv4_send(const IpAddress& dst, uint8_t protocol, const void* payload,
              unsigned length);

const Ipv4Stats& ipv4_stats();

/* 基础自测：地址格式化、IP 头校验和错误、分片丢弃、非本机目的地址。 */
bool ipv4_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_IPV4_H */

