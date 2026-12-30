/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_IPV6_H
#define WENKERNEL_NET_IPV6_H

#include "net/ipv4.h"

/* M35：IPv6 基础栈。
 *
 * 范围：40 字节固定头收发、扩展头链跳过（Hop-by-Hop / Routing / Destination
 * Options）、单分片（首片）接收、链路本地地址（EUI-64）、静态全局地址、
 * 默认网关、邻居发现（NS/NA）、路由通告（RA）里的前缀 SLAAC 与网关、
 * 组播 MAC 映射、ICMPv6（echo 自动应答 + raw socket）。
 *
 * 已知偏差（详见 docs/net.md）：不做 DAD、不做分片重组、不做转发、
 * 不做 IPsec/ESP/AH、没有 TCP over IPv6、没有 DHCPv6、没有多地址路由策略。
 * 单线程轮询模型：阻塞等待通过 net::poll() 推进。 */

namespace wenkernel::net {

constexpr unsigned kIpv6HeaderLen = 40;
constexpr unsigned kIpv6AddrLen = 16;
constexpr unsigned kIpv6MinMtu = 1280;
constexpr unsigned kIpv6MaxPayload = 1232;
constexpr uint16_t kEtherTypeIpv6 = 0x86DD;

constexpr uint8_t kIpv6NextHopByHop = 0;
constexpr uint8_t kIpv6NextTcp = 6;
constexpr uint8_t kIpv6NextUdp = 17;
constexpr uint8_t kIpv6NextRouting = 43;
constexpr uint8_t kIpv6NextFragment = 44;
constexpr uint8_t kIpv6NextEsp = 50;
constexpr uint8_t kIpv6NextAh = 51;
constexpr uint8_t kIpv6NextIcmpv6 = 58;
constexpr uint8_t kIpv6NextNoNext = 59;
constexpr uint8_t kIpv6NextDestOpts = 60;

constexpr unsigned kMaxIpv6Addrs = 4;
constexpr unsigned kIpv6NeighborEntries = 16;
constexpr unsigned kIpv6HopLimit = 64;
/* RFC 4861 §7.1.2：RS/NS/NA 的 IPv6 Hop Limit 必须恰为 255，接收侧据此
 * 判定报文确实来自链路对端（没有被路由器转发过）。 */
constexpr uint8_t kIpv6NdHopLimit = 255;
constexpr int kNetErrHostUnreach = -113;

struct Ipv6Address {
    uint8_t bytes[kIpv6AddrLen];
};

struct Ipv6Header {
    uint32_t version_class_flow;
    uint16_t payload_len;
    uint8_t next_header;
    uint8_t hop_limit;
    Ipv6Address src;
    Ipv6Address dst;
} __attribute__((packed));
static_assert(sizeof(Ipv6Header) == kIpv6HeaderLen, "IPv6 header must be 40 bytes");

struct Ipv6AddressEntry {
    bool used;
    Ipv6Address address;
    uint8_t prefix_len;
    bool link_local;
    bool tentative;
};

struct Ipv6Config {
    bool configured;
    bool has_gateway;
    Ipv6Address gateway;
    Ipv6AddressEntry addresses[kMaxIpv6Addrs];
};

struct Ipv6Stats {
    uint64_t rx_frames;
    uint64_t tx_frames;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t dropped;
    uint64_t not_local;
    uint64_t checksum_errors;
    uint64_t unknown_protocol;
    uint64_t no_route;
    uint64_t nd_sent;
    uint64_t nd_received;
    uint64_t nd_timeouts;
    uint64_t rs_sent;
    uint64_t ra_received;
    uint64_t ns_received;
    uint64_t na_sent;
    uint64_t echo_requests;
    uint64_t echo_replies;
    uint64_t queue_drops;
    uint64_t fragments_dropped;
    uint64_t invalid;
};

/* 地址工具。 */
bool ipv6_equal(const Ipv6Address& a, const Ipv6Address& b);
bool ipv6_is_zero(const Ipv6Address& address);
bool ipv6_is_loopback(const Ipv6Address& address);
bool ipv6_is_multicast(const Ipv6Address& address);
bool ipv6_is_link_local(const Ipv6Address& address);
bool ipv6_is_solicited_node(const Ipv6Address& address);
bool ipv6_prefix_match(const Ipv6Address& a, const Ipv6Address& b,
                       uint8_t prefix_len);

void ipv6_solicited_node(const Ipv6Address& target, Ipv6Address* out);
void ipv6_eui64_from_mac(const MacAddress& mac, Ipv6Address* out);
void ipv6_multicast_mac(const Ipv6Address& address, MacAddress* out);

/* RFC 5952 风格的零压缩文本格式；capacity 不足返回 -1。 */
int ipv6_to_string(const Ipv6Address& address, char* out, unsigned capacity);
bool ipv6_from_string(const char* text, Ipv6Address* out);

/* 接口配置与路由。ifindex 无效时 ipv6_config() 返回 nullptr。 */
bool ipv6_init();
const Ipv6Stats& ipv6_stats();
const Ipv6Config* ipv6_config(unsigned ifindex);
int ipv6_addr_add(unsigned ifindex, const Ipv6Address& address,
                  uint8_t prefix_len);
int ipv6_addr_del(unsigned ifindex, const Ipv6Address& address);
int ipv6_set_gateway(unsigned ifindex, const Ipv6Address& gateway);
bool ipv6_is_local(const Ipv6Address& address, int* out_ifindex = nullptr);

/* 为目的地挑选源地址与出口；返回 0 或负 errno。 */
int ipv6_select_source(const Ipv6Address& dst, int scope_ifindex,
                       Ipv6Address* out_src, int* out_ifindex);

/* 发送（payload 不含 IPv6 头）。scope_ifindex=-1 表示自动选路。
 * src 全零时由 ipv6_send() 自动选择源地址。 */
int ipv6_send(const Ipv6Address& dst, uint8_t next_header, const void* payload,
              unsigned length);
int ipv6_send_scoped(const Ipv6Address& dst, uint8_t next_header,
                     const void* payload, unsigned length, int scope_ifindex);
int ipv6_send_from(const Ipv6Address& src, const Ipv6Address& dst,
                   uint8_t next_header, const void* payload, unsigned length,
                   int scope_ifindex);

/* IPv6 伪首部校验和（含 16B 源 + 16B 目的 + 32 位长度 + next header）。 */
uint16_t ipv6_pseudo_checksum(const Ipv6Address& src, const Ipv6Address& dst,
                              uint8_t next_header, const void* payload,
                              unsigned length);

/* IPv4 层的收包分发入口（由 ipv4_receive_frame 转交）。 */
void ipv6_receive_frame(unsigned ifindex, const void* frame, unsigned length,
                        void* ctx);

/* ICMPv6 raw socket（句柄 0..kMaxIcmpv6Sockets-1）。
 * 与 IPv4 raw 的差别：recv 内容为 ICMPv6 段本身（Linux 语义），发送时
 * 内核强制重算校验和。 */
constexpr unsigned kMaxIcmpv6Sockets = 4;
constexpr unsigned kIcmpv6RxQueueDepth = 4;

int icmpv6_open();
int icmpv6_close(int socket);
unsigned icmpv6_socket_count();
bool icmpv6_readable(int socket);
int icmpv6_sendto(int socket, const Ipv6Address& dst, const void* data,
                  unsigned length, int scope_ifindex);
int icmpv6_recvfrom(int socket, Ipv6Address* src, int* out_scope, void* buffer,
                    unsigned capacity, unsigned* out_len,
                    unsigned timeout_polls);

/* 1 通过 / 0 失败 / -1 未初始化。loopback 用例不依赖物理链路。 */
int ipv6_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_IPV6_H */
