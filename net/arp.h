/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_ARP_H
#define WENKERNEL_NET_ARP_H

#include "net/ipv4.h"

namespace wenkernel::net {

constexpr unsigned kArpPacketLen = 28;
constexpr unsigned kArpCacheSize = 8;
constexpr unsigned kArpMaxRetries = 3;
constexpr unsigned kArpRetryPolls = 500;
constexpr unsigned kArpReplyTimeoutPolls = 2000;

struct ArpPacket {
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t oper;
    MacAddress sha;
    IpAddress spa;
    MacAddress tha;
    IpAddress tpa;
} __attribute__((packed));

static_assert(sizeof(ArpPacket) == kArpPacketLen,
              "arp packet must be 28 bytes");

struct ArpStats {
    uint64_t requests_sent;
    uint64_t requests_received;
    uint64_t replies_sent;
    uint64_t replies_received;
    uint64_t cache_hits;
    uint64_t cache_misses;
    uint64_t timeouts;
    uint64_t invalid;
};

bool arp_init();
void arp_cache_flush();
const ArpStats& arp_stats();

/* 同步解析目标 IP 的 MAC：命中缓存立即返回；否则发送请求并轮询驱动，
 * 最多 kArpMaxRetries 次、每次 kArpRetryPolls 轮。返回 0 或负 errno。 */
int arp_resolve(unsigned ifindex, const IpAddress& target, MacAddress* out,
                unsigned timeout_polls = 0);

/* 处理 ARP 包（不含以太网头）。 */
void arp_receive(unsigned ifindex, const void* packet, unsigned length);

/* 测试钩子：临时丢弃收到的 ARP 包，用于验证重试上限与超时计数。 */
void arp_set_rx_enabled(bool enabled);

/* 1 通过 / 0 失败 / -1 无物理链路。 */
int arp_selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_ARP_H */

