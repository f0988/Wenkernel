/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "net/arp.h"

#include "config/serial.h"
#include "kernel/lib/memory.h"

namespace wenkernel::net {

namespace {

struct ArpEntry {
    bool valid;
    IpAddress ip;
    MacAddress mac;
};

ArpEntry s_cache[kArpCacheSize] = {};
ArpStats s_stats = {};
bool s_initialized = false;
bool s_rx_enabled = true;

ArpEntry* find_entry(const IpAddress& ip) {
    for (unsigned i = 0; i < kArpCacheSize; i++) {
        if (s_cache[i].valid && ip_equal(s_cache[i].ip, ip)) {
            return &s_cache[i];
        }
    }
    return nullptr;
}

void store_entry(const IpAddress& ip, const MacAddress& mac) {
    if (ip_is_zero(ip) || mac_is_zero(mac)) {
        return;
    }
    ArpEntry* entry = find_entry(ip);
    if (entry == nullptr) {
        for (unsigned i = 0; i < kArpCacheSize; i++) {
            if (!s_cache[i].valid) {
                entry = &s_cache[i];
                break;
            }
        }
    }
    if (entry == nullptr) {
        entry = &s_cache[0];
    }
    entry->valid = true;
    entry->ip = ip;
    entry->mac = mac;
}

bool send_request(unsigned ifindex, const IpAddress& target) {
    NetInterface* iface = net::if_at(ifindex);
    const Ipv4Config* config = ipv4_config(ifindex);
    if (iface == nullptr || config == nullptr) {
        return false;
    }

    unsigned char frame[kEthMinFrame];
    memset(frame, 0, sizeof(frame));
    EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(frame);
    for (unsigned i = 0; i < kEthAddrLen; i++) {
        eth->dst.bytes[i] = 0xFF;
    }
    eth->src = iface->mac;
    eth->type = to_be16(kEtherTypeArp);

    ArpPacket* arp = reinterpret_cast<ArpPacket*>(frame + kEthHeaderLen);
    arp->htype = to_be16(1);
    arp->ptype = to_be16(kEtherTypeIpv4);
    arp->hlen = kEthAddrLen;
    arp->plen = 4;
    arp->oper = to_be16(1);
    arp->sha = iface->mac;
    arp->spa = config->address;
    memset(&arp->tha, 0, sizeof(arp->tha));
    arp->tpa = target;

    if (!net::transmit(ifindex, frame, sizeof(frame))) {
        return false;
    }
    s_stats.requests_sent++;
    return true;
}

bool send_reply(unsigned ifindex, const MacAddress& target_mac,
                const IpAddress& target_ip) {
    NetInterface* iface = net::if_at(ifindex);
    const Ipv4Config* config = ipv4_config(ifindex);
    if (iface == nullptr || config == nullptr) {
        return false;
    }

    unsigned char frame[kEthMinFrame];
    memset(frame, 0, sizeof(frame));
    EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(frame);
    eth->dst = target_mac;
    eth->src = iface->mac;
    eth->type = to_be16(kEtherTypeArp);

    ArpPacket* arp = reinterpret_cast<ArpPacket*>(frame + kEthHeaderLen);
    arp->htype = to_be16(1);
    arp->ptype = to_be16(kEtherTypeIpv4);
    arp->hlen = kEthAddrLen;
    arp->plen = 4;
    arp->oper = to_be16(2);
    arp->sha = iface->mac;
    arp->spa = config->address;
    arp->tha = target_mac;
    arp->tpa = target_ip;

    if (!net::transmit(ifindex, frame, sizeof(frame))) {
        return false;
    }
    s_stats.replies_sent++;
    return true;
}

} // namespace

bool arp_init() {
    memset(s_cache, 0, sizeof(s_cache));
    memset(&s_stats, 0, sizeof(s_stats));
    s_rx_enabled = true;
    s_initialized = true;
    return true;
}

void arp_cache_flush() {
    memset(s_cache, 0, sizeof(s_cache));
}

const ArpStats& arp_stats() {
    return s_stats;
}

void arp_set_rx_enabled(bool enabled) {
    s_rx_enabled = enabled;
}

int arp_resolve(unsigned ifindex, const IpAddress& target, MacAddress* out,
                unsigned timeout_polls) {
    if (!s_initialized || out == nullptr) {
        return kNetErrInval;
    }
    NetInterface* iface = net::if_at(ifindex);
    if (iface == nullptr || ipv4_config(ifindex) == nullptr) {
        return kNetErrNoDev;
    }
    if (!iface->loopback && (!iface->link_up || iface->admin_down)) {
        return kNetErrEnetdown;
    }

    ArpEntry* entry = find_entry(target);
    if (entry != nullptr) {
        s_stats.cache_hits++;
        *out = entry->mac;
        return 0;
    }
    s_stats.cache_misses++;

    const unsigned wait_polls =
        timeout_polls != 0 ? timeout_polls : kArpRetryPolls;
    for (unsigned attempt = 0; attempt < kArpMaxRetries; attempt++) {
        if (!send_request(ifindex, target)) {
            return kNetErrIo;
        }
        for (unsigned i = 0; i < wait_polls; i++) {
            net::poll();
            entry = find_entry(target);
            if (entry != nullptr) {
                *out = entry->mac;
                return 0;
            }
            __asm__ volatile("pause");
        }
    }
    s_stats.timeouts++;
    return kNetErrEtimedout;
}

void arp_receive(unsigned ifindex, const void* packet, unsigned length) {
    if (!s_initialized || !s_rx_enabled) {
        return;
    }
    if (packet == nullptr || length < kArpPacketLen) {
        s_stats.invalid++;
        return;
    }
    ArpPacket arp{};
    memcpy(&arp, packet, sizeof(arp));
    if (from_be16(arp.htype) != 1 ||
        from_be16(arp.ptype) != kEtherTypeIpv4 ||
        arp.hlen != kEthAddrLen || arp.plen != 4) {
        s_stats.invalid++;
        return;
    }

    const uint16_t oper = from_be16(arp.oper);
    if (oper == 1) {
        s_stats.requests_received++;
        store_entry(arp.spa, arp.sha);
        const Ipv4Config* config = ipv4_config(ifindex);
        if (config != nullptr && ip_equal(arp.tpa, config->address) &&
            !ip_is_zero(arp.spa)) {
            (void)send_reply(ifindex, arp.sha, arp.spa);
        }
        return;
    }
    if (oper == 2) {
        s_stats.replies_received++;
        store_entry(arp.spa, arp.sha);
        return;
    }
    s_stats.invalid++;
}

#if WENKERNEL_SELFTEST
int arp_selftest() {
    if (!s_initialized) {
        return 0;
    }
    unsigned ifindex = kMaxInterfaces;
    for (unsigned i = 0; i < kMaxInterfaces; i++) {
        NetInterface* iface = net::if_at(i);
        if (iface != nullptr && !iface->loopback && iface->link_up) {
            ifindex = i;
            break;
        }
    }
    if (ifindex == kMaxInterfaces) {
        return -1;
    }
    const Ipv4Config* config = ipv4_config(ifindex);
    if (config == nullptr || ip_is_zero(config->gateway)) {
        return -1;
    }

    arp_cache_flush();
    MacAddress mac{};
    int result = arp_resolve(ifindex, config->gateway, &mac,
                             kArpReplyTimeoutPolls);
    if (result != 0) {
        serial_puts_line("[net] arp gateway resolve -> FAIL");
        return 0;
    }
    char mac_text[18];
    char ip_text[16];
    ip_to_string(config->gateway, ip_text, sizeof(ip_text));
    mac_to_string(mac, mac_text, sizeof(mac_text));
    serial_write_str("[net] arp ");
    serial_write_str(ip_text);
    serial_write_str(" -> ");
    serial_puts_line(mac_text);

    const uint64_t hits_before = s_stats.cache_hits;
    result = arp_resolve(ifindex, config->gateway, &mac, 1);
    bool ok = result == 0 && s_stats.cache_hits == hits_before + 1;

    /* 失败注入：临时忽略 ARP 应答，验证重试上限和超时计数。 */
    arp_set_rx_enabled(false);
    arp_cache_flush();
    const uint64_t timeouts_before = s_stats.timeouts;
    result = arp_resolve(ifindex, config->gateway, &mac, 0);
    arp_set_rx_enabled(true);
    const bool timeout_ok = result == kNetErrEtimedout &&
                            s_stats.timeouts == timeouts_before + 1;
    serial_write_str("[net] arp retry/timeout -> ");
    serial_puts_line(timeout_ok ? "PASS" : "FAIL");
    ok = ok && timeout_ok;

    /* 恢复真实缓存，供后续 UDP/DNS 用例使用。 */
    arp_cache_flush();
    result = arp_resolve(ifindex, config->gateway, &mac, kArpReplyTimeoutPolls);
    ok = ok && result == 0;
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::net

