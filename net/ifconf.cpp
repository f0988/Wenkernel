/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "net/ifconf.h"

#include "net/ipv4.h"
#include "net/link.h"

namespace wenkernel::net {
namespace ifconf {

namespace {

constexpr int kErrInval = -22;     /* EINVAL */
constexpr int kErrAfNoSupport = -97; /* EAFNOSUPPORT */
constexpr int kErrNoDev = -19;     /* ENODEV */
constexpr int kErrOpNotSupp = -95; /* EOPNOTSUPP */

/* sockaddr family（Linux if_arp.h / socket.h）。 */
constexpr uint16_t kAfInet = 2;
constexpr uint16_t kArphrdEther = 1;
constexpr uint16_t kArphrdLoopback = 772;

/* ifreq.flags 位（Linux if.h）。 */
constexpr uint16_t kIfUp = 0x1;
constexpr uint16_t kIfBroadcast = 0x2;
constexpr uint16_t kIfLoopback = 0x8;
constexpr uint16_t kIfRunning = 0x40;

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

int32_t get_i32(const uint8_t* p) {
    return static_cast<int32_t>(static_cast<uint32_t>(p[0]) |
                                (static_cast<uint32_t>(p[1]) << 8) |
                                (static_cast<uint32_t>(p[2]) << 16) |
                                (static_cast<uint32_t>(p[3]) << 24));
}

uint16_t get_u16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

/* ifr[16..32] 是 sockaddr_in：addr 在 offset 20..24（网络序）。 */
IpAddress sockaddr_in_addr(const uint8_t* ifr) {
    return IpAddress{{ifr[20], ifr[21], ifr[22], ifr[23]}};
}

/* ifr[16..32] 填 sockaddr_in（family=AF_INET、port 0、addr 网络序）。
 * 未配置接口传全零地址。 */
void put_sockaddr_in(uint8_t* ifr, const IpAddress* addr) {
    uint8_t* sa = ifr + 16;
    for (unsigned i = 0; i < 16; ++i) {
        sa[i] = 0;
    }
    put_u16(sa, kAfInet);
    if (addr != nullptr) {
        sa[4] = addr->bytes[0];
        sa[5] = addr->bytes[1];
        sa[6] = addr->bytes[2];
        sa[7] = addr->bytes[3];
    }
}

/* ifr[16..32] 填 sockaddr（family + sa_data 前 6 字节 MAC）。
 * loopback 接口按 Linux 报 ARPHRD_LOOPBACK。 */
void put_sockaddr_hw(uint8_t* ifr, const NetInterface* iface) {
    uint8_t* sa = ifr + 16;
    for (unsigned i = 0; i < 16; ++i) {
        sa[i] = 0;
    }
    put_u16(sa, iface->loopback ? kArphrdLoopback : kArphrdEther);
    for (unsigned i = 0; i < kEthAddrLen; ++i) {
        sa[2 + i] = iface->mac.bytes[i];
    }
}

/* 名字比较（ifr 前 16 字节是 NUL 结尾用户名）。 */
bool name_matches(const uint8_t* ifr, const char* name) {
    for (unsigned i = 0; i < 16; ++i) {
        if (ifr[i] != static_cast<uint8_t>(name[i])) {
            return false;
        }
        if (name[i] == '\0') {
            return true;
        }
    }
    return true;
}

/* addr | ~mask（网络序逐字节）；未配置回 nullptr。 */
void broadcast_of(const Ipv4Config* cfg, IpAddress* out) {
    if (cfg == nullptr) {
        return;
    }
    for (unsigned i = 0; i < 4; ++i) {
        out->bytes[i] = static_cast<uint8_t>(cfg->address.bytes[i] |
                                             ~cfg->netmask.bytes[i]);
    }
}

} // namespace

int if_ioctl(uint32_t req, uint8_t* ifr) {
    if (req == kSiocgifname) {
        /* 入参 ifindex（槽位号）在前 4 字节；出参名字写回 ifr_name。 */
        const int32_t index = get_i32(ifr);
        if (index < 0 || static_cast<unsigned>(index) >= if_count()) {
            return kErrNoDev;
        }
        const NetInterface* iface = if_at(static_cast<unsigned>(index));
        if (iface == nullptr || !iface->used) {
            return kErrNoDev;
        }
        /* ifr_name 是 16 字节定长字段，而 NetInterface::name 只有 12 字节；
         * 逐字节拷贝到 16 会把紧随其后的 mac 前 4 字节读出来（越界读 +
         * 信息泄漏）。按 NUL 截断后补零。 */
        unsigned n = 0;
        while (n < 15 && iface->name[n] != '\0') {
            ifr[n] = static_cast<uint8_t>(iface->name[n]);
            ++n;
        }
        for (; n < 16; ++n) {
            ifr[n] = 0;
        }
        return 0;
    }

    NetInterface* iface = nullptr;
    int index = -1;
    for (unsigned i = 0; i < if_count(); ++i) {
        NetInterface* cand = if_at(i);
        if (cand != nullptr && cand->used && name_matches(ifr, cand->name)) {
            iface = cand;
            index = static_cast<int>(i);
            break;
        }
    }

    switch (req) {
    case kSiocgifcount: {
        /* ifcount 不依赖具体接口：if_count() 即接口总数。 */
        put_u32(ifr + 16, if_count());
        return 0;
    }
    case kSiocgifindex: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        put_u32(ifr + 16, static_cast<uint32_t>(index));
        return 0;
    }
    case kSiocgifflags: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        uint16_t flags = 0;
        if (iface->link_up && !iface->admin_down) {
            flags |= kIfUp | kIfRunning;
        }
        if (iface->loopback) {
            flags |= kIfLoopback;
        } else {
            flags |= kIfBroadcast;
        }
        put_u16(ifr + 16, flags);
        return 0;
    }
    case kSiocgifmtu: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        put_u32(ifr + 16, iface->mtu);
        return 0;
    }
    case kSiocgifhwaddr: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        put_sockaddr_hw(ifr, iface);
        return 0;
    }
    case kSiocgifaddr: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        const Ipv4Config* cfg = ipv4_config(static_cast<unsigned>(index));
        put_sockaddr_in(ifr, cfg != nullptr ? &cfg->address : nullptr);
        return 0;
    }
    case kSiocgifnetmask: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        const Ipv4Config* cfg = ipv4_config(static_cast<unsigned>(index));
        put_sockaddr_in(ifr, cfg != nullptr ? &cfg->netmask : nullptr);
        return 0;
    }
    case kSiocgifbrdaddr: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        const Ipv4Config* cfg = ipv4_config(static_cast<unsigned>(index));
        IpAddress bcast{};
        if (cfg != nullptr) {
            broadcast_of(cfg, &bcast);
            put_sockaddr_in(ifr, &bcast);
        } else {
            put_sockaddr_in(ifr, nullptr);
        }
        return 0;
    }
    /* ---- M10.31：配置写面 ---- */
    case kSiocsifflags: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        /* 只认 IFF_UP 位（管理态）；其余位（含 LOOPBACK/BROADCAST 等
         * 驱动位）忽略，与 Linux dev_change_flags 的用户可设子集对齐。 */
        const uint16_t flags = get_u16(ifr + 16);
        iface->admin_down = (flags & kIfUp) == 0;
        return 0;
    }
    case kSiocsifaddr: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        if (get_u16(ifr + 16) != kAfInet) {
            return kErrAfNoSupport;
        }
        return ipv4_set_address(static_cast<unsigned>(index),
                                sockaddr_in_addr(ifr));
    }
    case kSiocsifnetmask: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        if (get_u16(ifr + 16) != kAfInet) {
            return kErrAfNoSupport;
        }
        return ipv4_set_netmask(static_cast<unsigned>(index),
                                sockaddr_in_addr(ifr));
    }
    case kSiocsifbrdaddr: {
        /* 广播地址由 addr|~mask 推导（无独立存储），接受即忽略。 */
        if (iface == nullptr) {
            return kErrNoDev;
        }
        if (get_u16(ifr + 16) != kAfInet) {
            return kErrAfNoSupport;
        }
        return 0;
    }
    case kSiocsifmtu: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        const int32_t mtu = get_i32(ifr + 16);
        if (mtu < 68 ||
            static_cast<unsigned>(mtu) > kEthMaxFrame - kEthHeaderLen) {
            return kErrInval;
        }
        iface->mtu = static_cast<unsigned>(mtu);
        return 0;
    }
    case kSiocsifhwaddr: {
        if (iface == nullptr) {
            return kErrNoDev;
        }
        /* 只改软件侧 MAC（TX 以太网头源地址随之变）；不重编程硬件
         * 接收过滤（记偏差）。 */
        MacAddress mac{};
        for (unsigned i = 0; i < kEthAddrLen; ++i) {
            mac.bytes[i] = ifr[18 + i];
        }
        iface->mac = mac;
        return 0;
    }
    case kSiocsifdstaddr: /* 点对点：无此形态接口 */
    case kSiocsifname:    /* 改名：接口表名字被驱动/guardian 引用 */
        return kErrOpNotSupp;
    default:
        return kErrOpNotSupp;
    }
}

int if_conf(uint8_t* out, unsigned cap_bytes, unsigned* out_len) {
    if (out_len != nullptr) {
        *out_len = 0;
    }
    if (out == nullptr) {
        return 0;
    }
    unsigned written = 0;
    for (unsigned i = 0; i < if_count() && written + kIfreqSize <= cap_bytes;
         ++i) {
        const NetInterface* iface = if_at(i);
        if (iface == nullptr || !iface->used) {
            continue;
        }
        uint8_t* entry = out + written;
        /* 同 if_ioctl(SIOCGIFNAME)：名字只有 12 字节，不能按 ifr_name 的
         * 16 字节定长字段整体读取。 */
        unsigned n = 0;
        while (n < 15 && iface->name[n] != '\0') {
            entry[n] = static_cast<uint8_t>(iface->name[n]);
            ++n;
        }
        for (; n < 16; ++n) {
            entry[n] = 0;
        }
        const Ipv4Config* cfg = ipv4_config(i);
        put_sockaddr_in(entry, cfg != nullptr ? &cfg->address : nullptr);
        written += kIfreqSize;
    }
    if (out_len != nullptr) {
        *out_len = written;
    }
    return 0;
}

int rt_ioctl(uint32_t req, const uint8_t* rt, const uint8_t* dev) {
    if (req != kSiocaddrt && req != kSiocdelrt) {
        return kErrOpNotSupp;
    }
    if (rt == nullptr) {
        return kErrInval;
    }
    if (get_u16(rt + 8) != kAfInet) { /* rt_dst 必须是 AF_INET */
        return kErrAfNoSupport;
    }
    const uint16_t flags = get_u16(rt + 56);
    if ((flags & kRtfUp) == 0) {
        return kErrInval;
    }
    const IpAddress dst{{rt[12], rt[13], rt[14], rt[15]}};
    IpAddress gateway{{rt[28], rt[29], rt[30], rt[31]}};
    IpAddress mask{{rt[44], rt[45], rt[46], rt[47]}};
    if ((flags & kRtfHost) != 0) {
        mask = IpAddress{{255, 255, 255, 255}};
    }

    int ifindex = -1;
    if (dev != nullptr) {
        char name[17];
        for (unsigned i = 0; i < 16; ++i) {
            name[i] = static_cast<char>(dev[i]);
        }
        name[16] = '\0';
        ifindex = if_find(name);
        if (ifindex < 0) {
            return kErrNoDev;
        }
    }

    const bool gateway_route = (flags & kRtfGateway) != 0;
    if (req == kSiocaddrt) {
        if (gateway_route && ip_is_zero(gateway)) {
            return kErrInval;
        }
        if (!gateway_route) {
            gateway = IpAddress{};
        }
        if (ifindex < 0) {
            /* 未给 dev：网关路由优先找子网包含网关的已配置接口，
             * 否则取第一个非 loopback 接口（Linux 语义近似）。 */
            for (unsigned pass = 0; pass < 2 && ifindex < 0; ++pass) {
                for (unsigned i = 0; i < if_count(); ++i) {
                    const NetInterface* ni = if_at(i);
                    if (ni == nullptr || !ni->used || ni->loopback) {
                        continue;
                    }
                    if (pass == 0) {
                        const Ipv4Config* cfg = ipv4_config(i);
                        if (!gateway_route || cfg == nullptr) {
                            continue;
                        }
                        const uint32_t m = ip_to_host(cfg->netmask);
                        if ((ip_to_host(gateway) & m) !=
                            (ip_to_host(cfg->address) & m)) {
                            continue;
                        }
                    }
                    ifindex = static_cast<int>(i);
                    break;
                }
            }
            if (ifindex < 0) {
                return kErrNoDev;
            }
        }
        return ipv4_route_add(dst, mask, gateway,
                              static_cast<unsigned>(ifindex));
    }
    return ipv4_route_del(dst, mask, gateway, ifindex);
}

} // namespace ifconf
} // namespace wenkernel::net

/* ---- C ABI（供 rust/wenkernel-sys/src/syscall.rs 的 ioctl 查询分派） ---- */

extern "C" {

long wenkernel_net_if_ioctl(unsigned req, uint8_t* ifr) {
    if (ifr == nullptr) {
        return -22; /* EINVAL */
    }
    return wenkernel::net::ifconf::if_ioctl(req, ifr);
}

long wenkernel_net_if_conf(uint8_t* out, unsigned cap, unsigned* out_len) {
    if (out_len == nullptr) {
        return -22; /* EINVAL */
    }
    return wenkernel::net::ifconf::if_conf(out, cap, out_len);
}

long wenkernel_net_rt_ioctl(unsigned req, const uint8_t* rt,
                        const uint8_t* dev) {
    return wenkernel::net::ifconf::rt_ioctl(req, rt, dev);
}

} // extern "C"


