/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "net/netlink.h"

#include "kernel/lib/memory.h"
#include "kernel/sched/task.h"
#include "net/ifconf.h"
#include "net/ipv4.h"
#include "net/link.h"

namespace wenkernel::net {

namespace {

/* nlmsghdr.flags */
constexpr uint16_t kNlmFRequest = 0x1;
constexpr uint16_t kNlmFMulti = 0x2;

/* ifinfomsg 属性（Linux if_link.h） */
constexpr uint16_t kIfaAddress = 1;
constexpr uint16_t kIfaIfname = 3;
constexpr uint16_t kIfaMtu = 4;
constexpr uint16_t kIfaOperstate = 16;

/* ifaddrmsg 属性（Linux if_addr.h） */
constexpr uint16_t kIfaLocal = 2;
constexpr uint16_t kIfaLabel = 3;

/* rtmsg 属性（Linux rtnetlink.h） */
constexpr uint16_t kRtaOif = 4;
constexpr uint16_t kRtaGateway = 5;

constexpr int kErrBadFd = -9;
constexpr int kErrInval = -22;
constexpr int kErrNoBufs = -105;
constexpr int kErrProtoNoSupport = -93;
constexpr int kErrOpNotSupp = -95;
constexpr int kNetErrNoDev = -19;        /* ENODEV */
constexpr int kNetErrAfNoSupport = -97;  /* EAFNOSUPPORT */

struct NlSocket {
    bool used;
    int protocol; /* kNetlinkRoute 或 kNetlinkKobjectUevent（M11.6） */
    uint32_t pid;
    uint32_t groups;
    unsigned rx_len;
    unsigned rx_off;
    uint8_t rx[kNetlinkRxBytes];
};

NlSocket s_socks[kNetlinkMax];

NlSocket* find(int id) {
    if (id < kNetlinkBase || id >= kNetlinkBase + kNetlinkMax) {
        return nullptr;
    }
    NlSocket* s = &s_socks[id - kNetlinkBase];
    return s->used ? s : nullptr;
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

uint16_t get_u16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t get_u32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

unsigned align4(unsigned n) { return (n + 3u) & ~3u; }

/* 追加一条 nlmsghdr + payload 到 rx 队列；空间不足返回 false。
 * 后续消息照常尝试，调用方按「缓冲满」处理（Linux 用 ENOBUFS + OVERRUN）。 */
bool append_msg(NlSocket* s, uint16_t type, uint16_t flags, uint32_t seq,
                const uint8_t* payload, unsigned plen) {
    const unsigned total = 16 + plen;
    const unsigned padded = align4(total);
    if (s->rx_len + padded > kNetlinkRxBytes) {
        return false;
    }
    uint8_t* p = s->rx + s->rx_len;
    memset(p, 0, padded);
    put_u32(p + 0, total);
    put_u16(p + 4, type);
    put_u16(p + 6, flags);
    put_u32(p + 8, seq);
    put_u32(p + 12, 0); /* nlmsg_pid：内核发出的消息为 0 */
    if (payload != nullptr && plen != 0) {
        memcpy(p + 16, payload, plen);
    }
    s->rx_len += padded;
    return true;
}

/* 追加一段原始字节（KOBJECT_UEVENT 用；不是 nlmsghdr 帧，不做对齐）。
 * 空间不足返回 false，调用方整条丢弃。 */
bool append_raw(NlSocket* s, const uint8_t* data, unsigned len) {
    if (len > kNetlinkRxBytes || s->rx_len + len > kNetlinkRxBytes) {
        return false;
    }
    if (len != 0) {
        memcpy(s->rx + s->rx_len, data, len);
    }
    s->rx_len += len;
    return true;
}

/* 追加一个 rtattr；返回是否成功。 */
bool append_attr(uint8_t* msg, unsigned* len, unsigned cap, uint16_t type,
                 const void* data, unsigned dlen) {
    const unsigned total = 4 + dlen;
    const unsigned padded = align4(total);
    if (*len + padded > cap) {
        return false;
    }
    uint8_t* p = msg + *len;
    memset(p, 0, padded);
    put_u16(p, static_cast<uint16_t>(total));
    put_u16(p + 2, type);
    if (data != nullptr && dlen != 0) {
        memcpy(p + 4, data, dlen);
    }
    *len += padded;
    return true;
}

unsigned cstr_len(const char* s, unsigned cap) {
    unsigned n = 0;
    while (n < cap && s[n] != 0) {
        ++n;
    }
    return n;
}

/* RTM_NEWLINK：每个已注册接口一条（ifinfomsg + IFLA_*）。 */
void build_link(NlSocket* s, uint32_t seq) {
    const unsigned n = if_count();
    for (unsigned i = 0; i < n; ++i) {
        NetInterface* ni = if_at(i);
        if (ni == nullptr || !ni->used) {
            continue;
        }
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        buf[0] = 0; /* ifi_family = AF_UNSPEC */
        put_u32(buf + 4, i + 1);
        const bool up = ni->link_up && !ni->admin_down; /* M10.31 管理态 */
        put_u32(buf + 8, up ? 0x1u : 0u); /* IFF_UP */
        unsigned len = 16;
        append_attr(buf, &len, sizeof(buf), kIfaAddress, ni->mac.bytes, 6);
        const unsigned nl = cstr_len(ni->name, sizeof(ni->name));
        append_attr(buf, &len, sizeof(buf), kIfaIfname, ni->name, nl + 1);
        uint8_t mtu[4];
        put_u32(mtu, ni->mtu);
        append_attr(buf, &len, sizeof(buf), kIfaMtu, mtu, 4);
        uint8_t op = up ? 6 : 2; /* IF_OPER_UP / IF_OPER_DOWN */
        append_attr(buf, &len, sizeof(buf), kIfaOperstate, &op, 1);
        if (!append_msg(s, kRtmNewlink, kNlmFMulti, seq, buf, len)) {
            return;
        }
    }
}

/* RTM_NEWADDR：每个已配置 IPv4 的接口一条（ifaddrmsg + IFA_*）。 */
void build_addr(NlSocket* s, uint32_t seq) {
    const unsigned n = if_count();
    for (unsigned i = 0; i < n; ++i) {
        NetInterface* ni = if_at(i);
        if (ni == nullptr || !ni->used) {
            continue;
        }
        const Ipv4Config* cfg = ipv4_config(i);
        if (cfg == nullptr || !cfg->configured) {
            continue;
        }
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        buf[0] = 2; /* ifa_family = AF_INET */
        unsigned plen = 0;
        for (unsigned b = 0; b < 4; ++b) {
            uint8_t v = cfg->netmask.bytes[b];
            while ((v & 0x80) != 0) {
                ++plen;
                v = static_cast<uint8_t>(v << 1);
            }
        }
        buf[1] = static_cast<uint8_t>(plen);
        buf[3] = 0; /* ifa_scope = RT_SCOPE_UNIVERSE */
        put_u32(buf + 4, i + 1);
        unsigned len = 8;
        append_attr(buf, &len, sizeof(buf), kIfaLocal, cfg->address.bytes, 4);
        append_attr(buf, &len, sizeof(buf), kIfaAddress, cfg->address.bytes, 4);
        const unsigned nl = cstr_len(ni->name, sizeof(ni->name));
        append_attr(buf, &len, sizeof(buf), kIfaLabel, ni->name, nl + 1);
        if (!append_msg(s, kRtmNewaddr, kNlmFMulti, seq, buf, len)) {
            return;
        }
    }
}

/* RTM_NEWROUTE：有默认网关的接口各报一条 0/0 默认路由。 */
void build_route(NlSocket* s, uint32_t seq) {
    const unsigned n = if_count();
    for (unsigned i = 0; i < n; ++i) {
        NetInterface* ni = if_at(i);
        if (ni == nullptr || !ni->used) {
            continue;
        }
        const Ipv4Config* cfg = ipv4_config(i);
        if (cfg == nullptr || !cfg->configured || ip_is_zero(cfg->gateway)) {
            continue;
        }
        uint8_t buf[128];
        memset(buf, 0, sizeof(buf));
        buf[0] = 2;   /* rtm_family = AF_INET */
        buf[1] = 0;   /* rtm_dst_len = 0（默认路由） */
        buf[4] = 254; /* rtm_table = RT_TABLE_MAIN */
        buf[5] = 3;   /* rtm_protocol = RTPROT_BOOT */
        buf[6] = 0;   /* rtm_scope = RT_SCOPE_UNIVERSE */
        buf[7] = 1;   /* rtm_type = RTN_UNICAST */
        unsigned len = 12;
        uint8_t oif[4];
        put_u32(oif, i + 1);
        append_attr(buf, &len, sizeof(buf), kRtaOif, oif, 4);
        append_attr(buf, &len, sizeof(buf), kRtaGateway, cfg->gateway.bytes, 4);
        if (!append_msg(s, kRtmNewroute, kNlmFMulti, seq, buf, len)) {
            return;
        }
    }
}

/* NLMSG_ERROR：error 为负 errno，其后原样回显请求头。 */
void append_error(NlSocket* s, uint32_t seq, int err, const uint8_t* req,
                  unsigned req_len) {
    uint8_t buf[16 + 128];
    memset(buf, 0, sizeof(buf));
    put_u32(buf, static_cast<uint32_t>(err));
    unsigned copy = req_len;
    if (copy > sizeof(buf) - 4) {
        copy = sizeof(buf) - 4;
    }
    if (req != nullptr && copy != 0) {
        memcpy(buf + 4, req, copy);
    }
    append_msg(s, kNlmsgError, 0, seq, buf, 4 + copy);
}

/* ======================================================================
 * M22：写面。
 *
 * iproute2 的 `ip link/addr/route` 只走 netlink，不碰 SIOCSIF* ioctl，
 * 所以只读骨架下这些命令全部不可用。这里把 RTM_* 写请求翻译成等价的
 * ifreq/rtentry，交给 net/ifconf.cpp 的既有实现——与 busybox 的
 * ifconfig/route 走同一条路径，行为天然一致。
 * ==================================================================== */

/* rtattr 类型（Linux if_link.h / if_addr.h / rtnetlink.h）。kRtaOif 与
 * kRtaGateway 已在文件上方为只读查询定义，这里只补写面新增的三个。 */
constexpr uint16_t kRtaDst = 1;
constexpr uint16_t kIfaAddr = 1;
constexpr uint16_t kIfaLocalAddr = 2;
constexpr uint16_t kIfaLabelAttr = 3;

/* 在 rtattr 链里找第一个 type 匹配的属性，返回数据区指针。 */
const uint8_t* find_attr(const uint8_t* attrs, unsigned len, uint16_t want,
                         unsigned* out_len) {
    unsigned off = 0;
    while (off + 4 <= len) {
        const unsigned alen = get_u16(attrs + off);
        if (alen < 4 || off + alen > len) {
            break;
        }
        if (get_u16(attrs + off + 2) == want) {
            if (out_len != nullptr) {
                *out_len = alen - 4;
            }
            return attrs + off + 4;
        }
        off += align4(alen);
    }
    return nullptr;
}

/* 按名字找接口；名字来自 IFLA_IFNAME/IFA_LABEL，可能是 NUL 结尾也可能不是。 */
int if_index_by_name(const uint8_t* name, unsigned len) {
    if (name == nullptr || len == 0) {
        return -1;
    }
    char want[16];
    unsigned n = len > 15 ? 15 : len;
    for (unsigned i = 0; i < n; ++i) {
        if (name[i] == 0) {
            n = i;
            break;
        }
        want[i] = static_cast<char>(name[i]);
    }
    want[n] = '\0';
    for (unsigned i = 0; i < if_count(); ++i) {
        NetInterface* ni = if_at(i);
        if (ni == nullptr || !ni->used) {
            continue;
        }
        unsigned k = 0;
        while (k < sizeof(ni->name) && ni->name[k] != 0 && want[k] != 0 &&
               ni->name[k] == want[k]) {
            ++k;
        }
        if (want[k] == '\0' && (k >= sizeof(ni->name) || ni->name[k] == '\0')) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

/* 用接口名填 ifreq 的 ifr_name 区（40 字节缓冲的前 16 字节）。 */
void fill_ifreq_name(uint8_t* ifr, const NetInterface* ni) {
    unsigned n = 0;
    while (n < sizeof(ni->name) && n < 15 && ni->name[n] != 0) {
        ifr[n] = static_cast<uint8_t>(ni->name[n]);
        ++n;
    }
    ifr[n] = 0;
}

int apply_if_flags(int index, uint32_t flags) {
    NetInterface* ni = if_at(static_cast<unsigned>(index));
    if (ni == nullptr || !ni->used) {
        return kNetErrNoDev;
    }
    uint8_t ifr[40];
    memset(ifr, 0, sizeof(ifr));
    fill_ifreq_name(ifr, ni);
    put_u16(ifr + 16, static_cast<uint16_t>(flags & 0x1u)); /* 只认 IFF_UP */
    return ifconf::if_ioctl(kSiocsifflags, ifr);
}

int apply_if_mtu(int index, uint32_t mtu) {
    NetInterface* ni = if_at(static_cast<unsigned>(index));
    if (ni == nullptr || !ni->used) {
        return kNetErrNoDev;
    }
    uint8_t ifr[40];
    memset(ifr, 0, sizeof(ifr));
    fill_ifreq_name(ifr, ni);
    put_u32(ifr + 16, mtu);
    return ifconf::if_ioctl(kSiocsifmtu, ifr);
}

int apply_if_addr(int index, const uint8_t* addr) {
    NetInterface* ni = if_at(static_cast<unsigned>(index));
    if (ni == nullptr || !ni->used) {
        return kNetErrNoDev;
    }
    uint8_t ifr[40];
    memset(ifr, 0, sizeof(ifr));
    fill_ifreq_name(ifr, ni);
    put_u16(ifr + 16, 2); /* AF_INET */
    if (addr != nullptr) {
        memcpy(ifr + 20, addr, 4);
    }
    return ifconf::if_ioctl(kSiocsifaddr, ifr);
}

int apply_if_mask(int index, const uint8_t* mask) {
    NetInterface* ni = if_at(static_cast<unsigned>(index));
    if (ni == nullptr || !ni->used) {
        return kNetErrNoDev;
    }
    uint8_t ifr[40];
    memset(ifr, 0, sizeof(ifr));
    fill_ifreq_name(ifr, ni);
    put_u16(ifr + 16, 2);
    if (mask != nullptr) {
        memcpy(ifr + 20, mask, 4);
    }
    return ifconf::if_ioctl(kSiocsifnetmask, ifr);
}

/* 前缀长度 -> 4 字节网络序掩码。 */
void prefix_to_mask(uint8_t prefix, uint8_t out[4]) {
    out[0] = out[1] = out[2] = out[3] = 0;
    for (unsigned b = 0; b < prefix && b < 32; ++b) {
        out[b / 8] = static_cast<uint8_t>(out[b / 8] | (0x80u >> (b % 8)));
    }
}

/* RTM_NEWLINK / RTM_SETLINK：ifi_change 指明要改哪些位（IFF_UP / MTU）。 */
void handle_link_write(const uint8_t* payload, unsigned plen, int* err) {
    *err = 0;
    if (plen < 16) {
        *err = kErrInval;
        return;
    }
    const uint32_t ifi_index = get_u32(payload + 4);
    const uint32_t ifi_flags = get_u32(payload + 8);
    const uint32_t ifi_change = get_u32(payload + 12);

    int idx = -1;
    unsigned nlen = 0;
    const uint8_t* nm = find_attr(payload + 16, plen - 16, kIfaIfname, &nlen);
    if (nm != nullptr) {
        idx = if_index_by_name(nm, nlen);
    } else if (ifi_index > 0) {
        idx = static_cast<int>(ifi_index) - 1;
    }
    if (idx < 0 || idx >= static_cast<int>(if_count())) {
        *err = kNetErrNoDev;
        return;
    }

    /* 属性驱动的写：IFLA_MTU 独立于 ifi_change 生效。iproute2 的
     * `ip link set dev eth0 mtu 1400` 只带 IFLA_MTU，ifi_change 可能为 0，
     * 早期版本在此直接 return，导致回 ACK「成功」但 MTU 根本没改。 */
    unsigned mlen = 0;
    const uint8_t* mtu = find_attr(payload + 16, plen - 16, kIfaMtu, &mlen);
    if (mtu != nullptr && mlen >= 4) {
        *err = apply_if_mtu(idx, get_u32(mtu));
        if (*err != 0) {
            return;
        }
    }
    /* ifi_change 的 IFF_CHANGE 位表示要改 flags（UP/DOWN 等）。 */
    if ((ifi_change & 0x1u) != 0) {
        *err = apply_if_flags(idx, ifi_flags);
    }
}

/* RTM_NEWADDR / RTM_DELADDR：本内核每个接口只有一份 IPv4 配置，
 * 删除即把地址清成 0.0.0.0（ipv4_set_address 的全零语义）。 */
void handle_addr_write(const uint8_t* payload, unsigned plen, bool add, int* err) {
    *err = 0;
    if (plen < 8) {
        *err = kErrInval;
        return;
    }
    if (payload[0] != 2) { /* AF_INET */
        *err = kNetErrAfNoSupport;
        return;
    }
    const uint8_t prefix = payload[1];
    const uint32_t ifa_index = get_u32(payload + 4);

    int idx = -1;
    unsigned llen = 0;
    const uint8_t* label = find_attr(payload + 8, plen - 8, kIfaLabelAttr, &llen);
    if (label != nullptr) {
        idx = if_index_by_name(label, llen);
    }
    if (idx < 0 && ifa_index > 0) {
        idx = static_cast<int>(ifa_index) - 1;
    }
    if (idx < 0 || idx >= static_cast<int>(if_count())) {
        *err = kNetErrNoDev;
        return;
    }

    if (!add) {
        *err = apply_if_addr(idx, nullptr);
        return;
    }
    unsigned alen = 0;
    const uint8_t* a = find_attr(payload + 8, plen - 8, kIfaLocalAddr, &alen);
    if (a == nullptr) {
        a = find_attr(payload + 8, plen - 8, kIfaAddr, &alen);
    }
    if (a == nullptr || alen < 4) {
        *err = kErrInval;
        return;
    }
    *err = apply_if_addr(idx, a);
    if (*err != 0) {
        return;
    }
    if (prefix <= 32) {
        uint8_t mask[4];
        prefix_to_mask(prefix, mask);
        *err = apply_if_mask(idx, mask);
    }
}

/* RTM_NEWROUTE / RTM_DELROUTE：翻译成 rtentry 后交给 ifconf::rt_ioctl。 */
void handle_route_write(const uint8_t* payload, unsigned plen, bool add, int* err) {
    *err = 0;
    if (plen < 12) {
        *err = kErrInval;
        return;
    }
    if (payload[0] != 2) { /* AF_INET */
        *err = kNetErrAfNoSupport;
        return;
    }
    const uint8_t dst_len = payload[1];

    unsigned dlen = 0;
    unsigned glen = 0;
    unsigned olen = 0;
    const uint8_t* dst = find_attr(payload + 12, plen - 12, kRtaDst, &dlen);
    const uint8_t* gw = find_attr(payload + 12, plen - 12, kRtaGateway, &glen);
    const uint8_t* oif = find_attr(payload + 12, plen - 12, kRtaOif, &olen);

    uint8_t devbuf[16];
    const uint8_t* dev = nullptr;
    if (oif != nullptr && olen >= 4) {
        const uint32_t oi = get_u32(oif);
        if (oi == 0 || oi > if_count()) {
            *err = kNetErrNoDev;
            return;
        }
        NetInterface* ni = if_at(oi - 1);
        if (ni == nullptr || !ni->used) {
            *err = kNetErrNoDev;
            return;
        }
        memset(devbuf, 0, sizeof(devbuf));
        fill_ifreq_name(devbuf, ni);
        dev = devbuf;
    }

    uint8_t rt[120];
    memset(rt, 0, sizeof(rt));
    put_u16(rt + 8, 2); /* rt_dst 家族 = AF_INET */
    if (dst != nullptr && dlen >= 4) {
        memcpy(rt + 12, dst, 4);
    }
    put_u16(rt + 24, 2); /* rt_gateway 家族 */
    if (gw != nullptr && glen >= 4) {
        memcpy(rt + 28, gw, 4);
    }
    put_u16(rt + 40, 2); /* rt_genmask 家族 */
    uint8_t mask[4];
    prefix_to_mask(dst_len, mask);
    memcpy(rt + 44, mask, 4);

    uint16_t rflags = kRtfUp;
    if (gw != nullptr && glen >= 4) {
        rflags = static_cast<uint16_t>(rflags | kRtfGateway);
    }
    if (dst_len == 32) {
        rflags = static_cast<uint16_t>(rflags | kRtfHost);
    }
    put_u16(rt + 56, rflags);

    *err = ifconf::rt_ioctl(add ? kSiocaddrt : kSiocdelrt, rt, dev);
}

} // namespace

int netlink_socket(int type, int protocol) {
    if (protocol != kNetlinkRoute && protocol != kNetlinkKobjectUevent) {
        return kErrProtoNoSupport;
    }
    const int base = type & 0x0F;
    /* Linux 下 NETLINK_ROUTE 用 SOCK_RAW 或 SOCK_DGRAM 创建等价。 */
    if (base != 2 && base != 3) {
        return kErrProtoNoSupport;
    }
    for (int i = 0; i < kNetlinkMax; ++i) {
        if (!s_socks[i].used) {
            NlSocket* s = &s_socks[i];
            memset(s, 0, sizeof(*s));
            s->used = true;
            s->protocol = protocol;
            return kNetlinkBase + i;
        }
    }
    return kErrNoBufs;
}

int netlink_bind(int id, uint32_t pid, uint32_t groups) {
    NlSocket* s = find(id);
    if (s == nullptr) {
        return kErrBadFd;
    }
    s->pid = pid;
    if (s->pid == 0) {
        /* Linux bind(nl_pid=0) 自动分配端口号（通常为当前任务 pid）。 */
        wenkernel::sched::Task* t = wenkernel::sched::current();
        s->pid = t != nullptr ? static_cast<uint32_t>(t->pid) : 1u;
    }
    s->groups = groups;
    return 0;
}

int netlink_add_membership(int id, uint32_t group, int add) {
    NlSocket* s = find(id);
    if (s == nullptr) {
        return kErrBadFd;
    }
    if (group == 0 || group > 32) {
        return kErrInval;
    }
    const uint32_t bit = 1u << (group - 1);
    if (add != 0) {
        s->groups |= bit;
    } else {
        s->groups &= ~bit;
    }
    return 0;
}

int netlink_getsockname(int id, uint32_t* pid, uint32_t* groups) {
    NlSocket* s = find(id);
    if (s == nullptr) {
        return kErrBadFd;
    }
    if (pid != nullptr) {
        *pid = s->pid;
    }
    if (groups != nullptr) {
        *groups = s->groups;
    }
    return 0;
}

int netlink_send(int id, const void* data, unsigned length,
                 unsigned timeout_polls) {
    (void)timeout_polls;
    NlSocket* s = find(id);
    if (s == nullptr) {
        return kErrBadFd;
    }
    if (data == nullptr && length != 0) {
        return kErrInval;
    }
    /* M11.6：KOBJECT_UEVENT 通道只收不发（用户态伪造内核事件无意义）。 */
    if (s->protocol == kNetlinkKobjectUevent) {
        return kErrOpNotSupp;
    }
    /* 一条 send 视为一批请求，响应整体替换旧队列（内核不会积压查询结果）。 */
    s->rx_len = 0;
    s->rx_off = 0;
    const uint8_t* p = static_cast<const uint8_t*>(data);
    unsigned off = 0;
    uint32_t last_seq = 0;
    bool need_done = false; /* 只有含 GET/dump 的批才以 NLMSG_DONE 收尾 */
    while (off + 16 <= length) {
        const uint8_t* h = p + off;
        const unsigned len = get_u32(h);
        const uint16_t type = get_u16(h + 4);
        const uint16_t flags = get_u16(h + 6);
        const uint32_t seq = get_u32(h + 8);
        if (len < 16 || off + len > length) {
            return kErrInval;
        }
        last_seq = seq;
        if ((flags & kNlmFRequest) != 0) {
            int werr = 0;
            bool is_write = false;
            switch (type) {
            case kRtmGetlink:
                build_link(s, seq);
                need_done = true;
                break;
            case kRtmGetaddr:
                build_addr(s, seq);
                need_done = true;
                break;
            case kRtmGetroute:
                build_route(s, seq);
                need_done = true;
                break;
            /* M22 写面：翻译成 ifreq/rtentry 后走 ifconf 的既有实现。
             * 成功也回 error=0 的 NLMSG_ERROR —— 这是 netlink 的 ACK 语义，
             * iproute2 在带 NLM_F_ACK 的请求上等它。 */
            case kRtmNewlink:
            case kRtmSetlink:
                handle_link_write(h + 16, len - 16, &werr);
                is_write = true;
                break;
            case kRtmNewaddr:
                handle_addr_write(h + 16, len - 16, true, &werr);
                is_write = true;
                break;
            case kRtmDeladdr:
                handle_addr_write(h + 16, len - 16, false, &werr);
                is_write = true;
                break;
            case kRtmNewroute:
                handle_route_write(h + 16, len - 16, true, &werr);
                is_write = true;
                break;
            case kRtmDelroute:
                handle_route_write(h + 16, len - 16, false, &werr);
                is_write = true;
                break;
            case kNlmsgNoop:
                break;
            default:
                append_error(s, seq, kErrOpNotSupp, h, len);
                break;
            }
            if (is_write) {
                append_error(s, seq, werr, h, len);
            }
        }
        off += align4(len);
    }
    /* 写请求批已经用 NLMSG_ERROR(ACK) 回应；再追加 DONE 会残留在 rx 队列，
     * 下一次 recv（如 ip -batch 里的后续 dump）会先读到它并提前结束。
     * 只有 GET/dump 请求需要 DONE 标记多消息序列的终点。 */
    if (need_done) {
        append_msg(s, kNlmsgDone, kNlmFMulti, last_seq, nullptr, 0);
    }
    return static_cast<int>(length);
}

int netlink_recv(int id, void* buffer, unsigned capacity, unsigned* out_len,
                 unsigned timeout_polls) {
    (void)timeout_polls;
    NlSocket* s = find(id);
    if (s == nullptr) {
        return kErrBadFd;
    }
    if (buffer == nullptr && capacity != 0) {
        return kErrInval;
    }
    const unsigned avail = s->rx_len - s->rx_off;
    if (avail == 0) {
        if (out_len != nullptr) {
            *out_len = 0;
        }
        return 0;
    }
    unsigned n = avail;
    if (n > capacity) {
        n = capacity;
    }
    if (n != 0) {
        memcpy(buffer, s->rx + s->rx_off, n);
    }
    s->rx_off += n;
    if (s->rx_off >= s->rx_len) {
        s->rx_len = 0;
        s->rx_off = 0;
    }
    if (out_len != nullptr) {
        *out_len = n;
    }
    return static_cast<int>(n);
}

int netlink_close(int id) {
    NlSocket* s = find(id);
    if (s == nullptr) {
        return kErrBadFd;
    }
    memset(s, 0, sizeof(*s));
    return 0;
}

int netlink_poll(int id, unsigned events) {
    NlSocket* s = find(id);
    if (s == nullptr) {
        return kErrBadFd;
    }
    int revents = 0;
    if ((events & 0x1u) != 0 && s->rx_len > s->rx_off) {
        revents |= 0x1; /* POLLIN */
    }
    if ((events & 0x4u) != 0) {
        revents |= 0x4; /* POLLOUT：查询随时可发 */
    }
    return revents;
}

int netlink_count() {
    int n = 0;
    for (int i = 0; i < kNetlinkMax; ++i) {
        if (s_socks[i].used) {
            ++n;
        }
    }
    return n;
}

int netlink_kobject_broadcast(const void* msg, unsigned len) {
    if (msg == nullptr || len == 0) {
        return 0;
    }
    int delivered = 0;
    for (int i = 0; i < kNetlinkMax; ++i) {
        NlSocket* s = &s_socks[i];
        if (!s->used || s->protocol != kNetlinkKobjectUevent) {
            continue;
        }
        if ((s->groups & kUeventGroup) == 0) {
            continue;
        }
        if (append_raw(s, static_cast<const uint8_t*>(msg), len)) {
            ++delivered;
        }
    }
    return delivered;
}

} // namespace wenkernel::net

