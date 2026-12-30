/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_LINK_H
#define WENKERNEL_NET_LINK_H

#include <stdint.h>

/* M9.5：以太网链路层。
 *
 * 本层只处理以太网帧的收发、接口/MAC/链路状态与统计，不解析 IPv4/ARP/UDP
 * （M9.6）。驱动（如 virtio-net）通过 LinkOps 注册接口；无网卡时保留
 * loopback，协议栈仍可运行。
 *
 * 并发模型：当前为单线程轮询模型。驱动在 net::poll() 中回收 TX/RX 队列，
 * 调用方不得在中断上下文与普通上下文并发调用同一接口。 */

namespace wenkernel::net {

constexpr unsigned kEthAddrLen = 6;
constexpr unsigned kEthHeaderLen = 14;
constexpr unsigned kEthMinFrame = 60;    /* 不含 FCS */
constexpr unsigned kEthMaxFrame = 1514;  /* 不含 FCS */
constexpr unsigned kMaxInterfaces = 4;
constexpr unsigned kMaxFrameBytes = 2048; /* 驱动单帧缓冲上限 */

struct MacAddress {
    uint8_t bytes[kEthAddrLen];
};

struct EthernetHeader {
    MacAddress dst;
    MacAddress src;
    uint16_t type; /* 网络字节序 */
} __attribute__((packed));

static_assert(sizeof(EthernetHeader) == kEthHeaderLen,
              "ethernet header must be 14 bytes");

inline uint16_t from_be16(uint16_t value) {
    return static_cast<uint16_t>((value >> 8) | (value << 8));
}

inline uint16_t to_be16(uint16_t value) {
    return from_be16(value);
}

bool mac_is_zero(const MacAddress& mac);
bool mac_is_broadcast(const MacAddress& mac);
bool mac_equal(const MacAddress& a, const MacAddress& b);

/* 格式化为 "xx:xx:xx:xx:xx:xx"；out 至少 18 字节。返回 out。 */
const char* mac_to_string(const MacAddress& mac, char* out, unsigned out_len);

/* 解析/读取以太网头；帧太短返回 false。 */
bool eth_parse(const void* frame, unsigned length, EthernetHeader* out);
bool eth_type_of(const void* frame, unsigned length, uint16_t* type);

struct NetStats {
    uint64_t rx_frames;         /* 交给协议栈的合法帧 */
    uint64_t tx_frames;         /* 成功提交给驱动的帧 */
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_dropped;        /* 长度非法/接收缓冲不足 */
    uint64_t tx_dropped;        /* 链路 down、队列满、长度非法 */
    uint64_t tx_timeout;        /* 设备未在期限内回收的 TX 描述符 */
    uint64_t tx_completed;      /* 驱动确认设备已完成的帧 */
    uint64_t tx_errors;         /* 驱动报告的 TX 描述符错误 */
    uint64_t rx_errors;         /* 描述符/长度错误（含链路层长度校验） */
};

/* 驱动提交一帧（含 14 字节以太网头，不含 FCS）。
 * false = 队列满/设备错误，调用方（链路层）计 tx_dropped。 */
using TransmitFn = bool (*)(void* ctx, const void* frame, unsigned length);

/* 驱动轮询：回收 TX 完成项、处理 RX 并调用 net::receive。 */
using PollFn = void (*)(void* ctx);

struct LinkOps {
    TransmitFn transmit;
    PollFn poll;
};

struct NetInterface {
    char name[12];
    MacAddress mac;
    unsigned mtu;
    bool link_up;
    /* M10.31：管理态 up/down（SIOCSIFFLAGS 的 IFF_UP 位）。与 link_up
     * （物理链路态）分离：down 时不参与路由/发送，行规程 RX 不阻断
     * （记偏差）。if_register 的 memset 使新注册接口默认管理态 up。 */
    bool admin_down;
    bool loopback;
    bool used;
    const LinkOps* ops;
    void* ctx;
    /* 注册时自动捕获的 Guardian 句柄（M9.12）；0 表示无守护者。 */
    uint32_t guardian;
    NetStats stats;
};

/* 初始化链路层并注册 loopback（lo）。必须在 device_init() 之前调用。 */
bool init();

/* 驱动注册接口；成功返回槽位索引（>=0），失败 -1。 */
int if_register(const char* name, const MacAddress& mac, unsigned mtu,
                bool loopback, const LinkOps* ops, void* ctx);
void if_unregister(unsigned index);

unsigned if_count();
NetInterface* if_at(unsigned index);
int if_find(const char* name);

/* 非 loopback、link_up 且管理态 up 的接口数；0 表示只有
 * loopback/无物理链路/全部被 down。 */
unsigned link_up_count();

void if_set_link(unsigned index, bool up);
void if_set_mac(unsigned index, const MacAddress& mac);

/* 发送一帧；成功提交返回 true。参数/链路/驱动失败统一计 tx_dropped。 */
bool transmit(unsigned index, const void* frame, unsigned length);

/* 驱动收到一帧后调用（含以太网头）。合法帧计 rx_frames 并交给 RX handler。 */
void receive(unsigned index, const void* frame, unsigned length);

using RxHandler = void (*)(unsigned ifindex, const void* frame, unsigned length,
                           void* ctx);
void set_rx_handler(RxHandler handler, void* ctx);
RxHandler rx_handler();
/* 与 rx_handler() 配套的上下文；加速器自测保存/恢复用。 */
void* rx_handler_ctx();

/* 加速器批量排空时调用：跳过加速暂存，直接交给协议栈。 */
void receive_staged(unsigned index, const void* frame, unsigned length);

/* 轮询所有接口的驱动队列。 */
void poll();

const NetStats& stats(unsigned index);

/* 自测：loopback 往返、MAC 格式化、长度/链路错误路径。 */
bool selftest();

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_LINK_H */

