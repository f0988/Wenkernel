/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_WIFI_H
#define WENKERNEL_NET_WIFI_H

#include <stdint.h>

#include "net/link.h"

/* M9.9：无线子系统接口。
 *
 * 统一约定：无线驱动不另建协议栈，而是：
 *   1) 经 wifi::register_dev() 在 net/link.h 注册为普通 NetInterface
 *      （LinkOps 的 transmit/poll 由本层提供 trampoline，驱动只实现
 *      WifiDevOps 的控制面与数据面回调）；
 *   2) 上行：驱动从 802.11 数据帧还原出以太网帧后调 wifi::on_rx_frame()，
 *      本层转交 net::receive()，进入现有 IPv4/ARP/UDP/TCP；
 *   3) 下行：net::transmit() → wifi LinkOps trampoline → 驱动 send_frame。
 *
 * 本层只管理扫描结果、连接状态机、错误码与超时（poll 计数制，与
 * net/tcp.cpp 的 timeout_polls 同一模型，由 net::poll() 推进）；认证/
 * 加密协商由驱动后端负责，内核不做 WPA 握手。
 *
 * 并发模型：与链路层一致，单线程轮询。驱动回调（on_scan_result/scan_done/
 * on_connected/on_connect_failed/on_rx_frame）只允许在驱动 poll 上下文或
 * 启动自测上下文中发生。 */

namespace wenkernel::wifi {

using net::MacAddress;

constexpr unsigned kMaxWifiDevs = 2;
constexpr unsigned kMaxScanResults = 16;
constexpr unsigned kSsidMaxLen = 32;

/* 默认超时（poll 计数；net::poll() 每轮询一次计一拍）。 */
constexpr unsigned kDefaultScanTimeoutPolls = 256;
constexpr unsigned kDefaultConnectTimeoutPolls = 512;

/* 错误码：0 成功，负值失败。 */
constexpr int kWErrOk = 0;
constexpr int kWErrNoDevice = -1;   /* dev 越界/未注册 */
constexpr int kWErrBusy = -2;       /* 上一次扫描/连接尚未结束 */
constexpr int kWErrInvalid = -3;    /* 参数非法 */
constexpr int kWErrTimeout = -4;    /* 扫描/连接超时 */
constexpr int kWErrNotFound = -5;   /* 目标 ssid 不在扫描结果中 */
constexpr int kWErrAuthFailed = -6; /* 驱动报告认证/关联失败 */
constexpr int kWErrState = -7;      /* 当前状态不允许该操作 */
constexpr int kWErrIo = -8;         /* 驱动报告硬件/命令错误 */
constexpr int kWErrUnsupported = -9;/* 驱动不支持该操作 */

enum class Auth : uint8_t {
    Open = 0,
    Wep = 1,
    WpaPsk = 2,
    Wpa2Psk = 3,
};

enum class State : uint8_t {
    Disconnected = 0,
    Scanning = 1,
    Connecting = 2,
    Connected = 3,
};

struct ScanResult {
    char ssid[kSsidMaxLen + 1];
    MacAddress bssid;
    uint8_t channel;
    int8_t rssi; /* dBm，负值 */
    Auth auth;
};

struct WifiStats {
    uint64_t scans;            /* scan() 成功发起次数 */
    uint64_t scan_results;     /* 驱动上报并被接受的扫描结果 */
    uint64_t scan_timeouts;    /* 扫描超时次数 */
    uint64_t connects;         /* connect() 成功发起次数 */
    uint64_t connect_timeouts; /* 连接超时次数 */
    uint64_t connect_failures; /* 驱动报告失败/主动取消次数 */
    uint64_t rx_frames;        /* 已连接状态下交给 net::receive 的帧 */
    uint64_t rx_dropped;       /* 未连接/长度非法时丢弃的帧 */
    uint64_t tx_frames;        /* 成功交给驱动 send_frame 的帧 */
    uint64_t tx_dropped;       /* 未连接/驱动失败/长度非法 */
};

/* 无线驱动后端回调（控制面 + 数据面）。 */
struct WifiDevOps {
    /* 启动一次异步扫描；结果经 on_scan_result 逐条上报，结束时调
     * scan_done()。可同步完成（在 scan_start 内直接上报并 scan_done）。 */
    int (*scan_start)(void* ctx);
    /* 发起关联；结果经 on_connected / on_connect_failed 上报。 */
    int (*connect)(void* ctx, const ScanResult* target, const char* key);
    /* 取消/拆除关联（超时与 disconnect 都会调用，驱动须幂等）。 */
    int (*disconnect)(void* ctx);
    /* 数据面：下行以太网帧（含 14B 头，不含 FCS）。false = 队列满/错误。 */
    bool (*send_frame)(void* ctx, const void* frame, unsigned length);
    /* 驱动推进（完成事件在此回调里上报）。可为 null。 */
    void (*poll)(void* ctx);
};

bool init();

/* 注册无线设备并作为普通 NetInterface 接入链路层（接口初始 link down）。
 * 成功返回设备号（>=0），失败 -1。 */
int register_dev(const char* name, const MacAddress& mac,
                 const WifiDevOps* ops, void* ctx);
void unregister_dev(unsigned dev);
unsigned dev_count();

/* 设备对应的 net::link 接口索引；未注册返回 -1。 */
int if_index(unsigned dev);

/* 发起异步扫描。允许 Disconnected/Connected 状态下调用；Scanning/
 * Connecting 返回 kWErrBusy。结果表被清空后由驱动重新填充。 */
int scan(unsigned dev);

/* 驱动回调：上报一条扫描结果（仅 Scanning 状态接受）。 */
void on_scan_result(unsigned dev, const ScanResult* result);
/* 驱动回调：扫描结束（err != kWErrOk 记为 last_error）。 */
void scan_done(unsigned dev, int err);

unsigned scan_result_count(unsigned dev);
const ScanResult* scan_result_at(unsigned dev, unsigned index);

/* 发起连接：在扫描结果中按 ssid 查最新一条作为目标，转交驱动。
 * timeout_polls=0 用 kDefaultConnectTimeoutPolls。仅 Disconnected 状态
 * 可调用。 */
int connect(unsigned dev, const char* ssid, const char* key,
            unsigned timeout_polls = 0);

/* 拆除关联/取消进行中的连接。非连接状态返回 kWErrState。 */
int disconnect(unsigned dev);

/* 驱动回调：关联成功（仅 Connecting 状态接受；置 link up）。 */
void on_connected(unsigned dev, const MacAddress& bssid);
/* 驱动回调：关联失败（err 建议用 kWErrAuthFailed/kWErrIo）。 */
void on_connect_failed(unsigned dev, int err);

struct Status {
    State state;
    int last_error;
    char ssid[kSsidMaxLen + 1]; /* 目标/已连接的 ssid */
    MacAddress bssid;           /* Connected 时有效 */
};
int get_status(unsigned dev, Status* out);

/* 驱动回调：上行以太网帧。仅 Connected 状态接受，转交 net::receive()。 */
void on_rx_frame(unsigned dev, const void* frame, unsigned length);

const WifiStats& stats(unsigned dev);

/* 自测：内建假驱动走完整路径——扫描（含超时）、连接（认证失败/超时/
 * 成功）、以太网帧双向收发、状态与错误码；结束注销设备。 */
bool selftest();

} // namespace wenkernel::wifi

#endif /* WENKERNEL_NET_WIFI_H */

