/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_IFCONF_H
#define WENKERNEL_NET_IFCONF_H

/* M10.22/M10.31：网络接口 ioctl 查询面 + 配置写面。
 *
 * busybox ifconfig / netstat -i 走 socket ioctl（SIOCGIFCONF 一族）而
 * 不是 netlink（M10.19 只落了 netlink）。本模块提供只读查询，数据源是
 * net::if_at()（name/mac/mtu/link_up/loopback）与 ipv4_config()。
 * M10.31 补齐写面：SIOCSIFADDR/NETMASK/BRDADDR/FLAGS/MTU/HWADDR 与
 * 路由 ioctl SIOCADDRT/SIOCDELRT（rtentry），udhcpc default.script 与
 * busybox ifconfig/route 的设 IP、up/down、默认网关路径由此闭环。
 *
 * 结构布局与 Linux x86_64 完全一致（用户可见 ABI）：
 *  - struct ifreq：40 字节 = ifr_name[16] + union（最大成员 sockaddr 16B，
 *    flags/mtu/ifindex 等标量与 sockaddr 共用 offset 16 起点）。
 *  - sockaddr_in：16 字节 = family(u16) + port(u16 BE) + addr(4B 网络序) + pad。
 *  - struct ifconf：16 字节 = ifc_len(i32) + pad + ifc_buf(u64)。
 *  - struct rtentry：120 字节 = rt_hash(u64@0) + rt_dst(sockaddr@8) +
 *    rt_gateway(@24) + rt_genmask(@40) + rt_flags(i16@56) + rt_refcnt(@58) +
 *    rt_use(u64@64) + rt_ifp(@72) + rt_metric(i16@80) + rt_dev(char*@88，
 *    用户指针，Rust 层解引用后以 16 字节名字缓冲传入) + rt_mtu(@96) +
 *    rt_window(@104) + rt_irtt(@112)。
 *
 * 偏差（记入 docs/refactor_plan.md 与 docs/m10_compat.md §8）：
 *  - 写面仅地址/掩码/flags/MTU/MAC/路由；SIOCSIFDSTADDR（点对点）与
 *    SIOCSIFNAME（改名）-EOPNOTSUPP；netlink 写面仍缺（iproute2 `ip addr
 *    add` 不走 ioctl，仍不可用；busybox ifconfig/route 走 ioctl 可用）。
 *  - SIOCSIFBRDADDR 接受即忽略（广播地址由 addr|~mask 推导，无独立存储）。
 *  - SIOCSIFFLAGS 只认 IFF_UP 位（管理态），其余位忽略；admin down 不阻断
 *    RX（Linux 会丢），只阻断路由选择与发送。
 *  - SIOCSIFHWADDR 只改软件侧 MAC（TX 源地址随之变），不重编程硬件过滤。
 *  - SIOCSIFADDR 不清理该接口的既有连接/套接字绑定（Linux 会失效化部分）。
 *  - 不校验 fd 是否为 socket（Rust 层不查 fd，任何 fd 都可查询）。
 *  - 未配置 IPv4 的接口 SIOCGIFADDR/NETMASK/BRDADDR 回 0.0.0.0 成功。
 *  - flags 只有 UP/RUNNING/LOOPBACK/BROADCAST，无 PROMISC/MULTICAST 状态；
 *    UP/RUNNING = link_up && !admin_down。
 */

#include <stdint.h>

namespace wenkernel::net {

/* req 值（Linux sockios.h，x86_64 与通用值一致）。 */
constexpr uint32_t kSiocaddrt = 0x890b;
constexpr uint32_t kSiocdelrt = 0x890c;
constexpr uint32_t kSiocgifconf = 0x8912;
constexpr uint32_t kSiocgifname = 0x8910;
constexpr uint32_t kSiocgifflags = 0x8913;
constexpr uint32_t kSiocsifflags = 0x8914;
constexpr uint32_t kSiocgifaddr = 0x8915;
constexpr uint32_t kSiocsifaddr = 0x8916;
constexpr uint32_t kSiocsifdstaddr = 0x8918;
constexpr uint32_t kSiocgifbrdaddr = 0x8919;
constexpr uint32_t kSiocsifbrdaddr = 0x891a;
constexpr uint32_t kSiocgifnetmask = 0x891b;
constexpr uint32_t kSiocsifnetmask = 0x891c;
constexpr uint32_t kSiocgifmtu = 0x8921;
constexpr uint32_t kSiocsifmtu = 0x8922;
constexpr uint32_t kSiocsifname = 0x8923;
constexpr uint32_t kSiocgifhwaddr = 0x8927;
constexpr uint32_t kSiocsifhwaddr = 0x8924;
constexpr uint32_t kSiocgifindex = 0x8933;
constexpr uint32_t kSiocgifcount = 0x8938;

constexpr unsigned kIfreqSize = 40;
constexpr unsigned kRtentrySize = 120;

/* rtentry.rt_flags 位（Linux route.h）。 */
constexpr uint16_t kRtfUp = 0x0001;
constexpr uint16_t kRtfGateway = 0x0002;
constexpr uint16_t kRtfHost = 0x0004;

namespace ifconf {

/* 单个查询请求。ifr 是 40 字节内核缓冲：
 *  - SIOCGIFNAME：入参 ifindex（i32）在前 4 字节，出参名字写回前 16 字节；
 *  - 其余：入参 ifr_name（前 16 字节，NUL 结尾），出参写 offset 16 起的
 *    union 区（flags/mtu/ifindex 标量或 16 字节 sockaddr）。
 * 返回 0 成功 / 负 errno。名字查不到 -ENODEV；写请求 -EPERM；
 * 未知 req -EOPNOTSUPP。 */
int if_ioctl(uint32_t req, uint8_t* ifr);

/* SIOCGIFCONF 枚举：按接口表顺序向 out 写「ifr_name + sockaddr_in」的
 * 40 字节条目。cap_bytes 不足整条时截断到整数条目；*out_len 回写实际
 * 写入字节数。返回 0。 */
int if_conf(uint8_t* out, unsigned cap_bytes, unsigned* out_len);

/* SIOCADDRT/SIOCDELRT：rt 是 120 字节 rtentry 内核缓冲；dev 是已解
 * 引用的 16 字节接口名缓冲（rt_dev 为空指针时传 nullptr）。
 * 返回 0 / 负 errno（-ENODEV/-EINVAL/-EAFNOSUPPORT/-EEXIST/-ESRCH/
 * -ENOBUFS）。 */
int rt_ioctl(uint32_t req, const uint8_t* rt, const uint8_t* dev);

} // namespace ifconf

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_IFCONF_H */

