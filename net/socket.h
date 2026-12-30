/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_SOCKET_H
#define WENKERNEL_NET_SOCKET_H

#include "net/ipv4.h"
#include "net/ipv6.h"

/* M9.7：UDP/TCP 的统一 socket 句柄。
 *
 * 句柄只在本层和内核 VFS 之间使用，不直接暴露给用户态；Linux socket
 * 系统调用把句柄绑定到 VFS fd，从而复用 fork/dup/close 生命周期。
 * 编码：0x100..0x107 = UDP，0x200..0x207 = TCP，0x300..0x31F = AF_UNIX
 * （M10.6 匿名 socketpair + M10.8 路径名 bind/connect/listen/accept），
 * 0x500..0x507 = raw ICMP（M10.24），0x600..0x607 = UDP6，
 * 0x610..0x613 = raw ICMPv6（M35）。 */

namespace wenkernel::net {

constexpr int kSocketUdpBase = 0x100;
constexpr int kSocketTcpBase = 0x200;
constexpr int kSocketRawBase = 0x500;
constexpr int kSocketUdp6Base = 0x600;
constexpr int kSocketRaw6Base = 0x610;
constexpr int kSocketTypeStream = 1;
constexpr int kSocketTypeDgram = 2;
constexpr int kSocketTypeRaw = 3;
constexpr int kSocketTypeSeqpacket = 5;
constexpr int kSocketTimeoutPolls = 5000000;

int socket_create(int domain, int type, int protocol);
int socket_bind(int id, const IpAddress& address, uint16_t port);
int socket_connect(int id, const IpAddress& address, uint16_t port,
                   unsigned timeout_polls);
int socket_listen(int id, int backlog);
int socket_accept(int id, unsigned timeout_polls);
int socket_send(int id, const void* data, unsigned length,
                unsigned timeout_polls);
int socket_recv(int id, void* buffer, unsigned capacity, unsigned* out_len,
                unsigned timeout_polls);
int socket_sendto(int id, const IpAddress& address, uint16_t port,
                  const void* data, unsigned length, unsigned timeout_polls);
int socket_recvfrom(int id, IpAddress* address, uint16_t* port, void* buffer,
                    unsigned capacity, unsigned* out_len,
                    unsigned timeout_polls);
int socket_shutdown(int id, int how);
int socket_close(int id);
int socket_getsockname(int id, IpAddress* address, uint16_t* port);
int socket_getpeername(int id, IpAddress* address, uint16_t* port);
int socket_poll(int id, unsigned events);
unsigned socket_count();
int socket_socketpair(int type, int out_ids[2]);

/* M35：AF_INET6。IPv6 地址按 16 字节传递，scope 为 0 表示自动选路。
 * 不支持 SOCK_STREAM（无 TCP over IPv6）。 */
int socket_bind6(int id, const Ipv6Address& address, uint16_t port,
                 unsigned scope);
int socket_connect6(int id, const Ipv6Address& address, uint16_t port,
                    unsigned scope, unsigned timeout_polls);
int socket_sendto6(int id, const Ipv6Address& address, uint16_t port,
                   unsigned scope, const void* data, unsigned length,
                   unsigned timeout_polls);
int socket_recvfrom6(int id, Ipv6Address* address, uint16_t* port,
                     unsigned* scope, void* buffer, unsigned capacity,
                     unsigned* out_len, unsigned timeout_polls);
int socket_getsockname6(int id, Ipv6Address* address, uint16_t* port,
                        unsigned* scope);
int socket_getpeername6(int id, Ipv6Address* address, uint16_t* port,
                        unsigned* scope);

/* M9.7 hostfwd 验收辅助：在 0.0.0.0:port 监听并回显单个连接。
 * 服务不创建线程；调用方在空闲循环中周期调用 socket_echo_poll()。 */
int socket_echo_start(uint16_t port);
void socket_echo_poll();

/* Rust syscall 层使用的 C ABI。IPv4 地址均为 host 字节序的值
 * （例如 127.0.0.1 = 0x7F000001），端口为 host 字节序。
 *
 * M10.8：AF_UNIX 的地址是 sockaddr_un.sun_path 的原始字节（首字节 0 即抽象
 * 命名空间），长度显式给出、不依赖 NUL 结尾；out_*_path 缓冲固定 108 字节，
 * out_*_len 回填实际名字长度（未命名/未绑定时为 0）。 */
extern "C" {
long wenkernel_net_socket(long domain, long type, long protocol);
long wenkernel_net_socketpair(long type, long* out_id0, long* out_id1);
long wenkernel_net_close(long id);
long wenkernel_net_bind(long id, unsigned address, unsigned short port);
long wenkernel_net_connect(long id, unsigned address, unsigned short port,
                       unsigned timeout_polls);
long wenkernel_net_listen(long id, long backlog);
long wenkernel_net_accept(long id, unsigned timeout_polls);
long wenkernel_net_unix_bind(long id, const char* path, long path_len);
long wenkernel_net_unix_connect(long id, const char* path, long path_len);
long wenkernel_net_unix_accept(long id, unsigned timeout_polls,
                           char* out_peer_path, unsigned* out_peer_len);
long wenkernel_net_unix_sendto(long id, const char* path, long path_len,
                           const void* data, unsigned length,
                           unsigned timeout_polls);
long wenkernel_net_unix_recvfrom(long id, char* out_src_path,
                             unsigned* out_src_len, void* buffer,
                             unsigned capacity, unsigned* out_len,
                             unsigned timeout_polls);
long wenkernel_net_unix_getsockname(long id, char* out_path, unsigned* out_len);
long wenkernel_net_unix_getpeername(long id, char* out_path, unsigned* out_len);
long wenkernel_net_unix_listening(long id);
/* M28：SCM_RIGHTS / SCM_CREDENTIALS。fd 以 VFS 不透明句柄传递。 */
long wenkernel_net_unix_send_scm(long id, const void* data, unsigned length,
                                 void* const* fds, unsigned nfds, int has_cred,
                                 unsigned cred_pid, unsigned cred_uid,
                                 unsigned cred_gid, unsigned timeout_polls);
long wenkernel_net_unix_sendto_scm(long id, const char* path, long path_len,
                                   const void* data, unsigned length,
                                   void* const* fds, unsigned nfds,
                                   int has_cred, unsigned cred_pid,
                                   unsigned cred_uid, unsigned cred_gid,
                                   unsigned timeout_polls);
long wenkernel_net_unix_recv_scm(long id, void* buffer, unsigned capacity,
                                 unsigned* out_len, void** out_fds,
                                 unsigned max_fds, unsigned* out_nfds,
                                 int* out_has_cred, unsigned* out_cred_pid,
                                 unsigned* out_cred_uid,
                                 unsigned* out_cred_gid,
                                 unsigned timeout_polls, char* out_src_path,
                                 unsigned* out_src_len);
long wenkernel_net_unix_set_passcred(long id, int on);
long wenkernel_net_unix_peercred(long id, unsigned* pid, unsigned* uid,
                                 unsigned* gid);
long wenkernel_net_unix_type(long id);
long wenkernel_net_send(long id, const void* data, unsigned length,
                     unsigned timeout_polls);
/* M10.29：可中断发送等待被 -EINTR/-ETIMEDOUT 中止后，清掉 TCP 单次试探
 * 的续传游标（send_resume），防止同句柄下一次 send 从旧偏移续传。
 * 非 TCP 句柄为无害空操作。 */
void wenkernel_net_tcp_send_cancel(long id);
long wenkernel_net_recv(long id, void* buffer, unsigned capacity,
                    unsigned* out_len, unsigned timeout_polls);
long wenkernel_net_sendto(long id, unsigned address, unsigned short port,
                      const void* data, unsigned length,
                      unsigned timeout_polls);
long wenkernel_net_recvfrom(long id, unsigned* address, unsigned short* port,
                        void* buffer, unsigned capacity, unsigned* out_len,
                        unsigned timeout_polls);
long wenkernel_net_shutdown(long id, long how);
long wenkernel_net_getsockname(long id, unsigned* address, unsigned short* port);
long wenkernel_net_getpeername(long id, unsigned* address, unsigned short* port);
/* M35：AF_INET6 版本。地址缓冲固定 16 字节；scope 为接口索引，0 = 自动。 */
long wenkernel_net_bind6(long id, const unsigned char* address,
                         unsigned short port, unsigned scope);
long wenkernel_net_connect6(long id, const unsigned char* address,
                            unsigned short port, unsigned scope,
                            unsigned timeout_polls);
long wenkernel_net_sendto6(long id, const unsigned char* address,
                           unsigned short port, unsigned scope, const void* data,
                           unsigned length, unsigned timeout_polls);
long wenkernel_net_recvfrom6(long id, unsigned char* address,
                             unsigned short* port, unsigned* scope,
                             void* buffer, unsigned capacity,
                             unsigned* out_len, unsigned timeout_polls);
long wenkernel_net_getsockname6(long id, unsigned char* address,
                                unsigned short* port, unsigned* scope);
long wenkernel_net_getpeername6(long id, unsigned char* address,
                                unsigned short* port, unsigned* scope);
long wenkernel_net_socket_poll(long id, unsigned events);
void wenkernel_net_poll_once();
unsigned wenkernel_net_link_up_count();
}

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_SOCKET_H */

