/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_UNIX_H
#define WENKERNEL_NET_UNIX_H

#include "net/ipv4.h"

/* M10.6：AF_UNIX 匿名 socketpair。
 * M10.8：路径名寻址（bind/connect/listen/accept）—— Linux sockaddr_un 语义，
 * 支持普通路径名与 abstract namespace（首字节为 0）。
 *
 * 已知偏差（M10.8）：
 * - stat() 绑定路径名返回 -ENOENT（WenKernel 内核名字空间表，tmpfs 无 S_IFSOCK）。
 * - 发送端未绑定时 recvfrom 源地址为空 sockaddr_un（Linux 会 autobind 到
 *   abstract 名字如 "\0%05d"；WenKernel 不 autobind，文档记为偏差）。
 * - close 监听套接字时释放名字空间条目（Linux 保留文件系统节点直到 unlink）。
 *
 * 句柄编码：0x300..0x3FF = AF_UNIX 端点（256 个槽，与 UDP 0x100/TCP 0x200 并列，
 * 由 net/socket.cpp 统一分派）。并发模型与 udp/tcp 相同：单线程轮询，不加锁。 */
namespace wenkernel::net {

constexpr int kSocketUnixBase = 0x300;
constexpr unsigned kMaxUnixSockets = 256; /* M10.8：从 16 增至 32（accept 消耗槽）；再增至 256 以容纳 systemd 早期大量 journal socket 连接（每个 pending 连接占用 2 个槽位） */
constexpr unsigned kUnixPathMax = 108;   /* Linux sun_path 上限 */

/* M10.8 路径名套接字：创建端点（等价于 socket(AF_UNIX, type, 0)），
 * 未绑定。type 低 4 位为 kSocketTypeStream / kSocketTypeDgram。 */
int unix_socket(int type);

/* M10.8 路径名 bind：Linux sockaddr_un 语义——path 首字节为 0 是抽象命名空间
 * （后续 107 字节是二进制名字），否则是普通路径名（已绑定路径名不创建 inode）。
 * 重复绑定返回 -EINVAL；命名空间条目已被占用返回 -EADDRINUSE；path_len=0 或
 * path_len>kUnixPathMax 返回 -EINVAL。 */
int unix_bind(int id, const char* path, unsigned path_len);

/* M10.8 路径名 connect：监听器自身 connect 返回 -EINVAL；已连接（stream 有 peer
 * 或 dgram 已记目标名）返回 -EISCONN；路径名未找到返回 -ECONNREFUSED；目标不是
 * stream 监听器返回 -ECONNREFUSED；dgram 连到非 dgram 目标返回 -EPROTOTYPE。
 * stream 连接在 connect 返回前即建立服务端侧端点并入队待 accept，因此客户端可在
 * accept 之前 write 而不丢数据。dgram 的 connect 仅记忆目标名，send 投递到目标的
 * 接收通道；WenKernel 不做 autobind（见文件头偏差列表）。 */
int unix_connect(int id, const char* path, unsigned path_len);

/* M10.8 路径名 listen：仅 stream 型支持，dgram 返回 -EOPNOTSUPP；未绑定返回
 * -EINVAL；已连接返回 -EISCONN；对监听器重复 listen 幂等返回 0。
 * backlog 会被规范化到 [1, kMaxPending]；队列满时 connect 直接回 -ECONNREFUSED
 * （Linux 按 backlog 排队并受 somaxconn 限制，此处为固定上限的简化）。 */
int unix_listen(int id, int backlog);

/* M10.8 路径名 accept：监听器分配新端点，返回新句柄；非监听器返回 -EINVAL；
 * 无待接连接请求时 timeout_polls=0 返回 -EAGAIN。成功时 out_peer_path / out_peer_len
 * 写对端地址（未绑定时写 0 字节，不含家族头），buffer 由调用方准备 ≥kUnixPathMax。 */
int unix_accept(int id, unsigned timeout_polls, char* out_peer_path, unsigned* out_peer_len);

/* M10.6 匿名 socketpair：成功返回 0 并把两个句柄写入 out_ids[0..1]（双向对称）；
 * protocol 非 0 返回 -EPROTONOSUPPORT，槽位耗尽返回 -ENOMEM。 */
int unix_socketpair(int type, int out_ids[2]);

/* 以下接口与 udp/tcp 同名接口语义一致；out_len 由调用方清零后传入。 */
int unix_send(int id, const void* data, unsigned length,
              unsigned timeout_polls);
int unix_recv(int id, void* buffer, unsigned capacity, unsigned* out_len,
              unsigned timeout_polls, char* out_src_name,
              unsigned* out_src_len);
int unix_shutdown(int id, int how);
int unix_close(int id);
int unix_poll(int id, unsigned events);

/* M10.8：dgram sendto 的目的地址形态。path/path_len 是 sockaddr_un.sun_path 的
 * 原始字节（可为抽象名）。已连接端点忽略目的地址，转 unix_send；stream 端点未
 * 连接返回 -ENOTCONN；目标名未找到返回 -ECONNREFUSED；目标不是 dgram 返回
 * -EPROTOTYPE。 */
int unix_sendto_name(int id, const char* path, unsigned path_len,
                     const void* data, unsigned length,
                     unsigned timeout_polls);

/* M10.8：getsockname / getpeername 路径名形态，写入 out_path / *out_len。未绑定 / 未连接
 * 时写 0 字节（不含家族头）；buffer 由调用方准备 ≥kUnixPathMax；返回 -ENOTCONN（peer）
 * 或 0（sockname）。 */
int unix_getsockname(int id, char* out_path, unsigned* out_len);
int unix_getpeername(int id, char* out_path, unsigned* out_len);

unsigned unix_socket_count();

/* M28：SCM_RIGHTS / SCM_CREDENTIALS。
 *
 * fd 以不透明句柄数组传入/传出（由 VFS 的 fileobj_ref/fileobj_install 管理
 * 引用计数），unix 层只负责随消息排队、在端点释放时 unref。接收方拿到的
 * 句柄所有权转移给调用方（安装失败由调用方 unref）。
 *
 * has_cred=0 时若接收端设置了 SO_PASSCRED，send 会自动附带发送者凭证；
 * has_cred=1 时使用显式给出的 pid/uid/gid（需 CAP_SYS_ADMIN 之类的检查由
 * 上层完成）。 */
constexpr unsigned kUnixMaxScmFds = 8;

int unix_send_scm(int id, const void* data, unsigned length,
                  void* const* fds, unsigned nfds, int has_cred,
                  unsigned cred_pid, unsigned cred_uid, unsigned cred_gid,
                  unsigned timeout_polls);
int unix_sendto_scm(int id, const char* path, unsigned path_len,
                    const void* data, unsigned length, void* const* fds,
                    unsigned nfds, int has_cred, unsigned cred_pid,
                    unsigned cred_uid, unsigned cred_gid,
                    unsigned timeout_polls);
/* out_fds 由调用方准备 ≥max_fds 项；*out_nfds 回填实际数量。凭证只在
 * out_has_cred 置 1 时有效。 */
int unix_recv_scm(int id, void* buffer, unsigned capacity, unsigned* out_len,
                  void** out_fds, unsigned max_fds, unsigned* out_nfds,
                  int* out_has_cred, unsigned* out_cred_pid,
                  unsigned* out_cred_uid, unsigned* out_cred_gid,
                  unsigned timeout_polls, char* out_src_name,
                  unsigned* out_src_len);

/* SO_PASSCRED（接收端自动收凭证）/ SO_PEERCRED / SO_TYPE。 */
int unix_set_passcred(int id, int on);
int unix_peercred(int id, unsigned* pid, unsigned* uid, unsigned* gid);
int unix_socket_type(int id);
/* M36：SO_ACCEPTCONN。返回 1=已 listen、0=未 listen、负值=无效句柄。
 * systemd 的 sd_is_socket_unix() 用 SO_ACCEPTCONN 判断传入的 socket
 * activation fd 是否为监听 socket；此前 getsockopt 恒回 0 导致 journald
 * 认不出 stdout socket，关闭后重新 bind 撞 EADDRINUSE。 */
int unix_is_listening(int id);

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_UNIX_H */

