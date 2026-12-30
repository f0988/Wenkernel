/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "net/unix.h"

#include "kernel/fs/poll_wq.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/signal.h"
#include "net/socket.h"

/* M28：SCM_RIGHTS 句柄释放（kernel/fs/vfs.cpp）。必须放在命名空间外，
 * 否则匿名命名空间会给这个 extern "C" 声明内部链接。 */
extern "C" void wenkernel_vfs_fileobj_unref(void* handle);

namespace wenkernel::net {

namespace {

constexpr unsigned kUnixBufSize = 4096; /* 单方向环形缓冲字节上限 */
static_assert((kUnixBufSize & (kUnixBufSize - 1)) == 0,
              "kUnixBufSize must be a power of two for the mask math below");
constexpr unsigned kUnixBufMask = kUnixBufSize - 1;
constexpr int kErrPipe = -32;           /* EPIPE */
constexpr int kErrMsgSize = -90;        /* EMSGSIZE */
constexpr int kErrProtoType = -91;      /* EPROTOTYPE */
constexpr int kErrNoMem = -12;          /* ENOMEM */
constexpr int kErrProtoNoSupport = -93; /* EPROTONOSUPPORT */
constexpr int kErrOpNotSupp = -95;      /* EOPNOTSUPP */
constexpr int kErrIsConn = -106;        /* EISCONN */
constexpr int kErrNotConn = -107;       /* ENOTCONN */
constexpr int kErrConnRefused = -111;   /* ECONNREFUSED */
constexpr int kErrNoBufs = -105;        /* ENOBUFS */

/* M28：SCM 附属数据。fd 以 VFS FileObj 不透明句柄保存，unix 层不解释；
 * 通道释放时逐个 unref，接收方取走所有权。 */

constexpr unsigned kScmQueueLen = 8;

struct ScmEntry {
    bool used;
    /* 该条附属数据对应的字节在通道写入序列中的位置（put 之前的 write_seq）。
     * stream 用区间匹配，dgram 记录头之前的位置即记录起点。 */
    unsigned seq;
    unsigned nfds;
    void* fds[kUnixMaxScmFds];
    bool has_cred;
    unsigned cred_pid;
    unsigned cred_uid;
    unsigned cred_gid;
};

/* 单方向通道：写入端是 peer 端点，读取端是宿主端点。
 * dgram 形态在流上叠加记录头成帧，读取按记录交付。
 * closed 表示对端已 shutdown(SHUT_WR) 或 close：排空后即 EOF。
 * M28：write_seq/read_seq 是单调字节计数，供 SCM 附属数据按位置匹配。 */
struct UnixChannel {
    uint8_t buf[kUnixBufSize];
    unsigned head;  /* 下一个写入位置 */
    unsigned tail;  /* 下一个读取位置 */
    unsigned count; /* 已占用字节 */
    bool closed;
    unsigned write_seq;
    unsigned read_seq;
    ScmEntry anc[kScmQueueLen];
};

/* M10.34：EPIPE 伴随 SIGPIPE（Linux 语义：写已关闭的 socket/管道向写者
 * 投 SIGPIPE，信号处置默认终止；SA_SIGINFO 下 si_code=SI_KERNEL）。 */
void raise_sigpipe() {
    wenkernel::sched::Task* t = wenkernel::sched::current();
    if (t != nullptr) {
        (void)wenkernel::sched::signal_send(t, 13 /* SIGPIPE */, 0x80, 0);
    }
}

/* 每个监听器的待 accept 队列槽位上限。listen 的 backlog 按端点记录并限制在
 * [1, kMaxPending]；队列满时 connect 仍直接回 -ECONNREFUSED（Linux 阻塞/丢弃，
 * 单线程轮询模型下无法阻塞，记为偏差）。 */
constexpr unsigned kMaxPending = 256;

/* dgram 记录头：4 字节 payload 长度 + 1 字节源名长度。 */
constexpr unsigned kRecordHeader = 5;


struct UnixEndpoint {
    bool used;
    bool dgram;
    bool seqpacket;
    int peer;         /* 对端下标，-1 表示未连接 */
    bool rd_shutdown; /* 本端 SHUT_RD：recv 直接 EOF */
    bool peer_closed; /* 对端整端已 close：write 回 -EPIPE */
    UnixChannel rx;   /* 对端写入、本端读取 */

    /* M10.8：名字与监听状态。name 是 sockaddr_un.sun_path 的原始字节，
     * 首字节为 0 即抽象命名空间——两者共用同一张表，因为路径名首字节必为
     * '/'，与抽象名（首字节 0）不可能相撞。 */
    bool bound;
    unsigned name_len;
    char name[kUnixPathMax];
    bool listening;
    unsigned backlog; /* listen 传入的 backlog，规范化到 [1, kMaxPending] */
    int pending[kMaxPending]; /* 已建立、待 accept 的服务端侧端点下标 */
    unsigned pending_count;
    /* dgram connect 的目标名；stream 用 peer 下标，不占这两个字段。 */
    bool has_peer_name;
    unsigned peer_name_len;
    char peer_name[kUnixPathMax];

    /* M28：SCM_CREDENTIALS。own_* 是创建者凭证（connect 时传给对端作为
     * SO_PEERCRED）；peer_* 是已连接对端的凭证快照。passcred 对应
     * SO_PASSCRED：置位后投递到本端的所有消息自动附带发送者凭证。 */
    bool passcred;
    bool has_own_cred;
    unsigned own_pid;
    unsigned own_uid;
    unsigned own_gid;
    bool has_peer_cred;
    unsigned peer_pid;
    unsigned peer_uid;
    unsigned peer_gid;
};

UnixEndpoint s_endpoints[kMaxUnixSockets] = {};

UnixEndpoint* endpoint_at(int id) {
    if (id < kSocketUnixBase ||
        id >= kSocketUnixBase + static_cast<int>(kMaxUnixSockets)) {
        return nullptr;
    }
    UnixEndpoint* ep = &s_endpoints[id - kSocketUnixBase];
    return ep->used ? ep : nullptr;
}

int slot_of(const UnixEndpoint* ep) {
    return static_cast<int>(ep - s_endpoints);
}

int alloc_slot() {
    for (unsigned i = 0; i < kMaxUnixSockets; i++) {
        if (!s_endpoints[i].used) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

/* 忙等一拍：与 udp/tcp 的轮询超时语义一致（timeout_polls 次重试）。 */
void spin_once() {
    __builtin_ia32_pause();
}

bool name_equal(const UnixEndpoint* ep, const char* path, unsigned len) {
    if (!ep->bound || ep->name_len != len) {
        return false;
    }
    for (unsigned i = 0; i < len; i++) {
        if (ep->name[i] != path[i]) {
            return false;
        }
    }
    return true;
}

UnixEndpoint* find_by_name(const char* path, unsigned len) {
    for (unsigned i = 0; i < kMaxUnixSockets; i++) {
        if (s_endpoints[i].used && name_equal(&s_endpoints[i], path, len)) {
            return &s_endpoints[i];
        }
    }
    return nullptr;
}

void set_name(UnixEndpoint* ep, const char* path, unsigned len) {
    ep->bound = true;
    ep->name_len = len;
    for (unsigned i = 0; i < len; i++) {
        ep->name[i] = path[i];
    }
}

void clear_name(UnixEndpoint* ep) {
    ep->bound = false;
    ep->name_len = 0;
    ep->listening = false;
    ep->pending_count = 0;
}

/* 性能（M11 perf 轮）：环形拷贝拆两段 memcpy，头尾推进改位与掩码，
 * 消除逐字节取模循环（4096B 全量读写此前是 4096 次迭代 + 除法）。 */
void channel_put(UnixChannel* ch, const void* data, unsigned n) {
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    const unsigned tail_free = kUnixBufSize - ch->head; /* 到环尾的连续空间 */
    const unsigned first = n < tail_free ? n : tail_free;
    memcpy(ch->buf + ch->head, bytes, first);
    memcpy(ch->buf, bytes + first, n - first);
    ch->head = (ch->head + n) & kUnixBufMask;
    ch->count += n;
    ch->write_seq += n;
}

void channel_get(UnixChannel* ch, uint8_t* out, unsigned n) {
    const unsigned tail_avail = kUnixBufSize - ch->tail; /* 到环尾的连续数据 */
    const unsigned first = n < tail_avail ? n : tail_avail;
    memcpy(out, ch->buf + ch->tail, first);
    memcpy(out + first, ch->buf, n - first);
    ch->tail = (ch->tail + n) & kUnixBufMask;
    ch->count -= n;
    ch->read_seq += n;
}

void channel_skip(UnixChannel* ch, unsigned n) {
    ch->tail = (ch->tail + n) & kUnixBufMask;
    ch->count -= n;
    ch->read_seq += n;
}

/* M28：释放一条 SCM 附属数据里尚未交付的 fd 引用。 */
void scm_entry_release(ScmEntry* e) {
    for (unsigned i = 0; i < e->nfds; i++) {
        if (e->fds[i] != nullptr) {
            wenkernel_vfs_fileobj_unref(e->fds[i]);
        }
    }
    *e = ScmEntry{};
}

void scm_flush(UnixChannel* ch) {
    for (unsigned i = 0; i < kScmQueueLen; i++) {
        if (ch->anc[i].used) {
            scm_entry_release(&ch->anc[i]);
        }
    }
}

/* 把一条附属数据挂到通道的写入序列 seq 上；句柄所有权转移给通道。
 * 队列满时由调用方 unref（本函数不消费所有权）。 */
bool scm_push(UnixChannel* ch, unsigned seq, void* const* fds, unsigned nfds,
              int has_cred, unsigned pid, unsigned uid, unsigned gid) {
    if (nfds > kUnixMaxScmFds) {
        return false;
    }
    ScmEntry* slot = nullptr;
    for (unsigned i = 0; i < kScmQueueLen; i++) {
        if (!ch->anc[i].used) {
            slot = &ch->anc[i];
            break;
        }
    }
    if (slot == nullptr) {
        return false;
    }
    slot->used = true;
    slot->seq = seq;
    slot->nfds = nfds;
    for (unsigned i = 0; i < nfds; i++) {
        slot->fds[i] = fds[i];
    }
    slot->has_cred = has_cred != 0;
    slot->cred_pid = pid;
    slot->cred_uid = uid;
    slot->cred_gid = gid;
    return true;
}

/* 通道里是否有“零字节消息”的附属数据正好位于读取位置（sendmsg 只传
 * fd、不带 payload 的情形）。 */
bool scm_ready_at(const UnixChannel* ch, unsigned seq) {
    for (unsigned i = 0; i < kScmQueueLen; i++) {
        if (ch->anc[i].used && ch->anc[i].seq == seq) {
            return true;
        }
    }
    return false;
}

/* 收集 [start, end) 区间内（或 end==start 时恰在 start 的零字节消息）的
 * 附属数据，交付 fd 与凭证。超出 max_fds 的 fd 直接 unref。 */
void scm_collect(UnixChannel* ch, unsigned start, unsigned end,
                 void** out_fds, unsigned max_fds, unsigned* out_nfds,
                 int* out_has_cred, unsigned* out_pid, unsigned* out_uid,
                 unsigned* out_gid) {
    unsigned nfds = 0;
    for (unsigned i = 0; i < kScmQueueLen; i++) {
        ScmEntry* e = &ch->anc[i];
        if (!e->used) {
            continue;
        }
        const bool ready =
            e->seq < end || (end == start && e->seq == start);
        if (!ready) {
            continue;
        }
        if (out_fds != nullptr) {
            for (unsigned k = 0; k < e->nfds; k++) {
                if (nfds < max_fds) {
                    out_fds[nfds++] = e->fds[k];
                    e->fds[k] = nullptr;
                } else {
                    wenkernel_vfs_fileobj_unref(e->fds[k]);
                    e->fds[k] = nullptr;
                }
            }
        } else {
            for (unsigned k = 0; k < e->nfds; k++) {
                wenkernel_vfs_fileobj_unref(e->fds[k]);
                e->fds[k] = nullptr;
            }
        }
        if (e->has_cred && out_has_cred != nullptr) {
            *out_has_cred = 1;
            if (out_pid != nullptr) *out_pid = e->cred_pid;
            if (out_uid != nullptr) *out_uid = e->cred_uid;
            if (out_gid != nullptr) *out_gid = e->cred_gid;
        }
        *e = ScmEntry{};
    }
    if (out_nfds != nullptr) {
        *out_nfds = nfds;
    }
}

/* 当前任务凭证（sendmsg 自动附带 SCM_CREDENTIALS 用）。 */
void current_cred(unsigned* pid, unsigned* uid, unsigned* gid) {
    wenkernel::sched::Task* t = wenkernel::sched::current();
    *pid = t ? static_cast<unsigned>(t->pid) : 0u;
    *uid = t ? t->euid : 0u;
    *gid = t ? t->egid : 0u;
}


/* dgram 记录头本机字节序，仅在通道内部使用。写入方一次性检查整条记录的
 * 空间再落笔，因此读取方见 count >= kRecordHeader 即可认为整帧已在队内。 */
bool record_fits(const UnixChannel* ch, unsigned needed) {
    return ch->count + needed <= kUnixBufSize;
}

void put_record(UnixChannel* ch, const void* data, unsigned length,
                const char* name, unsigned name_len) {
    uint8_t raw[kRecordHeader];
    raw[0] = static_cast<uint8_t>(length & 0xFF);
    raw[1] = static_cast<uint8_t>((length >> 8) & 0xFF);
    raw[2] = static_cast<uint8_t>((length >> 16) & 0xFF);
    raw[3] = static_cast<uint8_t>((length >> 24) & 0xFF);
    raw[4] = static_cast<uint8_t>(name_len & 0xFF);
    channel_put(ch, raw, sizeof(raw));
    channel_put(ch, name, name_len);
    channel_put(ch, data, length);
}

unsigned get_record_header(UnixChannel* ch, unsigned* out_name_len) {
    uint8_t raw[kRecordHeader];
    channel_get(ch, raw, sizeof(raw));
    *out_name_len = raw[4];
    return static_cast<unsigned>(raw[0]) | (static_cast<unsigned>(raw[1]) << 8) |
           (static_cast<unsigned>(raw[2]) << 16) |
           (static_cast<unsigned>(raw[3]) << 24);
}

/* 把一条 dgram 投递到 target 的接收通道；空间不足按 timeout_polls 忙等。
 * 源名取发送端 bind 的名字快照（未绑定则 0 长度）。M28：附属数据随记录
 * 一起入队；句柄所有权在成功入队后归通道，失败由调用方回收。 */
int deliver_dgram_scm(UnixEndpoint* src, UnixEndpoint* target,
                      const void* data, unsigned length, void* const* fds,
                      unsigned nfds, int has_cred, unsigned cred_pid,
                      unsigned cred_uid, unsigned cred_gid,
                      unsigned timeout_polls) {
    if (target->rd_shutdown) {
        /* 发送者即当前任务：dgram 投递失败同样伴随 SIGPIPE。 */
        raise_sigpipe();
        return kErrPipe;
    }
    if (length == 0 && nfds == 0 && has_cred == 0) {
        return 0;
    }
    const char* src_name = (src != nullptr && src->bound) ? src->name : "";
    const unsigned src_name_len = (src != nullptr && src->bound) ? src->name_len : 0u;
    const unsigned needed = kRecordHeader + src_name_len + length;
    if (needed > kUnixBufSize) {
        return kErrMsgSize;
    }
    UnixChannel* dst = &target->rx;
    unsigned spins = timeout_polls;
    for (;;) {
        if (record_fits(dst, needed)) {
            const unsigned seq = dst->write_seq;
            put_record(dst, data, length, src_name, src_name_len);
            if (nfds != 0 || has_cred != 0) {
                if (!scm_push(dst, seq, fds, nfds, has_cred, cred_pid,
                              cred_uid, cred_gid)) {
                    return kErrNoBufs;
                }
            }
            wenkernel_poll_signal();
            return static_cast<int>(length);
        }
        if (spins == 0 || timeout_polls <= 1) {
            /* M10.28：单次试探（Rust 侧 recv_wait_poll 传 timeout=1）立即
             * 返 -EAGAIN；对端写入发生在 yield 之后，这里不做忙等。
             * send 侧的满缓冲等待同语义（Rust 侧不传 1，行为不变）。 */
            return kNetErrAgain;
        }
        spins--;
        spin_once();
    }
}

} // namespace

int unix_socket(int type) {
    const int base_type = type & 0x0F;
    if (base_type != kSocketTypeStream && base_type != kSocketTypeDgram &&
        base_type != kSocketTypeSeqpacket) {
        return kErrProtoNoSupport;
    }
    const int slot = alloc_slot();
    if (slot < 0) {
        return kErrNoMem;
    }
    UnixEndpoint* ep = &s_endpoints[slot];
    *ep = UnixEndpoint{};
    ep->used = true;
    ep->dgram = base_type == kSocketTypeDgram;
    ep->seqpacket = base_type == kSocketTypeSeqpacket;
    ep->peer = -1;
    ep->has_own_cred = true;
    current_cred(&ep->own_pid, &ep->own_uid, &ep->own_gid);
    return kSocketUnixBase + slot;
}

int unix_bind(int id, const char* path, unsigned path_len) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (path == nullptr || path_len == 0 || path_len > kUnixPathMax) {
        return kNetErrInval;
    }
    if (ep->bound) {
        return kNetErrInval; /* Linux：重复 bind 回 EINVAL */
    }
    if (find_by_name(path, path_len) != nullptr) {
        return kNetErrEaddrinuse;
    }
    set_name(ep, path, path_len);
    return 0;
}

int unix_listen(int id, int backlog) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (ep->dgram) {
        return kErrOpNotSupp;
    }
    if (ep->peer >= 0) {
        return kErrIsConn;
    }
    if (!ep->bound) {
        return kNetErrInval;
    }
    unsigned effective = backlog <= 0 ? 1u : static_cast<unsigned>(backlog);
    if (effective > kMaxPending) {
        effective = kMaxPending;
    }
    ep->backlog = effective;
    ep->listening = true;
    return 0;
}

int unix_connect(int id, const char* path, unsigned path_len) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (path == nullptr || path_len == 0 || path_len > kUnixPathMax) {
        return kNetErrInval;
    }
    if (ep->listening) {
        return kNetErrInval;
    }
    if (ep->peer >= 0 || ep->has_peer_name) {
        return kErrIsConn;
    }
    UnixEndpoint* target = find_by_name(path, path_len);
    if (target == nullptr) {
        return kErrConnRefused;
    }
    if (ep->dgram) {
        if (!target->dgram) {
            return kErrProtoType;
        }
        /* dgram connect 只记目标名；Linux 还会给未绑定的发送端 autobind 一个
         * 抽象名，WenKernel 不做（记为偏差，recvfrom 源地址因此可能为空）。 */
        ep->has_peer_name = true;
        ep->peer_name_len = path_len;
        for (unsigned i = 0; i < path_len; i++) {
            ep->peer_name[i] = path[i];
        }
        return 0;
    }
    if (!target->listening) {
        return kErrConnRefused; /* 含目标是 dgram 的情形，与 Linux 一致 */
    }
    if (ep->seqpacket != target->seqpacket) {
        return kErrProtoType;
    }
    /* stream：立即建立服务端侧端点并入队待 accept。客户端因此可以在 accept
     * 之前就 write，数据不丢——这是 WenKernel 单线程轮询模型下的简化。 */
    const unsigned limit = target->backlog == 0 ? 1u : target->backlog;
    if (target->pending_count >= limit) {
        return kErrConnRefused;
    }
    const int child_slot = alloc_slot();
    if (child_slot < 0) {
        return kErrNoMem;
    }
    UnixEndpoint* child = &s_endpoints[child_slot];
    *child = UnixEndpoint{};
    child->used = true;
    child->dgram = false;
    child->seqpacket = ep->seqpacket;
    child->peer = slot_of(ep);
    ep->peer = child_slot;
    ep->peer_closed = false;
    /* M28：SO_PEERCRED —— 双方各持对端创建者凭证。 */
    child->has_own_cred = true;
    current_cred(&child->own_pid, &child->own_uid, &child->own_gid);
    if (target->has_own_cred) {
        ep->has_peer_cred = true;
        ep->peer_pid = target->own_pid;
        ep->peer_uid = target->own_uid;
        ep->peer_gid = target->own_gid;
    }
    if (ep->has_own_cred) {
        child->has_peer_cred = true;
        child->peer_pid = ep->own_pid;
        child->peer_uid = ep->own_uid;
        child->peer_gid = ep->own_gid;
    }
    target->pending[target->pending_count++] = child_slot;
    wenkernel_poll_signal();
    return 0;
}

int unix_accept(int id, unsigned timeout_polls, char* out_peer_path,
                unsigned* out_peer_len) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (!ep->listening) {
        return kNetErrInval;
    }
    unsigned spins = timeout_polls;
    for (;;) {
        if (ep->pending_count > 0) {
            /* 队首出队；后入的排在前面（FIFO 保序）。 */
            const int child_slot = ep->pending[0];
            for (unsigned i = 1; i < ep->pending_count; i++) {
                ep->pending[i - 1] = ep->pending[i];
            }
            ep->pending_count--;
            if (out_peer_len != nullptr) {
                *out_peer_len = 0;
            }
            UnixEndpoint* child = &s_endpoints[child_slot];
            if (child->used && child->peer >= 0 && out_peer_path != nullptr &&
                out_peer_len != nullptr) {
                const UnixEndpoint* client = &s_endpoints[child->peer];
                if (client->used && client->bound) {
                    for (unsigned i = 0; i < client->name_len; i++) {
                        out_peer_path[i] = client->name[i];
                    }
                    *out_peer_len = client->name_len;
                }
            }
            wenkernel_poll_signal();
            return kSocketUnixBase + child_slot;
        }
        if (spins == 0 || timeout_polls <= 1) {
            /* M10.28：单次试探（Rust 侧 recv_wait_poll 传 timeout=1）立即
             * 返 -EAGAIN；队列推进依赖对端任务在 yield 之后运行。 */
            return kNetErrAgain;
        }
        spins--;
        spin_once();
    }
}

int unix_socketpair(int type, int out_ids[2]) {
    if (out_ids == nullptr) {
        return kNetErrInval;
    }
    out_ids[0] = -1;
    out_ids[1] = -1;
    const int base_type = type & 0x0F;
    if (base_type != kSocketTypeStream && base_type != kSocketTypeDgram &&
        base_type != kSocketTypeSeqpacket) {
        return kErrProtoNoSupport;
    }
    const int first = alloc_slot();
    if (first < 0) {
        return kErrNoMem;
    }
    s_endpoints[first].used = true; /* 占位，避免 second 拿到同一槽 */
    const int second = alloc_slot();
    if (second < 0) {
        s_endpoints[first].used = false;
        return kErrNoMem;
    }
    UnixEndpoint* a = &s_endpoints[first];
    UnixEndpoint* b = &s_endpoints[second];
    *a = UnixEndpoint{};
    *b = UnixEndpoint{};
    a->used = true;
    b->used = true;
    a->dgram = base_type == kSocketTypeDgram;
    b->dgram = a->dgram;
    a->seqpacket = base_type == kSocketTypeSeqpacket;
    b->seqpacket = a->seqpacket;
    a->peer = second;
    b->peer = first;
    a->has_own_cred = true;
    current_cred(&a->own_pid, &a->own_uid, &a->own_gid);
    b->has_own_cred = true;
    b->own_pid = a->own_pid;
    b->own_uid = a->own_uid;
    b->own_gid = a->own_gid;
    a->has_peer_cred = true;
    a->peer_pid = b->own_pid;
    a->peer_uid = b->own_uid;
    a->peer_gid = b->own_gid;
    b->has_peer_cred = true;
    b->peer_pid = a->own_pid;
    b->peer_uid = a->own_uid;
    b->peer_gid = a->own_gid;
    out_ids[0] = kSocketUnixBase + first;
    out_ids[1] = kSocketUnixBase + second;
    return 0;
}

int unix_send_scm(int id, const void* data, unsigned length,
                  void* const* fds, unsigned nfds, int has_cred,
                  unsigned cred_pid, unsigned cred_uid, unsigned cred_gid,
                  unsigned timeout_polls) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (nfds > kUnixMaxScmFds) {
        return kNetErrInval;
    }
    if (ep->peer_closed) {
        raise_sigpipe();
        return kErrPipe;
    }
    UnixEndpoint* target = nullptr;
    if (ep->peer >= 0) {
        target = &s_endpoints[ep->peer];
        if (!target->used) {
            raise_sigpipe();
            return kErrPipe;
        }
        if (target->rd_shutdown) {
            raise_sigpipe();
            return kErrPipe;
        }
    } else if (ep->dgram && ep->has_peer_name) {
        target = find_by_name(ep->peer_name, ep->peer_name_len);
        if (target == nullptr) {
            return kErrConnRefused;
        }
    } else {
        return kErrNotConn;
    }
    /* SO_PASSCRED：接收端要求时自动附带发送者凭证。 */
    int attach_cred = has_cred != 0;
    if (!attach_cred && target->passcred) {
        attach_cred = 1;
        current_cred(&cred_pid, &cred_uid, &cred_gid);
    }
    if (ep->seqpacket) {
        /* SEQPACKET：面向连接且保留消息边界，复用记录成帧但无源路径名。 */
        return deliver_dgram_scm(nullptr, target, data, length, fds, nfds,
                                 attach_cred, cred_pid, cred_uid, cred_gid,
                                 timeout_polls);
    }
    if (!ep->dgram) {
        if (length == 0) {
            if (nfds == 0 && !attach_cred) {
                return 0;
            }
            /* 零字节消息（只传 fd/凭证）：直接挂到当前写序列。 */
            if (!scm_push(&target->rx, target->rx.write_seq, fds, nfds,
                          attach_cred, cred_pid, cred_uid, cred_gid)) {
                return kErrNoBufs;
            }
            return 0;
        }
        UnixChannel* dst = &target->rx;
        unsigned spins = timeout_polls;
        for (;;) {
            /* 对端 SHUT_WR 只关它自己的发送方向，不影响本端写入。 */
            if (dst->count + length <= kUnixBufSize) {
                const unsigned seq = dst->write_seq;
                channel_put(dst, data, length);
                if (nfds != 0 || attach_cred != 0) {
                    if (!scm_push(dst, seq, fds, nfds, attach_cred, cred_pid,
                                  cred_uid, cred_gid)) {
                        return kErrNoBufs;
                    }
                }
                return static_cast<int>(length);
            }
            if (spins == 0 || timeout_polls <= 1) {
                /* M10.28：单次试探同 recv 侧（Rust 侧 send 不传 1，
                 * 行为不变；防未来接可中断等待时漏掉）。 */
                return kNetErrAgain;
            }
            spins--;
            spin_once();
        }
    }
    return deliver_dgram_scm(ep, target, data, length, fds, nfds,
                             attach_cred, cred_pid, cred_uid, cred_gid,
                             timeout_polls);
}

int unix_send(int id, const void* data, unsigned length,
              unsigned timeout_polls) {
    return unix_send_scm(id, data, length, nullptr, 0, 0, 0, 0, 0,
                         timeout_polls);
}

int unix_sendto_scm(int id, const char* path, unsigned path_len,
                    const void* data, unsigned length, void* const* fds,
                    unsigned nfds, int has_cred, unsigned cred_pid,
                    unsigned cred_uid, unsigned cred_gid,
                    unsigned timeout_polls) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (nfds > kUnixMaxScmFds) {
        return kNetErrInval;
    }
    /* 已连接端点忽略目的地址（Linux 同语义）。 */
    if (ep->peer >= 0 || ep->peer_closed) {
        return unix_send_scm(id, data, length, fds, nfds, has_cred, cred_pid,
                             cred_uid, cred_gid, timeout_polls);
    }
    if (!ep->dgram) {
        return kErrNotConn;
    }
    if (path == nullptr || path_len == 0 || path_len > kUnixPathMax) {
        return kNetErrInval;
    }
    UnixEndpoint* target = find_by_name(path, path_len);
    if (target == nullptr) {
        return kErrConnRefused;
    }
    if (!target->dgram) {
        return kErrProtoType;
    }
    int attach_cred = has_cred != 0;
    if (!attach_cred && target->passcred) {
        attach_cred = 1;
        current_cred(&cred_pid, &cred_uid, &cred_gid);
    }
    return deliver_dgram_scm(ep, target, data, length, fds, nfds, attach_cred,
                             cred_pid, cred_uid, cred_gid, timeout_polls);
}

int unix_sendto_name(int id, const char* path, unsigned path_len,
                     const void* data, unsigned length,
                     unsigned timeout_polls) {
    return unix_sendto_scm(id, path, path_len, data, length, nullptr, 0, 0, 0,
                           0, 0, timeout_polls);
}

int unix_recv_scm(int id, void* buffer, unsigned capacity, unsigned* out_len,
                  void** out_fds, unsigned max_fds, unsigned* out_nfds,
                  int* out_has_cred, unsigned* out_cred_pid,
                  unsigned* out_cred_uid, unsigned* out_cred_gid,
                  unsigned timeout_polls, char* out_src_name,
                  unsigned* out_src_len) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (out_src_len != nullptr) {
        *out_src_len = 0;
    }
    if (out_nfds != nullptr) {
        *out_nfds = 0;
    }
    if (out_has_cred != nullptr) {
        *out_has_cred = 0;
    }
    if (ep->rd_shutdown) {
        if (out_len != nullptr) {
            *out_len = 0;
        }
        return 0; /* SHUT_RD 后 recv 一律 EOF */
    }
    const bool anc_ready = scm_ready_at(&ep->rx, ep->rx.read_seq);
    if (capacity == 0 && ep->rx.count == 0 && !anc_ready) {
        return kNetErrInval;
    }
    UnixChannel* src = &ep->rx;
    unsigned spins = timeout_polls;
    for (;;) {
        if (src->count > 0) {
            const unsigned start = src->read_seq;
            unsigned deliver;
            if (ep->dgram || ep->seqpacket) {
                /* 必有完整记录头（写入方保证帧完整入队）。 */
                unsigned name_len = 0;
                const unsigned record = get_record_header(src, &name_len);
                if (name_len > kUnixPathMax) {
                    name_len = kUnixPathMax; /* 防御：帧内长度字段不可信 */
                }
                char name[kUnixPathMax];
                channel_get(src, reinterpret_cast<uint8_t*>(name), name_len);
                if (out_src_name != nullptr && out_src_len != nullptr) {
                    for (unsigned i = 0; i < name_len; i++) {
                        out_src_name[i] = name[i];
                    }
                    *out_src_len = name_len;
                }
                deliver = record > capacity ? capacity : record;
                if (deliver != 0) {
                    channel_get(src, static_cast<uint8_t*>(buffer), deliver);
                }
                /* 超出容量的部分整段丢弃：Linux recv 对 dgram 截断不补报
                 * （MSG_TRUNC 标志位未实现，记为语义偏差）。 */
                channel_skip(src, record - deliver);
            } else {
                deliver = src->count > capacity ? capacity : src->count;
                if (deliver != 0) {
                    channel_get(src, static_cast<uint8_t*>(buffer), deliver);
                }
            }
            scm_collect(src, start, src->read_seq, out_fds, max_fds, out_nfds,
                        out_has_cred, out_cred_pid, out_cred_uid, out_cred_gid);
            if (out_len != nullptr) {
                *out_len = deliver;
            }
            return 0;
        }
        /* M28：零字节 stream 消息只带 fd/凭证。 */
        if (anc_ready) {
            scm_collect(src, src->read_seq, src->read_seq, out_fds, max_fds,
                        out_nfds, out_has_cred, out_cred_pid, out_cred_uid,
                        out_cred_gid);
            if (out_len != nullptr) {
                *out_len = 0;
            }
            return 0;
        }
        if (src->closed) {
            if (out_len != nullptr) {
                *out_len = 0;
            }
            return 0; /* 排空后对端关写：EOF */
        }
        if (spins == 0 || timeout_polls <= 1) {
            /* M10.28：单次试探（Rust 侧 recv_wait_poll 传 timeout=1）立即
             * 返 -EAGAIN；对端写入发生在 yield 之后，这里不做忙等。
             * send 侧的满缓冲等待同语义（Rust 侧不传 1，行为不变）。 */
            return kNetErrAgain;
        }
        spins--;
        spin_once();
    }
}

int unix_recv(int id, void* buffer, unsigned capacity, unsigned* out_len,
              unsigned timeout_polls, char* out_src_name,
              unsigned* out_src_len) {
    return unix_recv_scm(id, buffer, capacity, out_len, nullptr, 0, nullptr,
                         nullptr, nullptr, nullptr, nullptr, timeout_polls,
                         out_src_name, out_src_len);
}

int unix_shutdown(int id, int how) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (how < 0 || how > 2) {
        return kNetErrInval;
    }
    if (ep->listening) {
        return kErrNotConn; /* Linux：监听器 shutdown 回 ENOTCONN */
    }
    if (how == 0 || how == 2) {
        ep->rd_shutdown = true;
    }
    if (how == 1 || how == 2) {
        /* 对端的接收通道关闭：对端排空后读到 EOF。 */
        if (ep->peer >= 0 && ep->peer < static_cast<int>(kMaxUnixSockets)) {
            s_endpoints[ep->peer].rx.closed = true;
        }
    }
    return 0;
}

int unix_close(int id) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (ep->listening) {
        /* 监听器关闭：连带回收所有已建立但未被 accept 的服务端侧端点，
         * 并让各自客户端读到 EOF / 写时 -EPIPE（Linux 用 RST 通知，
         * WenKernel 没有错误队列，这里用关闭通道表达同一结果）。 */
        for (unsigned i = 0; i < ep->pending_count; i++) {
            const int child_slot = ep->pending[i];
            UnixEndpoint* child = &s_endpoints[child_slot];
            if (!child->used) {
                continue;
            }
            if (child->peer >= 0) {
                UnixEndpoint* client = &s_endpoints[child->peer];
                if (client->used) {
                    client->rx.closed = true;
                    client->peer_closed = true;
                    client->peer = -1;
                }
            }
            child->used = false;
            child->peer = -1;
            scm_flush(&child->rx);
            child->rx = UnixChannel{};
        }
    } else if (ep->peer >= 0 && ep->peer < static_cast<int>(kMaxUnixSockets)) {
        UnixEndpoint* peer = &s_endpoints[ep->peer];
        /* 对端排空其 rx 后见 EOF；本端残存数据按 Linux close 语义直接丢弃。 */
        peer->rx.closed = true;
        peer->peer_closed = true;
        /* 断开下标引用：本槽位马上会被复用。 */
        peer->peer = -1;
    }
    /* 释放名字空间条目（Linux 保留文件系统节点直到 unlink，记为偏差）。 */
    clear_name(ep);
    ep->used = false;
    ep->peer = -1;
    ep->peer_closed = false;
    ep->has_peer_name = false;
    ep->peer_name_len = 0;
    ep->rd_shutdown = false;
    scm_flush(&ep->rx);
    ep->rx = UnixChannel{};
    return 0;
}

int unix_poll(int id, unsigned events) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return 0x20; /* POLLNVAL */
    }
    int revents = 0;
    /* 监听器的可读条件是“有待 accept 的连接”，不是 rx 有数据。 */
    const bool readable = ep->listening
                              ? ep->pending_count > 0
                              : (ep->rx.count > 0 || ep->rx.closed ||
                                 ep->rd_shutdown ||
                                 scm_ready_at(&ep->rx, ep->rx.read_seq));
    if ((events & 0x01u) != 0 && readable) {
        revents |= 0x01; /* POLLIN */
    }
    if ((events & 0x04u) != 0 && !ep->listening) {
        bool writable = false;
        if (ep->peer >= 0) {
            const UnixEndpoint* peer = &s_endpoints[ep->peer];
            writable = peer->used && !peer->rd_shutdown && !ep->peer_closed &&
                       peer->rx.count < kUnixBufSize;
        } else if (ep->dgram) {
            /* dgram 无发送缓冲：目标是否存在要到 sendto 时才知道，
             * 这里乐观报可写（Linux 未连接 dgram 同样恒报 POLLOUT）。 */
            writable = !ep->peer_closed;
        }
        if (writable) {
            revents |= 0x04; /* POLLOUT */
        }
    }
    if (!ep->listening && (ep->peer_closed || ep->rx.closed)) {
        revents |= 0x10; /* POLLHUP */
    }
    return revents;
}

int unix_getsockname(int id, char* out_path, unsigned* out_len) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (out_len == nullptr) {
        return kNetErrInval;
    }
    *out_len = 0;
    if (ep->bound && out_path != nullptr) {
        for (unsigned i = 0; i < ep->name_len; i++) {
            out_path[i] = ep->name[i];
        }
        *out_len = ep->name_len;
    }
    return 0;
}

int unix_getpeername(int id, char* out_path, unsigned* out_len) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (out_len == nullptr) {
        return kNetErrInval;
    }
    *out_len = 0;
    if (ep->peer >= 0) {
        /* 对端可能未绑定（socketpair 与 accept 出来的连接通常如此）：
         * 报空 sun_path，与 Linux 一致。 */
        const UnixEndpoint* peer = &s_endpoints[ep->peer];
        if (peer->used && peer->bound && out_path != nullptr) {
            for (unsigned i = 0; i < peer->name_len; i++) {
                out_path[i] = peer->name[i];
            }
            *out_len = peer->name_len;
        }
        return 0;
    }
    if (ep->dgram && ep->has_peer_name) {
        if (out_path != nullptr) {
            for (unsigned i = 0; i < ep->peer_name_len; i++) {
                out_path[i] = ep->peer_name[i];
            }
        }
        *out_len = ep->peer_name_len;
        return 0;
    }
    return kErrNotConn;
}

int unix_set_passcred(int id, int on) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    ep->passcred = on != 0;
    return 0;
}

int unix_peercred(int id, unsigned* pid, unsigned* uid, unsigned* gid) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    if (!ep->has_peer_cred) {
        return kErrNotConn;
    }
    if (pid != nullptr) *pid = ep->peer_pid;
    if (uid != nullptr) *uid = ep->peer_uid;
    if (gid != nullptr) *gid = ep->peer_gid;
    return 0;
}

int unix_socket_type(int id) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    return ep->seqpacket ? kSocketTypeSeqpacket
                         : (ep->dgram ? kSocketTypeDgram : kSocketTypeStream);
}

int unix_is_listening(int id) {
    UnixEndpoint* ep = endpoint_at(id);
    if (ep == nullptr) {
        return kNetErrInval;
    }
    return ep->listening ? 1 : 0;
}

unsigned unix_socket_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxUnixSockets; i++) {
        if (s_endpoints[i].used) {
            count++;
        }
    }
    return count;
}

} // namespace wenkernel::net


