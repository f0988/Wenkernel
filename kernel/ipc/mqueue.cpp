/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15 第六批：POSIX 消息队列实现。 */

#include "config/build.h"
#include "kernel/ipc/mqueue.h"

#include "kernel/fs/vfs.h"
#include "kernel/lib/kmalloc.h"
#include "kernel/lib/memory.h"
#include "kernel/sched/signal.h"
#include "kernel/sched/task.h"

namespace wenkernel::ipc {
namespace {

constexpr long long kOAccMode = 3;
constexpr long long kOCreat = 0100;
constexpr long long kOExcl = 0200;
constexpr long long kONonblock = 04000;

constexpr long long kSigevNone = 1;

/* mq_attr 的字段偏移（64 字节：flags@0、maxmsg@8、msgsize@16、curmsgs@24）。 */
constexpr long long kAttrSize = 64;

struct MqMsg {
    MqMsg* next;
    unsigned long long prio;
    unsigned long long size;
    unsigned char* data;
};

struct MqQueue {
    bool used;
    bool named;
    bool removing; /* 已 mq_unlink、等最后一个 fd 关闭 */
    int refs;
    char name[kMqNameMax];
    unsigned long long maxmsg;
    unsigned long long msgsize;
    unsigned long long curmsgs;
    MqMsg* head;
    long long notify_pid;
    long long notify_sig; /* 0 = 未登记 */
};

MqQueue g_queues[kMqMaxQueues];

inline unsigned long long irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    __asm__ volatile("cli" ::: "memory");
    return flags;
}

inline void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

struct IrqGuard {
    unsigned long long flags;
    IrqGuard() : flags(irq_save()) {}
    ~IrqGuard() { irq_restore(flags); }
};

void put32(void* base, long long off, uint32_t v) {
    unsigned char* p = (unsigned char*)base + off;
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF);
    p[3] = (unsigned char)((v >> 24) & 0xFF);
}

uint32_t get32(const void* base, long long off) {
    const unsigned char* p = (const unsigned char*)base + off;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void put64(void* base, long long off, unsigned long long v) {
    put32(base, off, (uint32_t)(v & 0xFFFFFFFFULL));
    put32(base, off + 4, (uint32_t)(v >> 32));
}

unsigned long long get64(const void* base, long long off) {
    return (unsigned long long)get32(base, off) |
           ((unsigned long long)get32(base, off + 4) << 32);
}

bool name_ok(const char* name) {
    if (name == nullptr || name[0] != '/') {
        return false;
    }
    int i = 1;
    for (; i < kMqNameMax && name[i] != 0; i++) {
        if (name[i] == '/') {
            return false; /* 只允许一层名字 */
        }
    }
    return i > 1 && name[i] == 0;
}

void copy_name(char* dst, const char* src) {
    int i = 0;
    for (; i < kMqNameMax - 1 && src[i] != 0; i++) {
        dst[i] = src[i];
    }
    dst[i] = 0;
}

bool name_eq(const char* a, const char* b) {
    int i = 0;
    for (; a[i] != 0 && b[i] != 0; i++) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return a[i] == b[i];
}

MqQueue* find_named(const char* name) {
    for (int i = 0; i < kMqMaxQueues; i++) {
        if (g_queues[i].used && g_queues[i].named &&
            name_eq(g_queues[i].name, name)) {
            return &g_queues[i];
        }
    }
    return nullptr;
}

int slot_of(MqQueue* q) {
    return (int)(q - g_queues);
}

MqQueue* queue_of(int slot) {
    if (slot < 0 || slot >= kMqMaxQueues) {
        return nullptr;
    }
    MqQueue* q = &g_queues[slot];
    return q->used ? q : nullptr;
}

void free_messages(MqQueue* q) {
    MqMsg* m = q->head;
    while (m != nullptr) {
        MqMsg* next = m->next;
        wenkernel_kfree(m->data);
        wenkernel_kfree(m);
        m = next;
    }
    q->head = nullptr;
    q->curmsgs = 0;
}

void release_queue(MqQueue* q) {
    free_messages(q);
    q->used = false;
    q->named = false;
    q->removing = false;
    q->refs = 0;
    q->name[0] = 0;
    q->notify_pid = 0;
    q->notify_sig = 0;
}

/* 优先级降序插入；同优先级追加到队尾（FIFO）。返回 false 表示队列已满。 */
bool push_message(MqQueue* q, const void* data, unsigned long long len,
                  unsigned long long prio) {
    if (q->curmsgs >= q->maxmsg) {
        return false;
    }
    if (len > q->msgsize) {
        return false;
    }
    MqMsg* m = (MqMsg*)wenkernel_kcalloc(1, sizeof(MqMsg));
    if (m == nullptr) {
        return false;
    }
    unsigned char* buf = (unsigned char*)wenkernel_kmalloc(len == 0 ? 1 : len);
    if (buf == nullptr) {
        wenkernel_kfree(m);
        return false;
    }
    memcpy(buf, data, len);
    m->next = nullptr;
    m->prio = prio;
    m->size = len;
    m->data = buf;
    if (q->head == nullptr || q->head->prio < prio) {
        m->next = q->head;
        q->head = m;
    } else {
        MqMsg* it = q->head;
        while (it->next != nullptr && it->next->prio >= prio) {
            it = it->next;
        }
        m->next = it->next;
        it->next = m;
    }
    q->curmsgs++;
    return true;
}

MqMsg* pop_message(MqQueue* q) {
    MqMsg* m = q->head;
    if (m != nullptr) {
        q->head = m->next;
        q->curmsgs--;
    }
    return m;
}

/* 队列由空变非空时投递一次登记的通知。 */
void maybe_notify(MqQueue* q, unsigned long long before) {
    if (before != 0 || q->curmsgs == 0) {
        return;
    }
    if (q->notify_sig <= 0 || q->notify_pid <= 0) {
        return;
    }
    const long long pid = q->notify_pid;
    const long long sig = q->notify_sig;
    /* 一次性通知：触发即注销（Linux 语义）。 */
    q->notify_pid = 0;
    q->notify_sig = 0;
    wenkernel::sched::wenkernel_signal_kill(pid, sig);
}

} // namespace

int mqueue_open(const char* name, long long oflag, const void* attr,
                long long attr_len, int* out_slot) {
    if (out_slot == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (!name_ok(name)) {
        return -WENKERNEL_EINVAL;
    }
    /* O_ACCMODE 只允许 0/1/2（O_RDONLY/O_WRONLY/O_RDWR），3 非法。 */
    const long long acc = oflag & kOAccMode;
    if (acc > 2) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    MqQueue* q = find_named(name);
    if (q != nullptr) {
        if ((oflag & (kOCreat | kOExcl)) == (kOCreat | kOExcl)) {
            return -WENKERNEL_EEXIST;
        }
        q->refs++;
        *out_slot = slot_of(q);
        return 0;
    }
    if ((oflag & kOCreat) == 0) {
        return -WENKERNEL_ENOENT;
    }
    unsigned long long maxmsg = kMqMaxMsgs;
    unsigned long long msgsize = kMqMaxMsgSize;
    if (attr != nullptr) {
        if (attr_len < kAttrSize) {
            return -WENKERNEL_EINVAL;
        }
        const unsigned long long want_max = get64(attr, 8);
        const unsigned long long want_size = get64(attr, 16);
        if (want_max == 0 || want_max > (unsigned long long)kMqMaxMsgs) {
            return -WENKERNEL_EINVAL;
        }
        if (want_size == 0 || want_size > (unsigned long long)kMqMaxMsgSize) {
            return -WENKERNEL_EINVAL;
        }
        maxmsg = want_max;
        msgsize = want_size;
    }
    for (int i = 0; i < kMqMaxQueues; i++) {
        if (g_queues[i].used) {
            continue;
        }
        MqQueue* nq = &g_queues[i];
        nq->used = true;
        nq->named = true;
        nq->removing = false;
        nq->refs = 1;
        copy_name(nq->name, name);
        nq->maxmsg = maxmsg;
        nq->msgsize = msgsize;
        nq->curmsgs = 0;
        nq->head = nullptr;
        nq->notify_pid = 0;
        nq->notify_sig = 0;
        *out_slot = i;
        return 0;
    }
    return -WENKERNEL_ENOSPC;
}

int mqueue_close(int slot) {
    IrqGuard guard;
    MqQueue* q = queue_of(slot);
    if (q == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (q->refs > 0) {
        q->refs--;
    }
    if (q->refs == 0 && (q->removing || !q->named)) {
        release_queue(q);
    }
    return 0;
}

int mqueue_unlink(const char* name) {
    if (!name_ok(name)) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    MqQueue* q = find_named(name);
    if (q == nullptr) {
        return -WENKERNEL_ENOENT;
    }
    q->named = false;
    q->removing = true;
    q->name[0] = 0;
    if (q->refs == 0) {
        release_queue(q);
    }
    return 0;
}

long long mqueue_send(int slot, const void* data, unsigned long long len,
                      unsigned long long prio) {
    if (data == nullptr && len != 0) {
        return -WENKERNEL_EFAULT;
    }
    if (prio > 32767) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    MqQueue* q = queue_of(slot);
    if (q == nullptr) {
        return -WENKERNEL_EBADF;
    }
    if (len > q->msgsize) {
        return -WENKERNEL_EMSGSIZE;
    }
    const unsigned long long before = q->curmsgs;
    if (!push_message(q, data, len, prio)) {
        return -WENKERNEL_EAGAIN;
    }
    maybe_notify(q, before);
    return 0;
}

long long mqueue_receive(int slot, void* out, unsigned long long cap,
                         unsigned long long* out_len,
                         unsigned long long* out_prio) {
    if (out_len == nullptr || out_prio == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    MqQueue* q = queue_of(slot);
    if (q == nullptr) {
        return -WENKERNEL_EBADF;
    }
    MqMsg* m = q->head;
    if (m == nullptr) {
        return -WENKERNEL_EAGAIN;
    }
    if (cap < m->size) {
        return -WENKERNEL_EMSGSIZE;
    }
    unsigned char* dst = (unsigned char*)out;
    for (unsigned long long i = 0; i < m->size; i++) {
        dst[i] = m->data[i];
    }
    *out_len = m->size;
    *out_prio = m->prio;
    pop_message(q);
    wenkernel_kfree(m->data);
    wenkernel_kfree(m);
    return 0;
}

int mqueue_getattr(int slot, void* out, long long out_len) {
    if (out == nullptr || out_len < kAttrSize) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    MqQueue* q = queue_of(slot);
    if (q == nullptr) {
        return -WENKERNEL_EBADF;
    }
    unsigned char* p = (unsigned char*)out;
    for (int i = 0; i < kAttrSize; i++) {
        p[i] = 0;
    }
    put64(out, 0, 0); /* mq_flags：非阻塞标志由 fd 的 O_NONBLOCK 表达 */
    put64(out, 8, q->maxmsg);
    put64(out, 16, q->msgsize);
    put64(out, 24, q->curmsgs);
    return 0;
}

int mqueue_setattr(int slot, const void* attr, long long attr_len) {
    if (attr == nullptr || attr_len < kAttrSize) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    MqQueue* q = queue_of(slot);
    if (q == nullptr) {
        return -WENKERNEL_EBADF;
    }
    /* 只允许改 mq_flags（O_NONBLOCK 位）；maxmsg/msgsize 不可变（Linux 同）。 */
    const unsigned long long flags = get64(attr, 0);
    (void)flags;
    return 0;
}

int mqueue_notify(int slot, long long notify, long long signo) {
    IrqGuard guard;
    MqQueue* q = queue_of(slot);
    if (q == nullptr) {
        return -WENKERNEL_EBADF;
    }
    if (notify == kSigevNone) {
        q->notify_pid = 0;
        q->notify_sig = 0;
        return 0;
    }
    if (notify == 0 /* SIGEV_SIGNAL */) {
        if (signo <= 0 || signo > 64) {
            return -WENKERNEL_EINVAL;
        }
        if (q->notify_sig != 0) {
            /* Linux：已有登记时返回 -EBUSY。 */
            return -WENKERNEL_EBUSY;
        }
        wenkernel::sched::Task* self = wenkernel::sched::current();
        if (self == nullptr) {
            return -WENKERNEL_EINVAL;
        }
        const wenkernel::sched::Task* leader =
            self->is_thread ? self->tg_leader : self;
        q->notify_pid = (long long)(leader != nullptr ? leader->pid : self->pid);
        q->notify_sig = signo;
        return 0;
    }
    return -WENKERNEL_EINVAL; /* SIGEV_THREAD 等需要用户态线程 */
}

#if WENKERNEL_SELFTEST
bool selftest() {
    int slot = -1;
    if (mqueue_open("/wenkernel-mq-selftest", kOCreat | 02 /* O_RDWR */, nullptr, 0,
                    &slot) != 0) {
        return false;
    }
    if (slot < 0) {
        return false;
    }
    /* 同名再次 open（不带 O_EXCL）应成功并复用同一队列。 */
    int again = -1;
    if (mqueue_open("/wenkernel-mq-selftest", 02, nullptr, 0, &again) != 0 ||
        again != slot) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    mqueue_close(again);
    /* O_EXCL 撞名必须失败。 */
    int dup = -1;
    if (mqueue_open("/wenkernel-mq-selftest", kOCreat | kOExcl | 02, nullptr, 0,
                    &dup) >= 0) {
        mqueue_close(dup);
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    const char low[] = "low";
    const char high[] = "high";
    if (mqueue_send(slot, low, 3, 1) != 0) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    if (mqueue_send(slot, high, 4, 9) != 0) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    /* 高优先级先出队。 */
    char buf[16];
    unsigned long long len = 0;
    unsigned long long prio = 0;
    if (mqueue_receive(slot, buf, sizeof(buf), &len, &prio) != 0 || prio != 9 ||
        len != 4) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    if (mqueue_receive(slot, buf, sizeof(buf), &len, &prio) != 0 || prio != 1 ||
        len != 3) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    /* 空队列必须返 -EAGAIN（Rust 侧据此阻塞重试）。 */
    if (mqueue_receive(slot, buf, sizeof(buf), &len, &prio) >= 0) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    /* 属性：maxmsg/msgsize 是默认值，curmsgs 归零。 */
    unsigned char attr[kAttrSize];
    if (mqueue_getattr(slot, attr, kAttrSize) != 0 ||
        get64(attr, 8) != (unsigned long long)kMqMaxMsgs ||
        get64(attr, 16) != (unsigned long long)kMqMaxMsgSize ||
        get64(attr, 24) != 0) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    /* 超长消息被拒。 */
    if (mqueue_send(slot, buf, (unsigned long long)kMqMaxMsgSize + 1, 0) >= 0) {
        mqueue_close(slot);
        mqueue_unlink("/wenkernel-mq-selftest");
        return false;
    }
    if (mqueue_unlink("/wenkernel-mq-selftest") != 0) {
        mqueue_close(slot);
        return false;
    }
    /* unlink 后名字消失。 */
    if (mqueue_open("/wenkernel-mq-selftest", 02, nullptr, 0, &again) >= 0) {
        mqueue_close(again);
        mqueue_close(slot);
        return false;
    }
    mqueue_close(slot);
    return true;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::ipc

#if WENKERNEL_SELFTEST
extern "C" bool wenkernel_mqueue_selftest(void) { return wenkernel::ipc::selftest(); }
#endif /* WENKERNEL_SELFTEST */


