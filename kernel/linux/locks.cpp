/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Linux 锁原语实现（M29 阶段 B，ABI 基线 = 上游主线 7.x）：mutex /
 * spinlock(qspinlock) / rwsem / semaphore / rwlock / completion。
 *
 * 设计要点：
 *  - 模块内联出来的锁结构布局与上游 7.x 一致（见 include/linux_abi/
 *    linux_abi.h）。7.x 把 mutex/rwsem/semaphore 的 `wait_list` 换成了
 *    `first_waiter` 指针，结构里不再有内嵌等待队列的空间，因此这三个
 *    原语改为「按锁地址索引的旁路槽表」：争用时登记一个
 *    sched::WaitQueue，队列空了就归还（见下面的 LockSlot）。
 *    completion 的 swait 链表仍是内嵌 list_head，继续直接复用。
 *  - 公平性：只要等待队列非空，快速路径就不抢锁，一律排队；这样"唤醒
 *    一个 waiter"不会被快速路径截胡，杜绝丢唤醒。
 *  - 睡眠协议：条件检查与入队/阻塞必须在同一个关中断临界区里完成；
 *    从 wait_queue_sleep_locked 返回时 schedule() 已开中断，因此每轮
 *    重新 cli。退出时按入口保存的 IF 恢复。
 *  - 自旋锁在单 CPU 上禁止「持有自旋锁睡眠」是调用方责任（Linux 同样
 *    如此）。这里额外做 IF 保护：所有 spin_lock* 变体在释放时把 IF 恢复到
 *    入口值，spin_unlock_irqrestore 按传入 flags 恢复。
 */

#include "kernel/linux/linux_internal.h"

/* 让文件作用域的函数也能写 sched::task_sleep_ticks(...) */
namespace sched = wenkernel::sched;

namespace wenkernel::linuxabi {
namespace {

constexpr int kEINVAL = -22;
constexpr int kEINTR = -4;
constexpr int kERESTARTSYS = -512;

inline long atomic_get(void* p) {
    return __atomic_load_n(static_cast<long*>(p), __ATOMIC_RELAXED);
}

inline void atomic_set(void* p, long v) {
    __atomic_store_n(static_cast<long*>(p), v, __ATOMIC_RELEASE);
}

/* ---------------- 旁路等待队列槽表 ----------------
 * 所有 slot_* 与 find/get 调用都必须在 IF=0 的临界区里完成：这样
 * 「条件检查 → 登记槽 → 入队阻塞」与「解锁 → 唤醒」之间不会出现丢唤醒。
 */
struct LockSlot {
    void* key;          /* 锁对象的地址；nullptr = 槽空闲 */
    sched::WaitQueue q; /* head/tail，空 = 两个 nullptr */
};

constexpr int kSlotCount = 128; /* 2 的幂，用掩码取模 */
static_assert((kSlotCount & (kSlotCount - 1)) == 0, "kSlotCount 必须是 2 的幂");

LockSlot g_slots[kSlotCount];

inline unsigned slot_index(void* key) {
    return static_cast<unsigned>((reinterpret_cast<unsigned long>(key) >> 4) &
                                 (kSlotCount - 1));
}

/* 只查不建：快速路径与唤醒路径用。 */
LockSlot* find_slot(void* key) {
    if (key == nullptr) {
        return nullptr;
    }
    const unsigned base = slot_index(key);
    for (int i = 0; i < kSlotCount; ++i) {
        LockSlot& s =
            g_slots[(base + static_cast<unsigned>(i)) & (kSlotCount - 1)];
        if (s.key == key) {
            return &s;
        }
        if (s.key == nullptr) {
            return nullptr; /* 开放寻址：遇到空槽说明没有 */
        }
    }
    return nullptr;
}

/* 查不到就登记一个；表满返回 nullptr（调用方退化为让出 CPU）。 */
LockSlot* get_slot(void* key) {
    if (key == nullptr) {
        return nullptr;
    }
    if (LockSlot* s = find_slot(key)) {
        return s;
    }
    const unsigned base = slot_index(key);
    for (int i = 0; i < kSlotCount; ++i) {
        LockSlot& s =
            g_slots[(base + static_cast<unsigned>(i)) & (kSlotCount - 1)];
        if (s.key == nullptr) {
            s.key = key;
            s.q.head = nullptr;
            s.q.tail = nullptr;
            return &s;
        }
    }
    return nullptr;
}

inline bool has_waiters(void* key) {
    LockSlot* s = find_slot(key);
    return s != nullptr && s->q.head != nullptr;
}

/* 队空即归还槽位，避免槽被长期占用。 */
inline void release_slot_if_idle(LockSlot* s) {
    if (s != nullptr && s->q.head == nullptr) {
        s->key = nullptr;
    }
}

inline void slot_wake_one(void* key) {
    LockSlot* s = find_slot(key);
    if (s == nullptr) {
        return;
    }
    wake_one(&s->q);
    release_slot_if_idle(s);
}

inline void slot_wake_all(void* key) {
    LockSlot* s = find_slot(key);
    if (s == nullptr) {
        return;
    }
    (void)wake_all(&s->q);
    release_slot_if_idle(s);
}

/* 入队后阻塞；表满/不可睡眠时返回 false（调用方让出一次 CPU 再来）。 */
inline bool slot_sleep_locked(void* key) {
    LockSlot* s = get_slot(key);
    return s != nullptr && sleep_locked(&s->q);
}

/* ---------------- mutex ---------------- */

/* 布局对齐上游 7.x struct mutex（24B）：owner@0, wait_lock@8, osq@12,
 * first_waiter@16。字段宽度必须逐一对应，否则模块的结构体偏移全错。 */
struct Mutex {
    long owner;
    unsigned int wait_lock_raw;
    unsigned int osq_raw;
    void* first_waiter;
};

void mutex_setup(struct Mutex* m) {
    if (m == nullptr) {
        return;
    }
    m->owner = 0;
    m->first_waiter = nullptr;
}

/* 返回 0 表示已持有；返回 -EINTR 只可能在 interruptible 变体里出现。 */
int mutex_lock_impl(struct Mutex* m, bool interruptible) {
    if (m == nullptr) {
        return kEINVAL;
    }
    const unsigned long saved = irq_save();
    const long me = static_cast<long>(current_id());
    for (;;) {
        const long owner = atomic_get(&m->owner);
        if (owner == 0 && !has_waiters(m)) {
            atomic_set(&m->owner, me);
            irq_restore(saved);
            return 0;
        }
        if (owner == me) {
            /* 同一任务重复加锁：Linux 会自死锁，这里直接报错返回，避免挂死。 */
            printk("linux mutex: recursive lock attempt by pid %ld "
                   "(module would deadlock)\n", me);
            irq_restore(saved);
            return 0;
        }
        if (interruptible && signal_pending()) {
            irq_restore(saved);
            return kEINTR;
        }
        /* 入队并在同一个 IF=0 临界区里阻塞；返回时 IF 已被 schedule 打开。 */
        if (!slot_sleep_locked(m)) {
            /* 当前上下文不能睡眠（idle / 不可中断）或槽表满：让出一次 CPU。 */
            irq_enable();
            sched::task_sleep_ticks(1);
            irq_disable();
        }
    }
}

void mutex_unlock_impl(struct Mutex* m) {
    if (m == nullptr) {
        return;
    }
    const unsigned long saved = irq_save();
    if (atomic_get(&m->owner) == 0) {
        printk("linux mutex: unlock of unlocked mutex (ignored)\n");
        irq_restore(saved);
        return;
    }
    atomic_set(&m->owner, 0);
    slot_wake_one(m);
    irq_restore(saved);
}

bool mutex_trylock_impl(struct Mutex* m) {
    if (m == nullptr) {
        return false;
    }
    const unsigned long saved = irq_save();
    bool ok = false;
    if (atomic_get(&m->owner) == 0 && !has_waiters(m)) {
        atomic_set(&m->owner, static_cast<long>(current_id()));
        ok = true;
    }
    irq_restore(saved);
    return ok;
}

/* ---------------- spinlock / qspinlock ---------------- */

/*
 * qspinlock 的 val 在单 CPU 上只会有 0 / _Q_LOCKED_VAL 两个值；
 * 我们更保守：cli 之后把 val 置 1，释放时清 0。模块若自己 spin 等待
 * val 变 0（不应该），看到的语义与 Linux 自旋一致。
 */
constexpr unsigned int kQLockedVal = 1u;

inline unsigned int* spin_val(void* lock) {
    return static_cast<unsigned int*>(lock);
}

/* _raw_spin_lock 系：签名与 Linux 6.8 的 out-of-line 版本一致。 */

} // namespace
} // namespace wenkernel::linuxabi

/* ------------------------------------------------------------------ */
/* mutex                                                              */
/* ------------------------------------------------------------------ */

extern "C" void mutex_init(struct mutex* m) {
    wenkernel::linuxabi::mutex_setup(
        reinterpret_cast<wenkernel::linuxabi::Mutex*>(m));
}

extern "C" void __mutex_init(struct mutex* m, const char* name, void* key) {
    (void)name;
    (void)key;
    mutex_init(m);
}

extern "C" void mutex_lock(struct mutex* m) {
    (void)wenkernel::linuxabi::mutex_lock_impl(
        reinterpret_cast<wenkernel::linuxabi::Mutex*>(m), false);
}

extern "C" void mutex_lock_nested(struct mutex* m, unsigned int subclass) {
    (void)subclass;
    mutex_lock(m);
}

extern "C" void mutex_lock_io(struct mutex* m) { mutex_lock(m); }

extern "C" void mutex_lock_io_nested(struct mutex* m, unsigned int subclass) {
    (void)subclass;
    mutex_lock(m);
}

extern "C" int mutex_lock_interruptible(struct mutex* m) {
    return wenkernel::linuxabi::mutex_lock_impl(
        reinterpret_cast<wenkernel::linuxabi::Mutex*>(m), true);
}

extern "C" int mutex_lock_interruptible_nested(struct mutex* m,
                                               unsigned int subclass) {
    (void)subclass;
    return mutex_lock_interruptible(m);
}

extern "C" int mutex_lock_killable(struct mutex* m) {
    return mutex_lock_interruptible(m);
}

extern "C" int mutex_lock_killable_nested(struct mutex* m,
                                          unsigned int subclass) {
    (void)subclass;
    return mutex_lock_interruptible(m);
}

extern "C" void mutex_unlock(struct mutex* m) {
    wenkernel::linuxabi::mutex_unlock_impl(
        reinterpret_cast<wenkernel::linuxabi::Mutex*>(m));
}

extern "C" int mutex_trylock(struct mutex* m) {
    return wenkernel::linuxabi::mutex_trylock_impl(
               reinterpret_cast<wenkernel::linuxabi::Mutex*>(m))
               ? 1
               : 0;
}

extern "C" int mutex_is_locked(struct mutex* m) {
    if (m == nullptr) {
        return 0;
    }
    struct wenkernel::linuxabi::Mutex* impl =
        reinterpret_cast<wenkernel::linuxabi::Mutex*>(m);
    return __atomic_load_n(&impl->owner, __ATOMIC_RELAXED) != 0 ? 1 : 0;
}

extern "C" void mutex_destroy(struct mutex* m) { (void)m; }

/* ------------------------------------------------------------------ */
/* spinlock                                                           */
/* ------------------------------------------------------------------ */

extern "C" void __raw_spin_lock_init(void* lock, const char* name, void* key) {
    (void)name;
    (void)key;
    if (lock != nullptr) {
        *wenkernel::linuxabi::spin_val(lock) = 0u;
    }
}

/* 用全局深度计数保存入口 IF（单 CPU；持有自旋锁睡眠属调用方违约）。
 * 记录每个 cpu 上的 cli 之前 IF：只用于 lock/unlock 配对，不跨函数保存；
 * spin_lock_bh 等变体在单 CPU 上等价于 cli。 */
namespace {
unsigned long g_spin_saved;
unsigned int g_spin_depth;
} // namespace

extern "C" void _raw_spin_lock(void* lock) {
    if (g_spin_depth == 0) {
        g_spin_saved = wenkernel::linuxabi::irq_save();
    } else {
        wenkernel::linuxabi::irq_disable();
    }
    ++g_spin_depth;
    __atomic_store_n(wenkernel::linuxabi::spin_val(lock),
                     wenkernel::linuxabi::kQLockedVal, __ATOMIC_ACQUIRE);
}

extern "C" void _raw_spin_lock_irq(void* lock) {
    _raw_spin_lock(lock);
}

extern "C" unsigned long _raw_spin_lock_irqsave(void* lock) {
    unsigned long flags = 0;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags)::"memory");
    _raw_spin_lock(lock);
    return flags;
}

extern "C" void _raw_spin_lock_bh(void* lock) { _raw_spin_lock(lock); }

extern "C" int _raw_spin_trylock(void* lock) {
    if (__atomic_load_n(wenkernel::linuxabi::spin_val(lock),
                        __ATOMIC_RELAXED) != 0u) {
        return 0;
    }
    _raw_spin_lock(lock);
    return 1;
}

extern "C" void _raw_spin_unlock(void* lock) {
    __atomic_store_n(wenkernel::linuxabi::spin_val(lock), 0u,
                     __ATOMIC_RELEASE);
    if (g_spin_depth > 0) {
        --g_spin_depth;
    }
    if (g_spin_depth == 0) {
        wenkernel::linuxabi::irq_restore(g_spin_saved);
    } else {
        wenkernel::linuxabi::irq_disable();
    }
}

extern "C" void _raw_spin_unlock_irq(void* lock) {
    _raw_spin_unlock(lock);
    wenkernel::linuxabi::irq_enable();
}

extern "C" void _raw_spin_unlock_irqrestore(void* lock, unsigned long flags) {
    __atomic_store_n(wenkernel::linuxabi::spin_val(lock), 0u,
                     __ATOMIC_RELEASE);
    if (g_spin_depth > 0) {
        --g_spin_depth;
    }
    g_spin_saved = flags;
    wenkernel::linuxabi::irq_restore(flags);
}

extern "C" void _raw_spin_unlock_bh(void* lock) { _raw_spin_unlock(lock); }

extern "C" void native_queued_spin_lock_slowpath(void* lock, unsigned int val) {
    (void)val;
    /* 单 CPU：直接自旋到释放（正常情况下不会走到这里）。 */
    for (unsigned spin = 0; spin < 1000000u; ++spin) {
        if (__atomic_load_n(wenkernel::linuxabi::spin_val(lock),
                            __ATOMIC_RELAXED) == 0u) {
            return;
        }
        __asm__ volatile("pause" ::: "memory");
    }
}

extern "C" void queued_spin_lock_slowpath(void* lock, unsigned int val) {
    native_queued_spin_lock_slowpath(lock, val);
}

/* ---------------- rwlock（读多写少的粗粒度锁） ---------------- */

namespace {
constexpr long kRwWriteLocked = -1;
long g_rw_read_depth;
}

extern "C" void __rwlock_init(void* lock, const char* name, void* key) {
    (void)name;
    (void)key;
    if (lock != nullptr) {
        *static_cast<long*>(lock) = 0;
    }
}

extern "C" void _raw_read_lock(void* lock) {
    long* state = static_cast<long*>(lock);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    while (__atomic_load_n(state, __ATOMIC_ACQUIRE) < 0) {
        wenkernel::linuxabi::irq_enable();
        sched::task_sleep_ticks(1);
        wenkernel::linuxabi::irq_disable();
    }
    __atomic_add_fetch(state, 1, __ATOMIC_ACQ_REL);
    __atomic_add_fetch(&g_rw_read_depth, 1, __ATOMIC_RELAXED);
    wenkernel::linuxabi::irq_restore(saved);
}

extern "C" void _raw_read_unlock(void* lock) {
    long* state = static_cast<long*>(lock);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    __atomic_sub_fetch(state, 1, __ATOMIC_ACQ_REL);
    if (g_rw_read_depth > 0) {
        __atomic_sub_fetch(&g_rw_read_depth, 1, __ATOMIC_RELAXED);
    }
    wenkernel::linuxabi::irq_restore(saved);
}

extern "C" void _raw_write_lock(void* lock) {
    long* state = static_cast<long*>(lock);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    for (;;) {
        long expected = 0;
        if (__atomic_compare_exchange_n(state, &expected, kRwWriteLocked,
                                        false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED)) {
            break;
        }
        wenkernel::linuxabi::irq_enable();
        sched::task_sleep_ticks(1);
        wenkernel::linuxabi::irq_disable();
    }
    wenkernel::linuxabi::irq_restore(saved);
}

extern "C" void _raw_write_unlock(void* lock) {
    long* state = static_cast<long*>(lock);
    __atomic_store_n(state, 0, __ATOMIC_RELEASE);
}

extern "C" unsigned long _raw_read_lock_irqsave(void* lock) {
    unsigned long flags = 0;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags)::"memory");
    _raw_read_lock(lock);
    return flags;
}

extern "C" void _raw_read_unlock_irqrestore(void* lock, unsigned long flags) {
    _raw_read_unlock(lock);
    wenkernel::linuxabi::irq_restore(flags);
}

extern "C" unsigned long _raw_write_lock_irqsave(void* lock) {
    unsigned long flags = 0;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags)::"memory");
    _raw_write_lock(lock);
    return flags;
}

extern "C" void _raw_write_unlock_irqrestore(void* lock, unsigned long flags) {
    _raw_write_unlock(lock);
    wenkernel::linuxabi::irq_restore(flags);
}

/* ------------------------------------------------------------------ */
/* semaphore                                                          */
/* ------------------------------------------------------------------ */

namespace {

/* 上游 7.x struct semaphore（16B）：lock@0, count@4, first_waiter@8。 */
struct SemImpl {
    unsigned int lock_raw;
    unsigned int count;
    void* first_waiter;
};

void sem_setup(struct semaphore* sem, unsigned int value) {
    if (sem == nullptr) {
        return;
    }
    struct SemImpl* impl = reinterpret_cast<struct SemImpl*>(sem);
    impl->count = value;
    impl->first_waiter = nullptr;
}

int sem_down_impl(struct semaphore* sem, bool interruptible) {
    if (sem == nullptr) {
        return wenkernel::linuxabi::kEINVAL;
    }
    struct SemImpl* impl = reinterpret_cast<struct SemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    for (;;) {
        if (impl->count > 0 && !wenkernel::linuxabi::has_waiters(sem)) {
            --impl->count;
            wenkernel::linuxabi::irq_restore(saved);
            return 0;
        }
        if (interruptible && wenkernel::linuxabi::signal_pending()) {
            wenkernel::linuxabi::irq_restore(saved);
            return wenkernel::linuxabi::kEINTR;
        }
        if (!wenkernel::linuxabi::slot_sleep_locked(sem)) {
            wenkernel::linuxabi::irq_enable();
            sched::task_sleep_ticks(1);
            wenkernel::linuxabi::irq_disable();
        }
    }
}

void sem_up_impl(struct semaphore* sem) {
    if (sem == nullptr) {
        return;
    }
    struct SemImpl* impl = reinterpret_cast<struct SemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    ++impl->count;
    wenkernel::linuxabi::slot_wake_one(sem);
    wenkernel::linuxabi::irq_restore(saved);
}

} // namespace

extern "C" void sema_init(struct semaphore* sem, int val) {
    sem_setup(sem, val < 0 ? 0u : static_cast<unsigned int>(val));
}

extern "C" void __sema_init(struct semaphore* sem, int val) {
    sema_init(sem, val);
}

extern "C" void down(struct semaphore* sem) { (void)sem_down_impl(sem, false); }

extern "C" int down_interruptible(struct semaphore* sem) {
    return sem_down_impl(sem, true);
}

extern "C" int down_killable(struct semaphore* sem) {
    return sem_down_impl(sem, true);
}

extern "C" int down_timeout(struct semaphore* sem, long jiffies) {
    if (sem == nullptr) {
        return wenkernel::linuxabi::kEINVAL;
    }
    unsigned long long ticks =
        jiffies <= 0 ? 0 : static_cast<unsigned long long>(jiffies);
    while (ticks-- > 0) {
        if (down_trylock(sem) == 0) {
            return 0;
        }
        sched::task_sleep_ticks(1);
    }
    return -110; /* -ETIME */
}

extern "C" int down_trylock(struct semaphore* sem) {
    if (sem == nullptr) {
        return 1;
    }
    struct SemImpl* impl = reinterpret_cast<struct SemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    int rc = 1;
    if (impl->count > 0 && !wenkernel::linuxabi::has_waiters(sem)) {
        --impl->count;
        rc = 0;
    }
    wenkernel::linuxabi::irq_restore(saved);
    return rc;
}

extern "C" void up(struct semaphore* sem) { sem_up_impl(sem); }

/* ------------------------------------------------------------------ */
/* rwsem                                                              */
/* ------------------------------------------------------------------ */

/*
 * count 编码：0 = 空闲，>0 = 读者数，-1 = 写者持有；
 * owner > 0 表示有写者正在等待或持有（用于写者优先、阻止新读者插队）。
 */
namespace {

/* 上游 7.x struct rw_semaphore（32B）：count@0, owner@8, osq@16,
 * wait_lock@20, first_waiter@24。 */
struct RwsemImpl {
    long count;
    long owner;
    unsigned int osq_raw;
    unsigned int wait_lock_raw;
    void* first_waiter;
};

void rwsem_setup(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    impl->count = 0;
    impl->owner = 0;
    impl->first_waiter = nullptr;
}

void rwsem_down_read(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    for (;;) {
        if (impl->owner == 0 && impl->count >= 0) {
            ++impl->count;
            wenkernel::linuxabi::irq_restore(saved);
            return;
        }
        if (!wenkernel::linuxabi::slot_sleep_locked(sem)) {
            wenkernel::linuxabi::irq_enable();
            sched::task_sleep_ticks(1);
            wenkernel::linuxabi::irq_disable();
        }
    }
}

void rwsem_down_write(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    ++impl->owner;
    for (;;) {
        if (impl->count == 0) {
            impl->count = -1;
            wenkernel::linuxabi::irq_restore(saved);
            return;
        }
        if (!wenkernel::linuxabi::slot_sleep_locked(sem)) {
            wenkernel::linuxabi::irq_enable();
            sched::task_sleep_ticks(1);
            wenkernel::linuxabi::irq_disable();
        }
    }
}

void rwsem_up_write(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    if (impl->count == -1) {
        impl->count = 0;
    }
    if (impl->owner > 0) {
        --impl->owner;
    }
    wenkernel::linuxabi::slot_wake_all(sem);
    wenkernel::linuxabi::irq_restore(saved);
}

void rwsem_up_read(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    if (impl->count > 0) {
        --impl->count;
    }
    if (impl->count == 0 && impl->owner > 0) {
        wenkernel::linuxabi::slot_wake_all(sem);
    }
    wenkernel::linuxabi::irq_restore(saved);
}

} // namespace

extern "C" void __init_rwsem(struct rw_semaphore* sem, const char* name,
                             void* key) {
    (void)name;
    (void)key;
    rwsem_setup(sem);
}

extern "C" void down_read(struct rw_semaphore* sem) { rwsem_down_read(sem); }
extern "C" void down_write(struct rw_semaphore* sem) { rwsem_down_write(sem); }
extern "C" void up_read(struct rw_semaphore* sem) { rwsem_up_read(sem); }
extern "C" void up_write(struct rw_semaphore* sem) { rwsem_up_write(sem); }
extern "C" void __down_read(struct rw_semaphore* sem) { rwsem_down_read(sem); }
extern "C" void __down_write(struct rw_semaphore* sem) { rwsem_down_write(sem); }
extern "C" int __down_read_trylock(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return 0;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    int ok = 0;
    if (impl->owner == 0 && impl->count >= 0) {
        ++impl->count;
        ok = 1;
    }
    wenkernel::linuxabi::irq_restore(saved);
    return ok;
}
extern "C" int __down_write_trylock(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return 0;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    int ok = 0;
    if (impl->count == 0) {
        impl->count = -1;
        ++impl->owner;
        ok = 1;
    }
    wenkernel::linuxabi::irq_restore(saved);
    return ok;
}
extern "C" void downgrade_write(struct rw_semaphore* sem) {
    if (sem == nullptr) {
        return;
    }
    struct RwsemImpl* impl = reinterpret_cast<struct RwsemImpl*>(sem);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    impl->count = 1;
    if (impl->owner > 0) {
        --impl->owner;
    }
    wenkernel::linuxabi::slot_wake_all(sem);
    wenkernel::linuxabi::irq_restore(saved);
}

/* ------------------------------------------------------------------ */
/* completion                                                         */
/* ------------------------------------------------------------------ */

/*
 * struct completion 6.8 布局：{ unsigned int done; struct swait_queue_head wait; }
 * swait_queue_head = { raw_spinlock_t lock; struct list_head task_list; }
 * 因此 done 在偏移 0，等待链表在偏移 16。
 */
namespace {

struct CompletionImpl {
    unsigned int done;
    unsigned int pad0;
    unsigned int lock_raw;
    unsigned int pad1;
    list_head task_list;
};

inline struct CompletionImpl* impl_of(struct completion* x) {
    return reinterpret_cast<struct CompletionImpl*>(x);
}

void complete_impl(struct completion* x, bool all) {
    if (x == nullptr) {
        return;
    }
    struct CompletionImpl* impl = impl_of(x);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    ++impl->done;
    if (all) {
        wenkernel::linuxabi::wake_all(&impl->task_list);
    } else {
        wenkernel::linuxabi::wake_one(&impl->task_list);
    }
    wenkernel::linuxabi::irq_restore(saved);
}

bool completion_consume(struct completion* x) {
    struct CompletionImpl* impl = impl_of(x);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    bool got = impl->done != 0;
    if (got) {
        --impl->done;
    }
    wenkernel::linuxabi::irq_restore(saved);
    return got;
}

void wait_impl(struct completion* x) {
    if (x == nullptr) {
        return;
    }
    struct CompletionImpl* impl = impl_of(x);
    wenkernel::linuxabi::normalize_wait_list(&impl->task_list);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    for (;;) {
        if (impl->done != 0) {
            --impl->done;
            wenkernel::linuxabi::irq_restore(saved);
            return;
        }
        if (!wenkernel::linuxabi::sleep_locked(&impl->task_list)) {
            wenkernel::linuxabi::irq_enable();
            sched::task_sleep_ticks(1);
            wenkernel::linuxabi::irq_disable();
        }
    }
}

/* 返回剩余 jiffies；0 表示超时。 */
long wait_timeout_impl(struct completion* x, long timeout) {
    if (x == nullptr) {
        return 0;
    }
    if (timeout == 0) {
        return completion_consume(x) ? 1 : 0;
    }
    if (timeout < 0) {
        wait_impl(x);
        return 1;
    }
    long remaining = timeout;
    for (;;) {
        if (completion_consume(x)) {
            return remaining;
        }
        if (remaining <= 0) {
            return 0;
        }
        sched::task_sleep_ticks(1);
        --remaining;
    }
}

} // namespace

extern "C" void __init_completion(struct completion* x) {
    if (x == nullptr) {
        return;
    }
    struct CompletionImpl* impl = impl_of(x);
    impl->done = 0;
    impl->task_list.next = nullptr;
    impl->task_list.prev = nullptr;
}

extern "C" void init_completion(struct completion* x) { __init_completion(x); }

extern "C" void reinit_completion(struct completion* x) {
    if (x == nullptr) {
        return;
    }
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    impl_of(x)->done = 0;
    wenkernel::linuxabi::irq_restore(saved);
}

extern "C" void complete(struct completion* x) { complete_impl(x, false); }
extern "C" void complete_all(struct completion* x) { complete_impl(x, true); }

extern "C" void wait_for_completion(struct completion* x) { wait_impl(x); }

extern "C" long wait_for_completion_timeout(struct completion* x,
                                            unsigned long timeout) {
    return wait_timeout_impl(x, static_cast<long>(timeout));
}

extern "C" long wait_for_completion_io_timeout(struct completion* x,
                                               unsigned long timeout) {
    return wait_timeout_impl(x, static_cast<long>(timeout));
}

extern "C" void wait_for_completion_io(struct completion* x) { wait_impl(x); }

extern "C" int wait_for_completion_interruptible(struct completion* x) {
    if (x == nullptr) {
        return wenkernel::linuxabi::kEINVAL;
    }
    struct CompletionImpl* impl = impl_of(x);
    wenkernel::linuxabi::normalize_wait_list(&impl->task_list);
    const unsigned long saved = wenkernel::linuxabi::irq_save();
    for (;;) {
        if (impl->done != 0) {
            --impl->done;
            wenkernel::linuxabi::irq_restore(saved);
            return 0;
        }
        if (wenkernel::linuxabi::signal_pending()) {
            wenkernel::linuxabi::irq_restore(saved);
            return wenkernel::linuxabi::kEINTR;
        }
        if (!wenkernel::linuxabi::sleep_locked(&impl->task_list)) {
            wenkernel::linuxabi::irq_enable();
            sched::task_sleep_ticks(1);
            wenkernel::linuxabi::irq_disable();
        }
    }
}

extern "C" long wait_for_completion_interruptible_timeout(struct completion* x,
                                                          unsigned long timeout) {
    if (x == nullptr) {
        return 0;
    }
    long remaining = static_cast<long>(timeout);
    for (;;) {
        if (completion_consume(x)) {
            return remaining > 0 ? remaining : 1;
        }
        if (wenkernel::linuxabi::signal_pending()) {
            return wenkernel::linuxabi::kERESTARTSYS;
        }
        if (remaining <= 0) {
            return 0;
        }
        sched::task_sleep_ticks(1);
        --remaining;
    }
}

extern "C" int wait_for_completion_killable(struct completion* x) {
    return wait_for_completion_interruptible(x);
}

extern "C" int try_wait_for_completion(struct completion* x) {
    if (x == nullptr) {
        return 0;
    }
    return completion_consume(x) ? 1 : 0;
}

extern "C" bool completion_done(struct completion* x) {
    if (x == nullptr) {
        return false;
    }
    return __atomic_load_n(&impl_of(x)->done, __ATOMIC_RELAXED) != 0;
}
