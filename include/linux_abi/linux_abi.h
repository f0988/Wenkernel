/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_INCLUDE_LINUX_ABI_LINUX_ABI_H
#define WENKERNEL_INCLUDE_LINUX_ABI_LINUX_ABI_H



#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* 基础类型                                                           */
/* ------------------------------------------------------------------ */

#ifndef container_of
#define container_of(ptr, type, member)                                        \
    ((type*)((char*)(ptr) - offsetof(type, member)))
#endif

typedef struct {
    int counter;
} atomic_t;

typedef struct {
    long counter;
} atomic_long_t;

typedef struct {
    int counter;
} atomic64_t;

typedef unsigned int gfp_t;
typedef unsigned int fmode_t;
typedef long long loff_t;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned short u16;
typedef unsigned char u8;

#define GFP_KERNEL 0x00000cc0u
#define GFP_ATOMIC 0x00080000u
#define __GFP_ZERO 0x00000100u

/* ------------------------------------------------------------------ */
/* 链表                                                               */
/* ------------------------------------------------------------------ */

struct list_head {
    struct list_head* next;
    struct list_head* prev;
};

struct hlist_node {
    struct hlist_node* next;
    struct hlist_node** pprev;
};

struct hlist_head {
    struct hlist_node* first;
};

#define LIST_HEAD_INIT(name) { &(name), &(name) }

/* ------------------------------------------------------------------ */
/* 自旋锁（qspinlock）                                                */
/* ------------------------------------------------------------------ */

typedef struct raw_spinlock {
    atomic_t raw_lock;
} raw_spinlock_t;

typedef struct spinlock {
    union {
        struct raw_spinlock rlock;
    };
} spinlock_t;

#define __SPIN_LOCK_UNLOCKED(lockname) \
    (spinlock_t) { { { { 0 } } } }

#define DEFINE_SPINLOCK(x) spinlock_t x = __SPIN_LOCK_UNLOCKED(x)

typedef struct rwlock {
    atomic_long_t cnts;
} rwlock_t;

#define __RW_LOCK_UNLOCKED(lockname) (rwlock_t) { { 0 } }
#define DEFINE_RWLOCK(x) rwlock_t x = __RW_LOCK_UNLOCKED(x)

/* ------------------------------------------------------------------ */
/* mutex                                                              */
/* ------------------------------------------------------------------ */

struct optimistic_spin_queue {
    atomic_t tail;
};

/* 7.x（non-RT、无 debug）：owner@0 / wait_lock@8 / osq@12 / first_waiter@16
 * → 24 字节（6.8 是 list_head wait_list，32 字节）。 */
struct mutex {
    atomic_long_t owner;
    raw_spinlock_t wait_lock;
    struct optimistic_spin_queue osq;
    void* first_waiter; /* struct mutex_waiter*，本内核只用作不透明标记 */
};

struct ww_mutex {
    struct mutex base;
    void* ctx;
};

#define __MUTEX_INITIALIZER(lockname)                                \
    {                                                                \
        .owner = { 0 }, .wait_lock = { { 0 } }, .osq = { { 0 } },    \
        .first_waiter = 0                                            \
    }

#define DEFINE_MUTEX(mutexname) \
    struct mutex mutexname = __MUTEX_INITIALIZER(mutexname)

/* ------------------------------------------------------------------ */
/* rw_semaphore / semaphore                                           */
/* ------------------------------------------------------------------ */

/* 7.x：count@0 / owner@8 / osq@16 / wait_lock@20 / first_waiter@24
 * → 32 字节（6.8 是 40：wait_list 占 16）。 */
struct rw_semaphore {
    atomic_long_t count;
    atomic_long_t owner;
    struct optimistic_spin_queue osq;
    raw_spinlock_t wait_lock;
    void* first_waiter; /* struct rwsem_waiter* */
};

#define __RWSEM_INITIALIZER(name)                                    \
    {                                                                \
        .count = { 0 }, .owner = { 0 }, .osq = { { 0 } },            \
        .wait_lock = { { 0 } }, .first_waiter = 0                    \
    }

#define DECLARE_RWSEM(name) struct rw_semaphore name = __RWSEM_INITIALIZER(name)

/* 7.x：lock@0 / count@4 / first_waiter@8 → 16 字节（6.8 是 24）。 */
struct semaphore {
    raw_spinlock_t lock;
    unsigned int count;
    void* first_waiter; /* struct semaphore_waiter* */
};

#define __SEMAPHORE_INITIALIZER(name, n)                             \
    {                                                                \
        .lock = { { 0 } }, .count = (n), .first_waiter = 0           \
    }

#define DEFINE_SEMAPHORE(name) \
    struct semaphore name = __SEMAPHORE_INITIALIZER(name, 1)
#define DECLARE_SEMAPHORE(name) \
    struct semaphore name = __SEMAPHORE_INITIALIZER(name, 1)

/* ------------------------------------------------------------------ */
/* completion / swait                                                 */
/* ------------------------------------------------------------------ */

struct swait_queue_head {
    raw_spinlock_t lock;
    struct list_head task_list;
};

struct completion {
    unsigned int done;
    struct swait_queue_head wait;
};

#define COMPLETION_INITIALIZER(work) \
    { 0, { { 0 }, LIST_HEAD_INIT((work).wait.task_list) } }

#define DECLARE_COMPLETION(work) \
    struct completion work = COMPLETION_INITIALIZER(work)

/* ------------------------------------------------------------------ */
/* 内核参数 module_param                                              */
/* ------------------------------------------------------------------ */

struct kernel_param;

/* 7.x：flags 取代了 6.8 的 version，并且删掉了 arr_set/arr_get
 * （数组由 param_array_ops.set 内部逐个元素调用 arr->ops->set）。 */
enum { KERNEL_PARAM_OPS_FL_NOARG = (1u << 0) };

struct kernel_param_ops {
    unsigned int flags;
    int (*set)(const char* val, const struct kernel_param* kp);
    int (*get)(char* buffer, const struct kernel_param* kp);
    void (*free)(void* arg);
};

struct kparam_string {
    unsigned int maxlen;
    char* string;
};

struct kparam_array {
    unsigned int max; /* 元素个数上限 */
    unsigned int elemsize;
    unsigned int* num;
    const struct kernel_param_ops* ops;
    void* elem;
};

/* 注意 arg 是 union{void*,const struct kparam_string*,const struct kparam_array*} */
struct kernel_param {
    const char* name;
    void* mod; /* struct module*（可能有 MODULE_PARAM_PREFIX 偏移） */
    const struct kernel_param_ops* ops;
    unsigned short perm;
    signed char level;
    unsigned char flags; /* KERNEL_PARAM_FL_*（本内核只用 HIDDEN/UNSAFE 的占位） */
    union {
        void* arg;
        const struct kparam_string* str;
        const struct kparam_array* arr;
    };
};

/* module_param_array 的元素上限；与 Linux 一致取 1024。 */
#define KERNEL_PARAM_MAX_ARRAY 1024u

/* ------------------------------------------------------------------ */
/* 定时器 / 延迟工作 / 工作队列                                       */
/* ------------------------------------------------------------------ */

/*
 * struct timer_list 必须与 7.x 逐字节一致（40 字节）：
 *   hlist_node entry(16) / expires(8) / function(8) / flags(4) + 4 字节填充。
 * 本内核不把状态写进模块的结构体（见 timers.cpp 的槽表），只写 expires。
 */
struct timer_list {
    struct hlist_node entry;
    unsigned long expires;
    void (*function)(struct timer_list*);
    unsigned int flags;
    unsigned int pad;
};

#define TIMER_IRQSAFE 0x00200000u
#define TIMER_PINNED 0x00100000u

struct work_struct;

typedef void (*work_func_t)(struct work_struct* work);

/* 32 字节：data(8) / entry list_head(16) / func(8)，与 6.8 一致。 */
struct work_struct {
    atomic_long_t data;
    struct list_head entry;
    work_func_t func;
};

struct delayed_work {
    struct work_struct work;
    struct timer_list timer;
    struct workqueue_struct* wq;
    int cpu;
    int pad;
};

struct workqueue_struct {
    const char* name;
    /* 本内核实现里队列无内部状态（任务池在 workqueue.cpp），留白保持不透明。 */
    unsigned long priv[8];
};

#define INIT_WORK(_work, _func)                   \
    do {                                          \
        (_work)->data.counter = 0;                \
        (_work)->entry.next = NULL;               \
        (_work)->entry.prev = NULL;               \
        (_work)->func = (_func);                  \
    } while (0)

#define INIT_DELAYED_WORK(_work, _func)                   \
    do {                                                  \
        INIT_WORK(&(_work)->work, (_func));               \
        (_work)->timer.function = NULL;                   \
        (_work)->timer.expires = 0;                       \
        (_work)->timer.flags = 0;                         \
        (_work)->wq = NULL;                               \
        (_work)->cpu = -1;                                \
    } while (0)

#define __WORK_INITIALIZER(n, f) \
    { .data = { 0 }, .entry = { NULL, NULL }, .func = (f) }

#define DECLARE_WORK(n, f) struct work_struct n = __WORK_INITIALIZER(n, f)

/* ------------------------------------------------------------------ */
/* 内核侧实现函数（本内核导出，模块引用）                             */
/* ------------------------------------------------------------------ */

/* 诊断与内存 */
int printk(const char* fmt, ...);
int snprintf(char* buf, size_t size, const char* fmt, ...);
void* kmalloc(size_t size, gfp_t flags);
void* kzalloc(size_t size, gfp_t flags);
void* kcalloc(size_t count, size_t size, gfp_t flags);
void* krealloc(const void* ptr, size_t new_size, gfp_t flags);
void kfree(const void* ptr);
size_t ksize(const void* ptr);
void* vmalloc(unsigned long size);
void* vzalloc(unsigned long size);
void vfree(const void* ptr);
unsigned long __get_free_pages(gfp_t gfp, unsigned int order);
unsigned long get_zeroed_page(gfp_t gfp);
void free_pages(unsigned long addr, unsigned int order);

/* 字符串 */
size_t strlen(const char* s);
size_t strnlen(const char* s, size_t max);
int strcmp(const char* a, const char* b);
int strncmp(const char* a, const char* b, size_t n);
int strcasecmp(const char* a, const char* b);
char* strcpy(char* dst, const char* src);
char* strncpy(char* dst, const char* src, size_t n);
size_t strlcpy(char* dst, const char* src, size_t size);
long strscpy(char* dst, const char* src, size_t size);
char* strchr(const char* s, int c);
char* strrchr(const char* s, int c);
char* strstr(const char* haystack, const char* needle);
void* memchr(const void* s, int c, size_t n);
void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);
void* memmove(void* dst, const void* src, size_t n);
int memcmp(const void* a, const void* b, size_t n);
int sprintf(char* buf, const char* fmt, ...);

/* kstrto* */
int kstrtoull(const char* s, unsigned int base, unsigned long long* res);
int kstrtoll(const char* s, unsigned int base, long long* res);
int kstrtoul(const char* s, unsigned int base, unsigned long* res);
int kstrtol(const char* s, unsigned int base, long* res);
int kstrtouint(const char* s, unsigned int base, unsigned int* res);
int kstrtoint(const char* s, unsigned int base, int* res);
int kstrtou8(const char* s, unsigned int base, u8* res);
int kstrtos8(const char* s, unsigned int base, signed char* res);
int kstrtou16(const char* s, unsigned int base, u16* res);
int kstrtos16(const char* s, unsigned int base, short* res);
int kstrtou32(const char* s, unsigned int base, u32* res);
int kstrtos32(const char* s, unsigned int base, int* res);
int kstrtobool(const char* s, bool* res);

/* 参数 ops */
extern const struct kernel_param_ops param_ops_byte;
extern const struct kernel_param_ops param_ops_short;
extern const struct kernel_param_ops param_ops_ushort;
extern const struct kernel_param_ops param_ops_int;
extern const struct kernel_param_ops param_ops_uint;
extern const struct kernel_param_ops param_ops_long;
extern const struct kernel_param_ops param_ops_ulong;
extern const struct kernel_param_ops param_ops_charp;
extern const struct kernel_param_ops param_ops_bool;
extern const struct kernel_param_ops param_ops_bool_enable_only;
extern const struct kernel_param_ops param_ops_invbool;
extern const struct kernel_param_ops param_ops_string;
extern const struct kernel_param_ops param_array_ops;

/* mutex */
void mutex_init(struct mutex* m);
void __mutex_init(struct mutex* m, const char* name, void* key);
void mutex_lock(struct mutex* m);
void mutex_lock_nested(struct mutex* m, unsigned int subclass);
void mutex_lock_io(struct mutex* m);
void mutex_lock_io_nested(struct mutex* m, unsigned int subclass);
int mutex_lock_interruptible(struct mutex* m);
int mutex_lock_interruptible_nested(struct mutex* m, unsigned int subclass);
int mutex_lock_killable(struct mutex* m);
int mutex_lock_killable_nested(struct mutex* m, unsigned int subclass);
void mutex_unlock(struct mutex* m);
int mutex_trylock(struct mutex* m);
int mutex_is_locked(struct mutex* m);
void mutex_destroy(struct mutex* m);

/* spinlock */
void __raw_spin_lock_init(void* lock, const char* name, void* key);
void _raw_spin_lock(void* lock);
void _raw_spin_lock_irq(void* lock);
unsigned long _raw_spin_lock_irqsave(void* lock);
void _raw_spin_lock_bh(void* lock);
int _raw_spin_trylock(void* lock);
void _raw_spin_unlock(void* lock);
void _raw_spin_unlock_irq(void* lock);
void _raw_spin_unlock_irqrestore(void* lock, unsigned long flags);
void _raw_spin_unlock_bh(void* lock);
void native_queued_spin_lock_slowpath(void* lock, unsigned int val);
void queued_spin_lock_slowpath(void* lock, unsigned int val);

/* rwlock */
void __rwlock_init(void* lock, const char* name, void* key);
void _raw_read_lock(void* lock);
void _raw_read_unlock(void* lock);
void _raw_write_lock(void* lock);
void _raw_write_unlock(void* lock);
unsigned long _raw_read_lock_irqsave(void* lock);
void _raw_read_unlock_irqrestore(void* lock, unsigned long flags);
unsigned long _raw_write_lock_irqsave(void* lock);
void _raw_write_unlock_irqrestore(void* lock, unsigned long flags);

/* semaphore */
void sema_init(struct semaphore* sem, int val);
void down(struct semaphore* sem);
int down_interruptible(struct semaphore* sem);
int down_killable(struct semaphore* sem);
int down_timeout(struct semaphore* sem, long jiffies);
int down_trylock(struct semaphore* sem);
void up(struct semaphore* sem);

/* rw_semaphore */
void __init_rwsem(struct rw_semaphore* sem, const char* name, void* key);
void down_read(struct rw_semaphore* sem);
void down_write(struct rw_semaphore* sem);
void up_read(struct rw_semaphore* sem);
void up_write(struct rw_semaphore* sem);
void downgrade_write(struct rw_semaphore* sem);
void __down_read(struct rw_semaphore* sem);
void __down_write(struct rw_semaphore* sem);
int __down_read_trylock(struct rw_semaphore* sem);
int __down_write_trylock(struct rw_semaphore* sem);

/* completion */
void __init_completion(struct completion* x);
void init_completion(struct completion* x);
void reinit_completion(struct completion* x);
void complete(struct completion* x);
void complete_all(struct completion* x);
void wait_for_completion(struct completion* x);
long wait_for_completion_timeout(struct completion* x, unsigned long timeout);
long wait_for_completion_io_timeout(struct completion* x,
                                    unsigned long timeout);
void wait_for_completion_io(struct completion* x);
int wait_for_completion_interruptible(struct completion* x);
long wait_for_completion_interruptible_timeout(struct completion* x,
                                              unsigned long timeout);
int wait_for_completion_killable(struct completion* x);
int try_wait_for_completion(struct completion* x);
bool completion_done(struct completion* x);

/* 定时器（7.x 名字）。上游把 __init_timer/__init_timer_key 合并成了
 * timer_init_key()，把 del_timer_sync() 改名成 timer_delete_sync()；
 * 本内核两个名字都导出，旧 .ko 与 7.x .ko 都能解析到符号。 */
void timer_init_key(struct timer_list* timer,
                    void (*func)(struct timer_list*), unsigned int flags,
                    const char* name, void* key);
void __init_timer_key(struct timer_list* timer,
                      void (*func)(struct timer_list*), unsigned int flags,
                      const char* name, void* key);
void init_timer_key(struct timer_list* timer,
                    void (*func)(struct timer_list*), unsigned int flags,
                    const char* name, void* key);
void __init_timer(struct timer_list* timer, void (*func)(struct timer_list*),
                  unsigned int flags);
int mod_timer(struct timer_list* timer, unsigned long expires);
int timer_pending(const struct timer_list* timer);
int timer_delete(struct timer_list* timer);
int timer_delete_sync(struct timer_list* timer);
int del_timer(struct timer_list* timer);
int del_timer_sync(struct timer_list* timer);
void timer_shutdown_sync(struct timer_list* timer);
int timer_shutdown(struct timer_list* timer);
int timer_delete_sync_try(struct timer_list* timer);
void add_timer_on(struct timer_list* timer, int cpu);
void add_timer(struct timer_list* timer);
void add_timer_local(struct timer_list* timer);
void add_timer_global(struct timer_list* timer);
int mod_timer_pending(struct timer_list* timer, unsigned long expires);
int timer_reduce(struct timer_list* timer, unsigned long expires);
/* timer_setup() 是宏，落到 timer_init_key()（7.x 的宏就是这么展开的）。 */
#define timer_setup(timer, callback, flags)                                    \
    timer_init_key((timer), (callback), (flags), #timer, NULL)
#define from_timer(var, callback_timer, timer_fieldname)                       \
    container_of(callback_timer, typeof(*var), timer_fieldname)
unsigned long round_jiffies(unsigned long j);
unsigned long round_jiffies_relative(unsigned long j);
unsigned long round_jiffies_up(unsigned long j);
unsigned long round_jiffies_up_relative(unsigned long j);
unsigned long msecs_to_jiffies(const unsigned int m);

/* 延迟工作 / 工作队列 */
bool queue_work(struct workqueue_struct* wq, struct work_struct* work);
bool schedule_work(struct work_struct* work);
bool mod_delayed_work(struct workqueue_struct* wq, struct delayed_work* dwork,
                      unsigned long delay);
bool schedule_delayed_work(struct delayed_work* dwork, unsigned long delay);
bool cancel_work_sync(struct work_struct* work);
bool cancel_delayed_work(struct delayed_work* dwork);
bool cancel_delayed_work_sync(struct delayed_work* dwork);
bool flush_work(struct work_struct* work);
bool flush_workqueue(struct workqueue_struct* wq);
void destroy_workqueue(struct workqueue_struct* wq);
struct workqueue_struct* alloc_workqueue(const char* fmt, unsigned int flags,
                                         int max_active, ...);

extern struct workqueue_struct* system_wq;
extern struct workqueue_struct* system_highpri_wq;
extern struct workqueue_struct* system_long_wq;
extern struct workqueue_struct* system_unbound_wq;
extern struct workqueue_struct* system_freezable_wq;
extern struct workqueue_struct* system_power_efficient_wq;

/* 时间 / 调度 */
extern volatile unsigned long jiffies;
unsigned long get_jiffies_64(void);
void msleep(unsigned int msecs);
unsigned long msleep_interruptible(unsigned int msecs);
void ssleep(unsigned int seconds);
void usleep_range(unsigned long min, unsigned long max);
void schedule(void);
void cond_resched(void);
void yield(void);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_INCLUDE_LINUX_ABI_LINUX_ABI_H */
