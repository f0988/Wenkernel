/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * WRC 资源控制器模块化实现（M9.13，由 kernel/res/wrc.cpp 与
 * kernel/res/wrc_account.cpp 迁移合并）。
 *
 * 本文件按模块约束编译（ET_REL、-mcmodel=large），主体与原实现一致；
 * 对核心符号的引用经 kallsyms 解析，统一走 extern "C" 桥（实现见
 * kernel/init/modexport.cpp）：下方 namespace shim 把主体对
 * wenkernel::sched / wenkernel::mm(pmm,dma) / wenkernel::arch(irq) / wenkernel::blk /
 * wenkernel::net(if_*) 的调用重定向到 wenkernel_mod_* 桥；
 * serial_write_str / memset 为 C 符号直接调用；sched::Task 字段经
 * include kernel/sched/task.h 直接访问（两侧同编译器，布局一致）。
 * 核心侧调用经 kernel/res/wrc.cpp / wrc_account.cpp 的 trampoline 与
 * wenkernel_wrc_modops_install 安装的 ops 表进入本模块。
 */

#include "kernel/res/wrc.h"
#include "kernel/res/wrc_account.h"
#include "kernel/res/wrc_mod.h"
#include "modules/wenkernel_module.h"

#include "config/build.h"
#include "arch/x86_64/irq/irq.h"
#include "config/serial.h"
#include "kernel/blk/blkdev.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/mm/pmm.h"
#include "kernel/sched/sched.h"
#include "kernel/sched/task.h"
#include "net/link.h"

/* ---------- 核心符号桥（kallsyms 按名解析） ---------- */

extern "C" {
void wenkernel_mod_sched_yield(void);
void wenkernel_mod_sched_start(void);
void* wenkernel_mod_task_create_kernel(void (*entry)(void*), void* arg,
                                       const char* name, int nice);

unsigned long long wenkernel_mod_pmm_total_bytes(void);
unsigned long long wenkernel_mod_pmm_free_bytes(void);
unsigned long long wenkernel_mod_pmm_alloc_pages(unsigned order);
void wenkernel_mod_pmm_release_pages(unsigned long long phys, unsigned order);

unsigned long long wenkernel_mod_dma_total_bytes(void);
bool wenkernel_mod_dma_alloc_owned(unsigned long long bytes,
                                   unsigned long long owner,
                                   unsigned long long device,
                                   wenkernel::mm::DmaBuffer* out);
bool wenkernel_mod_dma_free(wenkernel::mm::DmaBuffer* buffer);
bool wenkernel_mod_dma_acquire(wenkernel::mm::DmaBuffer* buffer);
void wenkernel_mod_dma_release(wenkernel::mm::DmaBuffer* buffer);

unsigned long long wenkernel_mod_irq_owner(unsigned gsi);
bool wenkernel_mod_irq_request_owned(
    unsigned gsi, unsigned short flags,
    bool (*handler)(unsigned gsi, void* ctx), void* ctx, const char* name,
    unsigned long long owner);
bool wenkernel_mod_irq_free(unsigned gsi);

unsigned wenkernel_mod_blk_count(void);
int wenkernel_mod_blk_register(const char* name, uint64_t sector_count,
                               unsigned sector_size, wenkernel::blk::BlkIoFn io,
                               void* ctx);
void wenkernel_mod_blk_unregister(unsigned index);

unsigned wenkernel_mod_if_count(void);
int wenkernel_mod_if_register(const char* name,
                              const wenkernel::net::MacAddress* mac, unsigned mtu,
                              bool loopback, const wenkernel::net::LinkOps* ops,
                              void* ctx);
void wenkernel_mod_if_unregister(unsigned index);
}

/* namespace shim：把主体代码对核心的调用重定向到桥。
 * 签名与 kernel/sched/sched.h、kernel/sched/task.h、kernel/mm/pmm.h、
 * kernel/mm/dma.h、arch/x86_64/irq/irq.h、kernel/blk/blkdev.h、
 * net/link.h 的声明一致。 */

namespace wenkernel::sched {
void sched_yield() {
    wenkernel_mod_sched_yield();
}

void sched_start() {
    wenkernel_mod_sched_start();
}

Task* task_create_kernel(TaskEntry entry, void* arg, const char* name,
                         int nice) {
    return static_cast<Task*>(
        wenkernel_mod_task_create_kernel(reinterpret_cast<void (*)(void*)>(entry),
                                         arg, name, nice));
}
} // namespace wenkernel::sched

namespace wenkernel::mm {
uint64_t pmm_total_bytes() {
    return wenkernel_mod_pmm_total_bytes();
}

uint64_t pmm_free_bytes() {
    return wenkernel_mod_pmm_free_bytes();
}

uint64_t pmm_alloc_pages(unsigned order) {
    return wenkernel_mod_pmm_alloc_pages(order);
}

void pmm_release_pages(uint64_t phys, unsigned order) {
    wenkernel_mod_pmm_release_pages(phys, order);
}

uint64_t dma_total_bytes() {
    return wenkernel_mod_dma_total_bytes();
}

bool dma_alloc_owned(uint64_t bytes, uint64_t owner, uint64_t device,
                     DmaBuffer* out) {
    return wenkernel_mod_dma_alloc_owned(bytes, owner, device, out);
}

bool dma_free(DmaBuffer* buffer) {
    return wenkernel_mod_dma_free(buffer);
}

bool dma_acquire(DmaBuffer* buffer) {
    return wenkernel_mod_dma_acquire(buffer);
}

void dma_release(DmaBuffer* buffer) {
    wenkernel_mod_dma_release(buffer);
}
} // namespace wenkernel::mm

namespace wenkernel::arch {
uint64_t irq_owner(unsigned gsi) {
    return wenkernel_mod_irq_owner(gsi);
}

bool irq_request_owned(unsigned gsi, uint16_t flags, IrqHandler handler,
                       void* ctx, const char* name, uint64_t owner) {
    return wenkernel_mod_irq_request_owned(gsi, flags, handler, ctx, name, owner);
}

bool irq_free(unsigned gsi) {
    return wenkernel_mod_irq_free(gsi);
}
} // namespace wenkernel::arch

namespace wenkernel::blk {
unsigned blk_count() {
    return wenkernel_mod_blk_count();
}

int blk_register(const char* name, uint64_t sector_count, unsigned sector_size,
                 BlkIoFn io, void* ctx) {
    return wenkernel_mod_blk_register(name, sector_count, sector_size, io, ctx);
}

void blk_unregister(unsigned index) {
    wenkernel_mod_blk_unregister(index);
}
} // namespace wenkernel::blk

namespace wenkernel::net {
unsigned if_count() {
    return wenkernel_mod_if_count();
}

int if_register(const char* name, const MacAddress& mac, unsigned mtu,
                bool loopback, const LinkOps* ops, void* ctx) {
    return wenkernel_mod_if_register(name, &mac, mtu, loopback, ops, ctx);
}

void if_unregister(unsigned index) {
    wenkernel_mod_if_unregister(index);
}
} // namespace wenkernel::net

/* ---------- 以下为原 kernel/res/wrc.cpp 主体（未改动） ---------- */

namespace wenkernel::wrc {

namespace {

struct Slot {
    State state;
    Kind kind;
    OwnerId owner;
    GroupId group;
    uint64_t amount;
    uint64_t tag;
    uint32_t generation;
    ReleaseFn release_fn;
    void* release_ctx;
};

struct Quota {
    uint64_t global_limit;
    uint64_t owner_limit;
    uint64_t global_used;
};

struct OwnerUsage {
    OwnerId owner;
    GroupId group;
    bool pinned;
    uint64_t used[kKindCount];
};

struct Group {
    bool active;
    GroupId parent;
    uint64_t used[kKindCount];
    uint64_t peak[kKindCount];
    uint64_t hard_limit[kKindCount];
    uint64_t soft_limit[kKindCount];
    bool pressure[kKindCount];
};

struct PressureSubscription {
    bool active;
    GroupId group;
    Kind kind;
    PressureFn fn;
    void* ctx;
    uint32_t generation;
};

struct PendingPressure {
    GroupId group;
    Kind kind;
    bool pressured;
};

struct PressureEvents {
    PendingPressure items[kMaxGroups];
    unsigned count;
};

Slot s_slots[kMaxResources];
Quota s_quotas[kKindCount];
OwnerUsage s_owners[kMaxOwners];
Group s_groups[kMaxGroups];
PressureSubscription s_subscriptions[kMaxPressureSubscriptions];
bool s_initialized = false;
uint32_t s_lock = 0;

unsigned long long irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
    return flags;
}

void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

struct LockGuard {
    unsigned long long flags;

    LockGuard() : flags(irq_save()) {
        while (__atomic_exchange_n(&s_lock, 1u, __ATOMIC_ACQUIRE) != 0) {
            __asm__ volatile("pause" ::: "memory");
        }
    }

    ~LockGuard() {
        __atomic_store_n(&s_lock, 0u, __ATOMIC_RELEASE);
        irq_restore(flags);
    }

    LockGuard(const LockGuard&) = delete;
    LockGuard& operator=(const LockGuard&) = delete;
};

void reset_subscriptions_locked() {
    memset(s_subscriptions, 0, sizeof(s_subscriptions));
}

void record_pressure(PressureEvents& events, GroupId group, Kind kind,
                     bool pressured) {
    if (events.count >= kMaxGroups) {
        return;
    }
    events.items[events.count++] = PendingPressure{group, kind, pressured};
}

void dispatch_pressure(const PressureEvents& events) {
    if (events.count == 0) {
        return;
    }

    PressureSubscription snapshot[kMaxPressureSubscriptions];
    unsigned count = 0;
    {
        LockGuard guard;
        for (unsigned i = 0; i < kMaxPressureSubscriptions; i++) {
            if (s_subscriptions[i].active) {
                snapshot[count++] = s_subscriptions[i];
            }
        }
    }

    if (count == 0) {
        return;
    }
    for (unsigned e = 0; e < events.count; e++) {
        const PendingPressure& event = events.items[e];
        for (unsigned i = 0; i < count; i++) {
            if (snapshot[i].group == event.group &&
                snapshot[i].kind == event.kind) {
                snapshot[i].fn(event.group, event.kind, event.pressured,
                               snapshot[i].ctx);
            }
        }
    }
}

void remove_subscriptions_for_group_locked(GroupId group) {
    for (unsigned i = 0; i < kMaxPressureSubscriptions; i++) {
        PressureSubscription& subscription = s_subscriptions[i];
        if (subscription.active && subscription.group == group) {
            subscription.active = false;
            subscription.fn = nullptr;
            subscription.ctx = nullptr;
        }
    }
}

bool kind_valid(Kind kind) {
    const unsigned value = static_cast<unsigned>(kind);
    return value >= 1 && value <= kKindCount;
}

unsigned kind_index(Kind kind) {
    return static_cast<unsigned>(kind) - 1;
}

bool usage_empty(const OwnerUsage& usage) {
    for (unsigned i = 0; i < kKindCount; i++) {
        if (usage.used[i] != 0) {
            return false;
        }
    }
    return true;
}

bool group_valid_locked(GroupId group) {
    return group < kMaxGroups && s_groups[group].active;
}

void reset_groups_locked() {
    memset(s_groups, 0, sizeof(s_groups));
    Group& root = s_groups[kSystemGroup];
    root.active = true;
    root.parent = kNoGroup;
    for (unsigned i = 0; i < kKindCount; i++) {
        root.hard_limit[i] = kQuotaUnlimited;
        root.soft_limit[i] = kQuotaUnlimited;
    }
}

Status group_charge_locked(GroupId group, unsigned index, uint64_t amount,
                           PressureEvents& events) {
    GroupId path[kMaxGroups];
    unsigned depth = 0;
    GroupId current = group;
    while (current != kNoGroup) {
        if (!group_valid_locked(current) || depth >= kMaxGroups) {
            return WrcInvalidArgument;
        }
        path[depth++] = current;
        current = s_groups[current].parent;
    }
    if (depth == 0) {
        return WrcInvalidArgument;
    }

    for (unsigned i = 0; i < depth; i++) {
        const Group& node = s_groups[path[i]];
        const uint64_t hard = node.hard_limit[index];
        if (hard != kQuotaUnlimited &&
            (node.used[index] > hard || amount > hard - node.used[index])) {
            return WrcQuotaExceeded;
        }
    }

    for (unsigned i = 0; i < depth; i++) {
        Group& node = s_groups[path[i]];
        node.used[index] += amount;
        if (node.used[index] > node.peak[index]) {
            node.peak[index] = node.used[index];
        }
        if (node.soft_limit[index] != kQuotaUnlimited &&
            node.used[index] > node.soft_limit[index]) {
            if (!node.pressure[index]) {
                node.pressure[index] = true;
                record_pressure(events, path[i],
                                static_cast<Kind>(index + 1), true);
            }
        }
    }
    return WrcOk;
}

void group_uncharge_locked(GroupId group, unsigned index, uint64_t amount,
                           PressureEvents& events) {
    GroupId current = group;
    unsigned guard = 0;
    while (current != kNoGroup && guard++ < kMaxGroups) {
        if (!group_valid_locked(current)) {
            break;
        }
        Group& node = s_groups[current];
        if (node.used[index] >= amount) {
            node.used[index] -= amount;
        } else {
            node.used[index] = 0;
        }
        if ((node.soft_limit[index] == kQuotaUnlimited ||
             node.used[index] <= node.soft_limit[index]) &&
            node.pressure[index]) {
            node.pressure[index] = false;
            record_pressure(events, current,
                            static_cast<Kind>(index + 1), false);
        }
        current = node.parent;
    }
}

OwnerUsage* find_owner_locked(OwnerId owner, bool create) {
    OwnerUsage* reusable = nullptr;
    for (unsigned i = 0; i < kMaxOwners; i++) {
        OwnerUsage& usage = s_owners[i];
        if (usage.owner == owner) {
            return &usage;
        }
        if (reusable == nullptr &&
            (usage.owner == kOwnerNone ||
             (usage_empty(usage) && !usage.pinned))) {
            reusable = &usage;
        }
    }
    if (!create || reusable == nullptr) {
        return nullptr;
    }
    memset(reusable, 0, sizeof(*reusable));
    reusable->owner = owner;
    reusable->group = kSystemGroup;
    return reusable;
}

Status slot_for_handle_locked(Handle handle, Slot** out) {
    if (handle.slot >= kMaxResources) {
        return WrcStaleHandle;
    }
    Slot& slot = s_slots[handle.slot];
    if (slot.state == State::Free || slot.generation != handle.generation) {
        return WrcStaleHandle;
    }
    *out = &slot;
    return WrcOk;
}

void clear_slot_locked(Slot& slot) {
    const uint32_t generation = slot.generation;
    memset(&slot, 0, sizeof(slot));
    slot.state = State::Free;
    slot.generation = generation;
}

void release_usage_locked(Slot& slot, PressureEvents& events) {
    const unsigned index = kind_index(slot.kind);
    Quota& quota = s_quotas[index];
    if (quota.global_used >= slot.amount) {
        quota.global_used -= slot.amount;
    } else {
        quota.global_used = 0;
    }

    group_uncharge_locked(slot.group, index, slot.amount, events);

    OwnerUsage* usage = find_owner_locked(slot.owner, false);
    if (usage == nullptr) {
        return;
    }
    uint64_t& used = usage->used[kind_index(slot.kind)];
    if (used >= slot.amount) {
        used -= slot.amount;
    } else {
        used = 0;
    }
}

#if WENKERNEL_SELFTEST
bool check(bool condition, const char* what) {
    if (!condition) {
        serial_write_str("[wrc] selftest fail: ");
        serial_write_str(what);
        serial_write_str("\r\n");
    }
    return condition;
}

unsigned g_release_calls = 0;
Status g_callback_status = WrcOk;

void release_callback(void*) {
    g_release_calls++;
    uint64_t used = 0;
    g_callback_status = kind_usage(Kind::Memory, &used);
    if (g_callback_status == WrcOk && used != 0) {
        g_callback_status = WrcBadState;
    }
}

unsigned g_pressure_calls = 0;
GroupId g_pressure_group = kNoGroup;
Kind g_pressure_kind = Kind::Memory;
bool g_pressure_state = false;
bool g_pressure_reentry_ok = false;

void pressure_callback(GroupId group, Kind kind, bool pressured, void*) {
    g_pressure_calls++;
    g_pressure_group = group;
    g_pressure_kind = kind;
    g_pressure_state = pressured;
    uint64_t used = 0;
    g_pressure_reentry_ok = kind_usage(kind, &used) == WrcOk;
}

constexpr unsigned kConcTasks = 4;
constexpr unsigned kConcAttempts = 32;
constexpr uint64_t kConcOwnerLimit = 64;
constexpr uint32_t kConcOwnerBase = 0x200;

struct ConcArg {
    unsigned index;
    OwnerId owner;
    unsigned committed;
};

unsigned g_conc_tasks = 0;
unsigned g_conc_ready = 0;
unsigned g_conc_commits = 0;

void concurrent_entry(void* arg) {
    ConcArg* state = static_cast<ConcArg*>(arg);
    Handle handles[kConcAttempts];
    unsigned count = 0;

    for (unsigned i = 0; i < kConcAttempts; i++) {
        Request request;
        request.kind = Kind::Memory;
        request.owner = state->owner;
        request.amount = 1;
        request.tag = state->index;
        Handle handle = kNoHandle;
        if (reserve(request, &handle) != WrcOk) {
            continue;
        }
        if (commit(handle, nullptr, nullptr) != WrcOk) {
            (void)rollback(handle);
            continue;
        }
        handles[count++] = handle;
    }
    state->committed = count;
    __atomic_fetch_add(&g_conc_commits, count, __ATOMIC_RELAXED);

    __atomic_fetch_add(&g_conc_ready, 1u, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_conc_ready, __ATOMIC_ACQUIRE) <
           __atomic_load_n(&g_conc_tasks, __ATOMIC_ACQUIRE)) {
        wenkernel::sched::sched_yield();
    }

    for (unsigned i = 0; i < count; i++) {
        (void)release(handles[i]);
    }
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

Status init() {
    LockGuard guard;
    if (s_initialized) {
        return WrcAlreadyInitialized;
    }
    memset(s_slots, 0, sizeof(s_slots));
    memset(s_quotas, 0, sizeof(s_quotas));
    memset(s_owners, 0, sizeof(s_owners));
    reset_subscriptions_locked();
    for (unsigned i = 0; i < kMaxResources; i++) {
        s_slots[i].generation = 1;
    }
    for (unsigned i = 0; i < kKindCount; i++) {
        s_quotas[i].global_limit = kQuotaUnlimited;
        s_quotas[i].owner_limit = kQuotaUnlimited;
    }
    reset_groups_locked();
    s_initialized = true;
    return WrcOk;
}

Status shutdown() {
    LockGuard guard;
    if (!s_initialized) {
        return WrcNotInitialized;
    }
    for (unsigned i = 0; i < kMaxResources; i++) {
        if (s_slots[i].state != State::Free) {
            return WrcBadState;
        }
    }
    for (unsigned i = 0; i < kKindCount; i++) {
        if (s_quotas[i].global_used != 0) {
            return WrcBadState;
        }
    }
    reset_subscriptions_locked();
    s_initialized = false;
    return WrcOk;
}

bool ready() {
    return __atomic_load_n(&s_initialized, __ATOMIC_ACQUIRE);
}

Status set_quota(Kind kind, uint64_t global_limit, uint64_t owner_limit) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (!kind_valid(kind)) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    const unsigned index = kind_index(kind);
    Quota& quota = s_quotas[index];
    if (global_limit < quota.global_used) {
        return WrcInvalidArgument;
    }
    for (unsigned i = 0; i < kMaxOwners; i++) {
        if (s_owners[i].owner != kOwnerNone &&
            s_owners[i].used[index] > owner_limit) {
            return WrcInvalidArgument;
        }
    }
    quota.global_limit = global_limit;
    quota.owner_limit = owner_limit;
    return WrcOk;
}

Status reserve(const Request& request, Handle* out) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (out == nullptr || !kind_valid(request.kind) ||
        request.owner == kOwnerNone || request.amount == 0) {
        return WrcInvalidArgument;
    }

    PressureEvents events{};
    {
        LockGuard guard;
        Slot* slot = nullptr;
        for (unsigned i = 0; i < kMaxResources; i++) {
            if (s_slots[i].state == State::Free) {
                slot = &s_slots[i];
                break;
            }
        }
        if (slot == nullptr) {
            return WrcNoFreeSlot;
        }

        const unsigned index = kind_index(request.kind);
        Quota& quota = s_quotas[index];
        if (quota.global_used > quota.global_limit ||
            request.amount > quota.global_limit - quota.global_used) {
            return WrcQuotaExceeded;
        }

        OwnerUsage* usage = find_owner_locked(request.owner, true);
        if (usage == nullptr) {
            return WrcNoFreeSlot;
        }
        if (usage->used[index] > quota.owner_limit ||
            request.amount > quota.owner_limit - usage->used[index]) {
            return WrcQuotaExceeded;
        }

        Status group_status = group_charge_locked(usage->group, index,
                                                  request.amount, events);
        if (group_status != WrcOk) {
            return group_status;
        }

        slot->state = State::Reserved;
        slot->kind = request.kind;
        slot->owner = request.owner;
        slot->group = usage->group;
        slot->amount = request.amount;
        slot->tag = request.tag;
        slot->release_fn = nullptr;
        slot->release_ctx = nullptr;
        quota.global_used += request.amount;
        usage->used[index] += request.amount;

        out->slot = static_cast<uint32_t>(slot - s_slots);
        out->generation = slot->generation;
    }
    dispatch_pressure(events);
    return WrcOk;
}

Status charge(Kind kind, OwnerId owner, uint64_t amount) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (!kind_valid(kind) || owner == kOwnerNone || amount == 0) {
        return WrcInvalidArgument;
    }

    PressureEvents events{};
    {
        LockGuard guard;
        const unsigned index = kind_index(kind);
        Quota& quota = s_quotas[index];
        if (quota.global_used > quota.global_limit ||
            amount > quota.global_limit - quota.global_used) {
            return WrcQuotaExceeded;
        }

        OwnerUsage* usage = find_owner_locked(owner, true);
        if (usage == nullptr) {
            return WrcNoFreeSlot;
        }
        if (usage->used[index] > quota.owner_limit ||
            amount > quota.owner_limit - usage->used[index]) {
            return WrcQuotaExceeded;
        }

        const Status group_status =
            group_charge_locked(usage->group, index, amount, events);
        if (group_status != WrcOk) {
            return group_status;
        }

        quota.global_used += amount;
        usage->used[index] += amount;
    }
    dispatch_pressure(events);
    return WrcOk;
}

Status uncharge(Kind kind, OwnerId owner, uint64_t amount) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (!kind_valid(kind) || owner == kOwnerNone || amount == 0) {
        return WrcInvalidArgument;
    }

    PressureEvents events{};
    {
        LockGuard guard;
        const unsigned index = kind_index(kind);
        OwnerUsage* usage = find_owner_locked(owner, false);
        if (usage == nullptr) {
            return WrcStaleHandle;
        }

        Quota& quota = s_quotas[index];
        if (quota.global_used >= amount) {
            quota.global_used -= amount;
        } else {
            quota.global_used = 0;
        }
        group_uncharge_locked(usage->group, index, amount, events);
        uint64_t& used = usage->used[index];
        if (used >= amount) {
            used -= amount;
        } else {
            used = 0;
        }
    }
    dispatch_pressure(events);
    return WrcOk;
}

Status commit(Handle handle, ReleaseFn release_fn, void* release_ctx) {
    if (!ready()) {
        return WrcNotInitialized;
    }

    LockGuard guard;
    Slot* slot = nullptr;
    Status status = slot_for_handle_locked(handle, &slot);
    if (status != WrcOk) {
        return status;
    }
    if (slot->state != State::Reserved) {
        return WrcBadState;
    }
    slot->state = State::Committed;
    slot->release_fn = release_fn;
    slot->release_ctx = release_ctx;
    return WrcOk;
}

Status rollback(Handle handle) {
    if (!ready()) {
        return WrcNotInitialized;
    }

    PressureEvents events{};
    {
        LockGuard guard;
        Slot* slot = nullptr;
        Status status = slot_for_handle_locked(handle, &slot);
        if (status != WrcOk) {
            return status;
        }
        if (slot->state != State::Reserved) {
            return WrcBadState;
        }
        release_usage_locked(*slot, events);
        clear_slot_locked(*slot);
        slot->generation++;
    }
    dispatch_pressure(events);
    return WrcOk;
}

Status release(Handle handle) {
    if (!ready()) {
        return WrcNotInitialized;
    }

    ReleaseFn release_fn = nullptr;
    void* release_ctx = nullptr;
    PressureEvents events{};
    {
        LockGuard guard;
        Slot* slot = nullptr;
        Status status = slot_for_handle_locked(handle, &slot);
        if (status != WrcOk) {
            return status;
        }
        if (slot->state != State::Committed) {
            return WrcBadState;
        }
        release_fn = slot->release_fn;
        release_ctx = slot->release_ctx;
        release_usage_locked(*slot, events);
        clear_slot_locked(*slot);
        slot->generation++;
    }

    dispatch_pressure(events);
    if (release_fn != nullptr) {
        release_fn(release_ctx);
    }
    return WrcOk;
}

Status query(Handle handle, Info* out) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (out == nullptr) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    Slot* slot = nullptr;
    Status status = slot_for_handle_locked(handle, &slot);
    if (status != WrcOk) {
        return status;
    }
    out->kind = slot->kind;
    out->state = slot->state;
    out->owner = slot->owner;
    out->amount = slot->amount;
    out->tag = slot->tag;
    out->generation = slot->generation;
    return WrcOk;
}

Status kind_usage(Kind kind, uint64_t* global_used) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (global_used == nullptr || !kind_valid(kind)) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    *global_used = s_quotas[kind_index(kind)].global_used;
    return WrcOk;
}

Status owner_usage(OwnerId owner, Kind kind, uint64_t* used) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (used == nullptr || owner == kOwnerNone || !kind_valid(kind)) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    OwnerUsage* usage = find_owner_locked(owner, false);
    *used = usage != nullptr ? usage->used[kind_index(kind)] : 0;
    return WrcOk;
}

Status group_create(GroupId parent, GroupId* out) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (out == nullptr) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    if (!group_valid_locked(parent)) {
        return WrcInvalidArgument;
    }
    GroupId id = kNoGroup;
    for (unsigned i = 1; i < kMaxGroups; i++) {
        if (!s_groups[i].active) {
            id = static_cast<GroupId>(i);
            break;
        }
    }
    if (id == kNoGroup) {
        return WrcNoFreeSlot;
    }

    Group& group = s_groups[id];
    memset(&group, 0, sizeof(group));
    group.active = true;
    group.parent = parent;
    for (unsigned i = 0; i < kKindCount; i++) {
        group.hard_limit[i] = kQuotaUnlimited;
        group.soft_limit[i] = kQuotaUnlimited;
    }
    *out = id;
    return WrcOk;
}

Status group_destroy(GroupId id) {
    if (!ready()) {
        return WrcNotInitialized;
    }

    LockGuard guard;
    if (id == kSystemGroup || !group_valid_locked(id)) {
        return WrcInvalidArgument;
    }

    const Group& group = s_groups[id];
    for (unsigned i = 0; i < kKindCount; i++) {
        if (group.used[i] != 0) {
            return WrcBadState;
        }
    }
    for (unsigned i = 0; i < kMaxGroups; i++) {
        if (s_groups[i].active && s_groups[i].parent == id) {
            return WrcBadState;
        }
    }
    for (unsigned i = 0; i < kMaxOwners; i++) {
        if (s_owners[i].owner != kOwnerNone && s_owners[i].pinned &&
            s_owners[i].group == id) {
            return WrcBadState;
        }
    }

    remove_subscriptions_for_group_locked(id);
    memset(&s_groups[id], 0, sizeof(s_groups[id]));
    return WrcOk;
}

Status group_set_quota(GroupId id, Kind kind, uint64_t hard_limit,
                       uint64_t soft_limit) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (!kind_valid(kind)) {
        return WrcInvalidArgument;
    }

    PressureEvents events{};
    {
        LockGuard guard;
        if (!group_valid_locked(id)) {
            return WrcInvalidArgument;
        }

        const unsigned index = kind_index(kind);
        Group& group = s_groups[id];
        if (hard_limit != kQuotaUnlimited &&
            hard_limit < group.used[index]) {
            return WrcInvalidArgument;
        }
        group.hard_limit[index] = hard_limit;
        group.soft_limit[index] = soft_limit;
        const bool pressured = soft_limit != kQuotaUnlimited &&
                               group.used[index] > soft_limit;
        if (pressured != group.pressure[index]) {
            group.pressure[index] = pressured;
            record_pressure(events, id, kind, pressured);
        }
    }
    dispatch_pressure(events);
    return WrcOk;
}

Status group_bind_owner(OwnerId owner, GroupId id) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (owner == kOwnerNone) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    if (!group_valid_locked(id)) {
        return WrcInvalidArgument;
    }

    OwnerUsage* usage = find_owner_locked(owner, true);
    if (usage == nullptr) {
        return WrcNoFreeSlot;
    }
    if (!usage_empty(*usage) && usage->group != id) {
        return WrcBadState;
    }
    usage->group = id;
    usage->pinned = true;
    return WrcOk;
}

Status group_usage(GroupId id, Kind kind, uint64_t* used, uint64_t* peak,
                   bool* pressure) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (!kind_valid(kind) ||
        (used == nullptr && peak == nullptr && pressure == nullptr)) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    if (!group_valid_locked(id)) {
        return WrcInvalidArgument;
    }

    const unsigned index = kind_index(kind);
    const Group& group = s_groups[id];
    if (used != nullptr) {
        *used = group.used[index];
    }
    if (peak != nullptr) {
        *peak = group.peak[index];
    }
    if (pressure != nullptr) {
        *pressure = group.pressure[index];
    }
    return WrcOk;
}

Status owner_group(OwnerId owner, GroupId* out) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (out == nullptr || owner == kOwnerNone) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    OwnerUsage* usage = find_owner_locked(owner, false);
    *out = usage != nullptr ? usage->group : kSystemGroup;
    return WrcOk;
}

Status pressure_subscribe(GroupId group, Kind kind, PressureFn fn, void* ctx,
                          SubscriptionId* out) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (out == nullptr || fn == nullptr || !kind_valid(kind)) {
        return WrcInvalidArgument;
    }

    LockGuard guard;
    if (!group_valid_locked(group)) {
        return WrcInvalidArgument;
    }
    for (unsigned i = 0; i < kMaxPressureSubscriptions; i++) {
        PressureSubscription& subscription = s_subscriptions[i];
        if (subscription.active) {
            continue;
        }
        uint32_t generation = subscription.generation + 1;
        if (generation == 0 || generation > 0x00FFFFFFu) {
            generation = 1;
        }
        subscription.active = true;
        subscription.group = group;
        subscription.kind = kind;
        subscription.fn = fn;
        subscription.ctx = ctx;
        subscription.generation = generation;
        *out = static_cast<SubscriptionId>((generation << 8) | (i + 1));
        return WrcOk;
    }
    return WrcNoFreeSlot;
}

Status pressure_unsubscribe(SubscriptionId id) {
    if (!ready()) {
        return WrcNotInitialized;
    }
    if (id == kNoSubscription) {
        return WrcInvalidArgument;
    }

    const unsigned slot = (id & 0xFFu) - 1;
    const uint32_t generation = id >> 8;
    if (slot >= kMaxPressureSubscriptions || generation == 0) {
        return WrcStaleHandle;
    }

    LockGuard guard;
    PressureSubscription& subscription = s_subscriptions[slot];
    if (!subscription.active || subscription.generation != generation) {
        return WrcStaleHandle;
    }
    subscription.active = false;
    subscription.fn = nullptr;
    subscription.ctx = nullptr;
    return WrcOk;
}

#if WENKERNEL_SELFTEST
bool selftest() {
    bool ok = true;
    const auto check_result = [&ok](bool condition, const char* what) {
        ok = check(condition, what) && ok;
    };

    Handle handle = kNoHandle;
    Request request;
    request.kind = Kind::Memory;
    request.owner = owner_task(0x100);
    request.amount = 1;
    request.tag = 0;

    check_result(!ready(), "not initialized");
    check_result(reserve(request, &handle) == WrcNotInitialized,
                 "reserve before init");
    check_result(release(kNoHandle) == WrcNotInitialized,
                 "release before init");
    check_result(charge(Kind::Memory, owner_task(0x100), 1) ==
                     WrcNotInitialized,
                 "charge before init");
    check_result(uncharge(Kind::Memory, owner_task(0x100), 1) ==
                     WrcNotInitialized,
                 "uncharge before init");
    check_result(set_quota(Kind::Memory, 1, 1) == WrcNotInitialized,
                 "quota before init");
    check_result(init() == WrcOk, "init");
    check_result(init() == WrcAlreadyInitialized, "double init");
    check_result(ready(), "ready after init");

    check_result(set_quota(Kind::Memory, kQuotaUnlimited, 5) == WrcOk,
                 "set quota");
    check_result(set_quota(static_cast<Kind>(0), 1, 1) == WrcInvalidArgument,
                 "invalid kind quota");
    check_result(reserve(Request{Kind::Memory, kOwnerNone, 1, 0}, &handle) ==
                     WrcInvalidArgument,
                 "zero owner");
    check_result(reserve(Request{Kind::Memory, request.owner, 0, 0}, &handle) ==
                     WrcInvalidArgument,
                 "zero amount");
    check_result(reserve(Request{Kind::Memory, request.owner, 1, 0}, nullptr) ==
                     WrcInvalidArgument,
                 "null out");

    Handle reserved = kNoHandle;
    request.amount = 3;
    request.tag = 0x1234;
    check_result(reserve(request, &reserved) == WrcOk, "reserve");
    Info info{};
    check_result(query(reserved, &info) == WrcOk, "query reserved");
    check_result(info.state == State::Reserved && info.amount == 3 &&
                     info.tag == 0x1234 && info.owner == request.owner,
                 "reserved info");
    uint64_t used = 0;
    check_result(owner_usage(request.owner, Kind::Memory, &used) == WrcOk &&
                     used == 3,
                 "owner usage after reserve");
    check_result(rollback(reserved) == WrcOk, "rollback");
    check_result(rollback(reserved) == WrcStaleHandle, "double rollback");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 0,
                 "usage after rollback");

    request.amount = 3;
    check_result(reserve(request, &reserved) == WrcOk, "reserve for release");
    check_result(release(reserved) == WrcBadState, "release reserved");
    check_result(rollback(reserved) == WrcOk, "rollback reserved after release");

    g_release_calls = 0;
    g_callback_status = WrcOk;
    check_result(reserve(request, &reserved) == WrcOk, "reserve callback");
    check_result(commit(reserved, release_callback, nullptr) == WrcOk,
                 "commit callback");
    check_result(query(reserved, &info) == WrcOk &&
                     info.state == State::Committed,
                 "committed info");
    check_result(commit(reserved, nullptr, nullptr) == WrcBadState,
                 "double commit");
    check_result(rollback(reserved) == WrcBadState, "rollback committed");
    check_result(release(reserved) == WrcOk, "release committed");
    check_result(g_release_calls == 1 && g_callback_status == WrcOk,
                 "release callback outside lock");
    check_result(release(reserved) == WrcStaleHandle, "double release");
    check_result(g_release_calls == 1, "callback exactly once");

    const OwnerId owner_a = owner_task(0x101);
    const OwnerId owner_b = owner_task(0x102);
    check_result(set_quota(Kind::Memory, 10, 5) == WrcOk, "quota limits");
    Handle a1 = kNoHandle;
    Handle b1 = kNoHandle;
    Handle b2 = kNoHandle;
    Handle b3 = kNoHandle;
    check_result(reserve(Request{Kind::Memory, owner_a, 5, 0}, &a1) == WrcOk,
                 "owner A reserve");
    check_result(reserve(Request{Kind::Memory, owner_a, 2, 0}, &b1) ==
                     WrcQuotaExceeded,
                 "owner quota");
    check_result(reserve(Request{Kind::Memory, owner_b, 7, 0}, &b2) ==
                     WrcQuotaExceeded,
                 "global quota");
    /* owner 上限为 5：B 只能 reserve 5（原期望 6 被实现正确拒绝，期望值
     * 写错并级联污染后续全部断言）；A=5 + B=5 = 10 恰好收满全局配额。 */
    check_result(reserve(Request{Kind::Memory, owner_b, 5, 0}, &b3) == WrcOk,
                 "owner B reserve");
    check_result(reserve(Request{Kind::Memory, owner_b, 1, 0}, &b2) ==
                     WrcQuotaExceeded,
                 "global quota full");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 10,
                 "global usage full");
    check_result(owner_usage(owner_a, Kind::Memory, &used) == WrcOk && used == 5,
                 "owner A usage");
    check_result(owner_usage(owner_b, Kind::Memory, &used) == WrcOk && used == 5,
                 "owner B usage");
    check_result(rollback(a1) == WrcOk, "rollback A");
    check_result(rollback(b3) == WrcOk, "rollback B");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 0,
                 "usage after quota rollback");

    check_result(set_quota(Kind::Memory, kQuotaUnlimited, 5) == WrcOk,
                 "partial quota");
    Handle p1 = kNoHandle;
    Handle p2 = kNoHandle;
    check_result(reserve(Request{Kind::Memory, owner_a, 2, 0}, &p1) == WrcOk,
                 "partial first");
    check_result(reserve(Request{Kind::Memory, owner_a, 2, 0}, &p2) == WrcOk,
                 "partial second");
    check_result(commit(p1, nullptr, nullptr) == WrcOk, "partial commit");
    check_result(rollback(p2) == WrcOk, "partial rollback");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 2,
                 "partial usage");
    check_result(release(p1) == WrcOk, "partial release");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 0,
                 "usage after partial release");

    check_result(charge(Kind::Memory, owner_a, 0) == WrcInvalidArgument,
                 "charge zero amount");
    check_result(charge(static_cast<Kind>(0), owner_a, 1) ==
                     WrcInvalidArgument,
                 "charge invalid kind");
    check_result(charge(Kind::Memory, kOwnerNone, 1) == WrcInvalidArgument,
                 "charge zero owner");
    check_result(charge(Kind::Memory, owner_a, 4) == WrcOk, "charge usage");
    check_result(owner_usage(owner_a, Kind::Memory, &used) == WrcOk &&
                     used == 4,
                 "charge owner usage");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 4,
                 "charge global usage");
    check_result(set_quota(Kind::Memory, kQuotaUnlimited, 5) == WrcOk,
                 "charge quota boundary");
    check_result(charge(Kind::Memory, owner_a, 2) == WrcQuotaExceeded,
                 "charge owner limit");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 4,
                 "rejected charge leaves usage");
    check_result(uncharge(Kind::Memory, owner_a, 4) == WrcOk,
                 "uncharge usage");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 0,
                 "uncharge global usage");
    check_result(owner_usage(owner_a, Kind::Memory, &used) == WrcOk &&
                     used == 0,
                 "uncharge owner usage");
    check_result(uncharge(Kind::Memory, owner_a, 1) == WrcOk,
                 "uncharge underflow clamps");
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 0,
                 "underflow stays zero");
    check_result(uncharge(Kind::Memory, owner_module(0xDEAD), 1) ==
                     WrcStaleHandle,
                 "uncharge unknown owner");
    check_result(set_quota(Kind::Memory, kQuotaUnlimited, kQuotaUnlimited) ==
                     WrcOk,
                 "charge quota restore");

    check_result(charge(Kind::Cpu, owner_a, 3) == WrcOk, "cpu charge");
    check_result(owner_usage(owner_a, Kind::Cpu, &used) == WrcOk && used == 3,
                 "cpu usage");
    check_result(uncharge(Kind::Cpu, owner_a, 3) == WrcOk, "cpu uncharge");

    uint64_t peak = 0;
    bool pressure = false;
    GroupId g_parent = kNoGroup;
    GroupId g_child = kNoGroup;
    GroupId g_sibling = kNoGroup;
    check_result(group_create(kSystemGroup, &g_parent) == WrcOk,
                 "group parent create");
    check_result(group_create(g_parent, &g_child) == WrcOk,
                 "group child create");
    check_result(group_create(g_parent, &g_sibling) == WrcOk,
                 "group sibling create");
    check_result(group_create(kNoGroup, &g_child) == WrcInvalidArgument,
                 "invalid group parent");
    check_result(group_create(kSystemGroup, nullptr) == WrcInvalidArgument,
                 "null group out");
    check_result(group_set_quota(g_parent, Kind::Memory, 6, kQuotaUnlimited) ==
                     WrcOk,
                 "group parent hard quota");
    check_result(group_set_quota(g_child, Kind::Memory, kQuotaUnlimited, 2) ==
                     WrcOk,
                 "group child soft quota");
    check_result(group_set_quota(static_cast<GroupId>(kMaxGroups), Kind::Memory,
                                 1, 1) == WrcInvalidArgument,
                 "invalid group quota");

    const OwnerId howner = owner_task(0x180);
    const OwnerId howner2 = owner_task(0x181);
    check_result(group_bind_owner(howner, g_child) == WrcOk,
                 "bind child owner");
    check_result(group_bind_owner(howner2, g_sibling) == WrcOk,
                 "bind sibling owner");
    GroupId bound_group = kNoGroup;
    check_result(owner_group(howner, &bound_group) == WrcOk &&
                     bound_group == g_child,
                 "owner group");

    check_result(charge(Kind::Memory, howner, 1) == WrcOk,
                 "charge group usage");
    check_result(group_usage(g_child, Kind::Memory, &used, nullptr, nullptr) ==
                         WrcOk &&
                     used == 1,
                 "charge child group");
    check_result(group_usage(g_parent, Kind::Memory, &used, nullptr,
                             nullptr) == WrcOk &&
                     used == 1,
                 "charge parent group");
    check_result(group_usage(kSystemGroup, Kind::Memory, &used, nullptr,
                             nullptr) == WrcOk &&
                     used == 1,
                 "charge system group");
    check_result(uncharge(Kind::Memory, howner, 1) == WrcOk,
                 "uncharge group usage");
    check_result(group_usage(g_parent, Kind::Memory, &used, nullptr,
                             nullptr) == WrcOk &&
                     used == 0,
                 "uncharge group usage restored");

    Handle h1 = kNoHandle;
    Handle h2 = kNoHandle;
    Handle h3 = kNoHandle;
    check_result(reserve(Request{Kind::Memory, howner, 3, 1}, &h1) == WrcOk,
                 "hierarchy reserve");
    check_result(group_usage(g_child, Kind::Memory, &used, &peak, &pressure) ==
                         WrcOk &&
                     used == 3 && peak == 3 && pressure,
                 "child usage and soft pressure");
    check_result(group_usage(g_parent, Kind::Memory, &used, &peak, nullptr) ==
                         WrcOk &&
                     used == 3 && peak == 3,
                 "parent aggregated usage");
    check_result(group_usage(kSystemGroup, Kind::Memory, &used, nullptr,
                             nullptr) == WrcOk &&
                     used == 3,
                 "system aggregated usage");

    check_result(reserve(Request{Kind::Memory, howner, 3, 2}, &h2) == WrcOk,
                 "hierarchy reserve second");
    check_result(group_usage(g_parent, Kind::Memory, &used, &peak, nullptr) ==
                         WrcOk &&
                     used == 6 && peak == 6,
                 "parent peak usage");
    check_result(reserve(Request{Kind::Memory, howner, 1, 3}, &h3) ==
                     WrcQuotaExceeded,
                 "parent hard limit rejects child");
    check_result(group_usage(g_child, Kind::Memory, &used, &peak, nullptr) ==
                         WrcOk &&
                     used == 6 && peak == 6,
                 "rejected reserve leaves usage");
    check_result(reserve(Request{Kind::Memory, howner2, 1, 4}, &h3) ==
                     WrcQuotaExceeded,
                 "sibling cannot bypass parent");
    check_result(group_usage(g_sibling, Kind::Memory, &used, &peak, nullptr) ==
                         WrcOk &&
                     used == 0 && peak == 0,
                 "sibling rejected by parent");
    check_result(group_bind_owner(howner, g_sibling) == WrcBadState,
                 "rebind owner with live usage");
    check_result(group_set_quota(g_child, Kind::Memory, 1, 2) ==
                     WrcInvalidArgument,
                 "lower hard limit below usage");
    check_result(group_destroy(g_parent) == WrcBadState,
                 "destroy parent with children");
    check_result(group_destroy(g_child) == WrcBadState,
                 "destroy group with usage");

    check_result(commit(h1, nullptr, nullptr) == WrcOk, "hierarchy commit");
    check_result(release(h1) == WrcOk, "hierarchy release");
    check_result(group_usage(g_child, Kind::Memory, &used, &peak, &pressure) ==
                         WrcOk &&
                     used == 3 && peak == 6 && pressure,
                 "release keeps peak and pressure");
    check_result(rollback(h2) == WrcOk, "hierarchy rollback");
    check_result(group_usage(g_child, Kind::Memory, &used, &peak, &pressure) ==
                         WrcOk &&
                     used == 0 && peak == 6 && !pressure,
                 "rollback clears pressure");
    check_result(group_usage(g_parent, Kind::Memory, &used, &peak, nullptr) ==
                         WrcOk &&
                     used == 0 && peak == 6,
                 "parent after release");
    check_result(group_usage(kSystemGroup, Kind::Memory, &used, nullptr,
                             nullptr) == WrcOk &&
                     used == 0,
                 "system after release");

    check_result(reserve(Request{Kind::Memory, howner2, 1, 5}, &h3) == WrcOk,
                 "sibling reserve after parent space");
    check_result(group_usage(g_parent, Kind::Memory, &used, &peak, nullptr) ==
                         WrcOk &&
                     used == 1 && peak == 6,
                 "parent counts sibling");
    check_result(rollback(h3) == WrcOk, "sibling rollback");

    check_result(group_set_quota(g_parent, Kind::Irq, 1, kQuotaUnlimited) ==
                     WrcOk,
                 "group irq quota");
    Handle irq1 = kNoHandle;
    Handle irq2 = kNoHandle;
    check_result(reserve(Request{Kind::Irq, howner, 1, 6}, &irq1) == WrcOk,
                 "group irq reserve");
    check_result(reserve(Request{Kind::Irq, howner, 1, 7}, &irq2) ==
                     WrcQuotaExceeded,
                 "group per-kind quota");
    check_result(group_usage(g_child, Kind::Memory, &used, nullptr, nullptr) ==
                         WrcOk &&
                     used == 0,
                 "memory unaffected by irq quota");
    check_result(rollback(irq1) == WrcOk, "group irq rollback");

    check_result(group_destroy(g_child) == WrcBadState,
                 "destroy bound group");
    check_result(group_bind_owner(howner, kSystemGroup) == WrcOk,
                 "rebind child owner to system");
    check_result(group_bind_owner(howner2, kSystemGroup) == WrcOk,
                 "rebind sibling owner to system");
    check_result(group_destroy(g_child) == WrcOk, "destroy child group");
    check_result(group_destroy(g_sibling) == WrcOk, "destroy sibling group");
    check_result(group_destroy(g_parent) == WrcOk, "destroy parent group");
    check_result(group_destroy(kSystemGroup) == WrcInvalidArgument,
                 "destroy system group");

    {
        GroupId pg = kNoGroup;
        check_result(group_create(kSystemGroup, &pg) == WrcOk,
                     "pressure group create");
        check_result(group_set_quota(pg, Kind::Memory, kQuotaUnlimited, 2) ==
                         WrcOk,
                     "pressure soft quota");
        const OwnerId powner = owner_task(0x1A0);
        check_result(group_bind_owner(powner, pg) == WrcOk,
                     "pressure owner bind");
        SubscriptionId sub = kNoSubscription;
        check_result(pressure_subscribe(pg, Kind::Memory, pressure_callback,
                                        nullptr, &sub) == WrcOk,
                     "pressure subscribe");
        check_result(pressure_subscribe(kNoGroup, Kind::Memory,
                                        pressure_callback, nullptr, &sub) ==
                         WrcInvalidArgument,
                     "invalid pressure group");
        check_result(pressure_subscribe(pg, Kind::Memory, nullptr, nullptr,
                                        &sub) == WrcInvalidArgument,
                     "null pressure callback");
        check_result(pressure_subscribe(pg, Kind::Memory, pressure_callback,
                                        nullptr, nullptr) ==
                         WrcInvalidArgument,
                     "null pressure out");

        g_pressure_calls = 0;
        g_pressure_state = false;
        g_pressure_reentry_ok = false;
        check_result(charge(Kind::Memory, powner, 2) == WrcOk,
                     "pressure below soft limit");
        check_result(g_pressure_calls == 0, "no pressure event below limit");
        check_result(charge(Kind::Memory, powner, 1) == WrcOk,
                     "pressure cross soft limit");
        check_result(g_pressure_calls == 1 && g_pressure_state &&
                         g_pressure_group == pg &&
                         g_pressure_kind == Kind::Memory &&
                         g_pressure_reentry_ok,
                     "pressure edge true and lock released");
        check_result(charge(Kind::Memory, powner, 1) == WrcOk,
                     "pressure above soft limit");
        check_result(g_pressure_calls == 1, "pressure edge is not repeated");
        check_result(uncharge(Kind::Memory, powner, 3) == WrcOk,
                     "pressure drop below soft limit");
        check_result(g_pressure_calls == 2 && !g_pressure_state &&
                         g_pressure_group == pg,
                     "pressure edge false");
        check_result(uncharge(Kind::Memory, powner, 1) == WrcOk,
                     "pressure drain");
        check_result(g_pressure_calls == 2, "no duplicate pressure clear");
        check_result(pressure_unsubscribe(sub) == WrcOk,
                     "pressure unsubscribe");
        check_result(pressure_unsubscribe(sub) == WrcStaleHandle,
                     "double pressure unsubscribe");
        check_result(pressure_unsubscribe(kNoSubscription) ==
                         WrcInvalidArgument,
                     "invalid pressure subscription");
        check_result(group_bind_owner(powner, kSystemGroup) == WrcOk,
                     "pressure owner unbind");
        check_result(group_destroy(pg) == WrcOk, "pressure group destroy");

        GroupId qg = kNoGroup;
        check_result(group_create(kSystemGroup, &qg) == WrcOk,
                     "quota pressure group create");
        const OwnerId qowner = owner_task(0x1A1);
        check_result(group_bind_owner(qowner, qg) == WrcOk,
                     "quota pressure owner bind");
        SubscriptionId qsub = kNoSubscription;
        check_result(pressure_subscribe(qg, Kind::Memory, pressure_callback,
                                        nullptr, &qsub) == WrcOk,
                     "quota pressure subscribe");
        check_result(charge(Kind::Memory, qowner, 1) == WrcOk,
                     "quota pressure charge");
        g_pressure_calls = 0;
        check_result(group_set_quota(qg, Kind::Memory, kQuotaUnlimited, 0) ==
                         WrcOk,
                     "quota pressure raise");
        check_result(g_pressure_calls == 1 && g_pressure_state,
                     "quota pressure event true");
        check_result(group_set_quota(qg, Kind::Memory, kQuotaUnlimited,
                                     kQuotaUnlimited) == WrcOk,
                     "quota pressure release");
        check_result(g_pressure_calls == 2 && !g_pressure_state,
                     "quota pressure event false");
        check_result(uncharge(Kind::Memory, qowner, 1) == WrcOk,
                     "quota pressure drain");
        check_result(group_bind_owner(qowner, kSystemGroup) == WrcOk,
                     "quota pressure owner unbind");
        check_result(pressure_unsubscribe(qsub) == WrcOk,
                     "quota pressure unsubscribe");
        check_result(group_destroy(qg) == WrcOk,
                     "quota pressure group destroy");

        GroupId dg = kNoGroup;
        check_result(group_create(kSystemGroup, &dg) == WrcOk,
                     "destroyed subscription group create");
        SubscriptionId dsub = kNoSubscription;
        check_result(pressure_subscribe(dg, Kind::Memory, pressure_callback,
                                        nullptr, &dsub) == WrcOk,
                     "destroyed subscription create");
        check_result(group_destroy(dg) == WrcOk,
                     "destroy group cancels subscription");
        g_pressure_calls = 0;
        check_result(pressure_unsubscribe(dsub) == WrcStaleHandle,
                     "destroyed subscription is stale");
        check_result(g_pressure_calls == 0,
                     "destroyed subscription not notified");
    }

    check_result(set_quota(Kind::Memory, kQuotaUnlimited, kQuotaUnlimited) ==
                     WrcOk,
                 "unlimited quota");
    Handle slots[kMaxResources];
    unsigned slot_count = 0;
    for (unsigned i = 0; i < kMaxResources; i++) {
        Handle slot = kNoHandle;
        if (reserve(Request{Kind::Memory, owner_a, 1, i}, &slot) != WrcOk) {
            break;
        }
        slots[slot_count++] = slot;
    }
    check_result(slot_count == kMaxResources, "resource capacity");
    Handle extra = kNoHandle;
    check_result(reserve(Request{Kind::Memory, owner_a, 1, 0}, &extra) ==
                     WrcNoFreeSlot,
                 "no free slot");
    for (unsigned i = 0; i < slot_count; i++) {
        (void)rollback(slots[i]);
    }
    check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 0,
                 "usage after capacity rollback");

    check_result(reserve(Request{Kind::Memory, owner_a, 1, 0}, &extra) == WrcOk,
                 "reserve before shutdown");
    check_result(shutdown() == WrcBadState, "shutdown with live resource");
    check_result(rollback(extra) == WrcOk, "rollback before shutdown");
    check_result(shutdown() == WrcOk, "shutdown");
    check_result(!ready(), "not ready after shutdown");

    check_result(init() == WrcOk, "re-init");
    check_result(set_quota(Kind::Memory, 4096, kConcOwnerLimit) == WrcOk,
                 "concurrency quota");
    GroupId conc_parent = kNoGroup;
    GroupId conc_children[kConcTasks];
    check_result(group_create(kSystemGroup, &conc_parent) == WrcOk,
                 "concurrency parent group");
    check_result(group_set_quota(conc_parent, Kind::Memory, kConcOwnerLimit,
                                 kQuotaUnlimited) == WrcOk,
                 "concurrency parent quota");
    for (unsigned i = 0; i < kConcTasks; i++) {
        conc_children[i] = kNoGroup;
        check_result(group_create(conc_parent, &conc_children[i]) == WrcOk,
                     "concurrency child group");
        check_result(group_bind_owner(owner_task(kConcOwnerBase + i),
                                      conc_children[i]) == WrcOk,
                     "concurrency bind owner");
    }

    g_conc_tasks = 0;
    g_conc_ready = 0;
    g_conc_commits = 0;
    static ConcArg conc_args[kConcTasks];
    memset(conc_args, 0, sizeof(conc_args));
    const unsigned long long create_flags = irq_save();
    for (unsigned i = 0; i < kConcTasks; i++) {
        conc_args[i].index = i;
        conc_args[i].owner = owner_task(kConcOwnerBase + i);
        wenkernel::sched::Task* task = wenkernel::sched::task_create_kernel(
            concurrent_entry, &conc_args[i], "wrc-conc", 0);
        if (task == nullptr) {
            continue;
        }
        task->is_thread = true;
        g_conc_tasks++;
    }
    irq_restore(create_flags);
    check_result(g_conc_tasks == kConcTasks, "concurrency task create");
    if (g_conc_tasks != 0) {
        wenkernel::sched::sched_start();
        uint64_t expected = static_cast<uint64_t>(g_conc_tasks) * kConcAttempts;
        if (expected > kConcOwnerLimit) {
            expected = kConcOwnerLimit;
        }
        check_result(g_conc_commits == expected, "concurrent reserve accounting");
        check_result(kind_usage(Kind::Memory, &used) == WrcOk && used == 0,
                     "usage after concurrent release");
        bool conc_owners_ok = true;
        for (unsigned i = 0; i < kConcTasks; i++) {
            const OwnerId owner = owner_task(kConcOwnerBase + i);
            conc_owners_ok =
                conc_owners_ok &&
                owner_usage(owner, Kind::Memory, &used) == WrcOk && used == 0 &&
                group_usage(conc_children[i], Kind::Memory, &used, nullptr,
                            nullptr) == WrcOk &&
                used == 0;
            conc_owners_ok =
                conc_owners_ok &&
                group_bind_owner(owner, kSystemGroup) == WrcOk;
        }
        check_result(conc_owners_ok,
                     "concurrent owner and child usage");
        check_result(group_usage(conc_parent, Kind::Memory, &used, &peak,
                                 &pressure) == WrcOk &&
                         used == 0 && peak == expected && !pressure,
                     "concurrent parent accounting");
        for (unsigned i = 0; i < kConcTasks; i++) {
            check_result(group_destroy(conc_children[i]) == WrcOk,
                         "destroy concurrency child group");
        }
        check_result(group_destroy(conc_parent) == WrcOk,
                     "destroy concurrency parent group");
    }
    check_result(shutdown() == WrcOk, "shutdown after concurrency");
    check_result(!ready(), "final not ready");

    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::wrc


/* ---------- 以下为原 kernel/res/wrc_account.cpp 主体（未改动） ---------- */

namespace wenkernel::wrc::account {

namespace {

bool s_enabled = false;

#if WENKERNEL_SELFTEST
bool check(bool condition, const char* what) {
    if (!condition) {
        serial_write_str("[wrc] account selftest fail: ");
        serial_write_str(what);
        serial_write_str("\r\n");
    }
    return condition;
}

bool test_irq_handler(unsigned, void*) {
    return true;
}

long test_blk_io(void*, uint64_t, void*, unsigned, bool) {
    return 0;
}

bool test_transmit(void*, const void*, unsigned) {
    return true;
}

const net::LinkOps kTestLinkOps = {test_transmit, nullptr};
#endif /* WENKERNEL_SELFTEST */

} // namespace

bool enabled() {
    return __atomic_load_n(&s_enabled, __ATOMIC_ACQUIRE);
}

bool enable() {
    if (enabled()) {
        return true;
    }
    if (!wrc::ready()) {
        return false;
    }

    const uint64_t used_bytes = mm::pmm_total_bytes() - mm::pmm_free_bytes();
    const uint64_t dma_bytes = mm::dma_total_bytes();
    if (used_bytes != 0 &&
        wrc::charge(Kind::Memory, kOwnerKernel, used_bytes) != WrcOk) {
        return false;
    }
    if (dma_bytes != 0 &&
        wrc::charge(Kind::Dma, kOwnerKernel, dma_bytes) != WrcOk) {
        (void)wrc::uncharge(Kind::Memory, kOwnerKernel, used_bytes);
        return false;
    }

    OwnerId irq_owners[arch::IRQ_MAX_GSI];
    unsigned irq_count = 0;
    for (unsigned gsi = 0; gsi < arch::IRQ_MAX_GSI; gsi++) {
        const OwnerId owner = arch::irq_owner(gsi);
        if (owner == kOwnerNone) {
            continue;
        }
        if (wrc::charge(Kind::Irq, owner, 1) != WrcOk) {
            for (unsigned i = 0; i < irq_count; i++) {
                (void)wrc::uncharge(Kind::Irq, irq_owners[i], 1);
            }
            (void)wrc::uncharge(Kind::Dma, kOwnerKernel, dma_bytes);
            (void)wrc::uncharge(Kind::Memory, kOwnerKernel, used_bytes);
            return false;
        }
        irq_owners[irq_count++] = owner;
    }

    const unsigned block_count = blk::blk_count();
    if (block_count != 0 &&
        wrc::charge(Kind::BlockDevice, kOwnerKernel, block_count) != WrcOk) {
        for (unsigned i = 0; i < irq_count; i++) {
            (void)wrc::uncharge(Kind::Irq, irq_owners[i], 1);
        }
        (void)wrc::uncharge(Kind::Dma, kOwnerKernel, dma_bytes);
        (void)wrc::uncharge(Kind::Memory, kOwnerKernel, used_bytes);
        return false;
    }

    const unsigned interface_count = net::if_count();
    if (interface_count != 0 &&
        wrc::charge(Kind::NetworkPort, kOwnerKernel, interface_count) !=
            WrcOk) {
        if (block_count != 0) {
            (void)wrc::uncharge(Kind::BlockDevice, kOwnerKernel,
                                block_count);
        }
        for (unsigned i = 0; i < irq_count; i++) {
            (void)wrc::uncharge(Kind::Irq, irq_owners[i], 1);
        }
        (void)wrc::uncharge(Kind::Dma, kOwnerKernel, dma_bytes);
        (void)wrc::uncharge(Kind::Memory, kOwnerKernel, used_bytes);
        return false;
    }

    __atomic_store_n(&s_enabled, true, __ATOMIC_RELEASE);
    return true;
}

bool memory_alloc(uint64_t bytes) {
    if (!enabled() || bytes == 0) {
        return true;
    }
    const Status status = wrc::charge(Kind::Memory, kOwnerKernel, bytes);
    return status == WrcOk || status == WrcNotInitialized;
}

void memory_free(uint64_t bytes) {
    if (!enabled() || bytes == 0) {
        return;
    }
    (void)wrc::uncharge(Kind::Memory, kOwnerKernel, bytes);
}

void task_created(sched::Task* task) {
    if (!enabled() || task == nullptr || task->is_idle) {
        return;
    }
    if (wrc::charge(Kind::Task, owner_task(static_cast<uint32_t>(task->pid)),
                    1) == WrcOk) {
        task->wrc_task_charged = true;
    }
}

void task_destroyed(sched::Task* task) {
    if (task == nullptr) {
        return;
    }
    if (task->wrc_cpu_ticks != 0) {
        (void)wrc::uncharge(Kind::Cpu,
                            owner_task(static_cast<uint32_t>(task->pid)),
                            task->wrc_cpu_ticks);
        task->wrc_cpu_ticks = 0;
    }
    if (task->wrc_task_charged) {
        (void)wrc::uncharge(Kind::Task,
                            owner_task(static_cast<uint32_t>(task->pid)), 1);
        task->wrc_task_charged = false;
    }
    task->wrc_cpu_budget_exceeded = false;
}

void cpu_tick(sched::Task* task) {
    if (!enabled() || task == nullptr || task->is_idle) {
        return;
    }
    const OwnerId owner = owner_task(static_cast<uint32_t>(task->pid));
    const Status status = wrc::charge(Kind::Cpu, owner, 1);
    if (status == WrcOk) {
        task->wrc_cpu_ticks++;
    } else if (status == WrcQuotaExceeded) {
        task->wrc_cpu_budget_exceeded = true;
    }
}

void fd_allocated() {
    if (!enabled()) {
        return;
    }
    (void)wrc::charge(Kind::FileDescriptor, kOwnerKernel, 1);
}

void fd_released() {
    if (!enabled()) {
        return;
    }
    (void)wrc::uncharge(Kind::FileDescriptor, kOwnerKernel, 1);
}

bool dma_alloc(uint64_t bytes, OwnerId owner, uint64_t device) {
    (void)device;
    if (!enabled() || bytes == 0) {
        return true;
    }
    if (owner == kOwnerNone) {
        owner = kOwnerKernel;
    }
    return wrc::charge(Kind::Dma, owner, bytes) == WrcOk;
}

void dma_free(uint64_t bytes, OwnerId owner) {
    if (!enabled() || bytes == 0) {
        return;
    }
    if (owner == kOwnerNone) {
        owner = kOwnerKernel;
    }
    (void)wrc::uncharge(Kind::Dma, owner, bytes);
}

bool irq_acquired(OwnerId owner) {
    if (!enabled()) {
        return true;
    }
    if (owner == kOwnerNone) {
        owner = kOwnerKernel;
    }
    return wrc::charge(Kind::Irq, owner, 1) == WrcOk;
}

void irq_released(OwnerId owner) {
    if (!enabled()) {
        return;
    }
    if (owner == kOwnerNone) {
        owner = kOwnerKernel;
    }
    (void)wrc::uncharge(Kind::Irq, owner, 1);
}

bool block_registered() {
    if (!enabled()) {
        return true;
    }
    return wrc::charge(Kind::BlockDevice, kOwnerKernel, 1) == WrcOk;
}

void block_unregistered() {
    if (!enabled()) {
        return;
    }
    (void)wrc::uncharge(Kind::BlockDevice, kOwnerKernel, 1);
}

bool net_interface_registered() {
    if (!enabled()) {
        return true;
    }
    return wrc::charge(Kind::NetworkPort, kOwnerKernel, 1) == WrcOk;
}

void net_interface_unregistered() {
    if (!enabled()) {
        return;
    }
    (void)wrc::uncharge(Kind::NetworkPort, kOwnerKernel, 1);
}

Status set_cpu_budget(uint64_t global_ticks, uint64_t owner_ticks) {
    return wrc::set_quota(Kind::Cpu, global_ticks, owner_ticks);
}

Status cpu_usage(OwnerId owner, uint64_t* ticks) {
    return wrc::owner_usage(owner, Kind::Cpu, ticks);
}

bool cpu_budget_exceeded(const sched::Task* task) {
    return task != nullptr && task->wrc_cpu_budget_exceeded;
}

#if WENKERNEL_SELFTEST
bool selftest() {
    bool ok = true;
    const auto check_result = [&ok](bool condition, const char* what) {
        ok = check(condition, what) && ok;
    };

    check_result(enabled(), "hooks enabled");
    if (!enabled()) {
        return false;
    }

    uint64_t memory_before = 0;
    uint64_t memory_after = 0;
    check_result(wrc::kind_usage(Kind::Memory, &memory_before) == WrcOk,
                 "memory baseline");
    const uint64_t page = mm::pmm_alloc_pages(0);
    check_result(page != 0, "memory hook allocation");
    check_result(wrc::kind_usage(Kind::Memory, &memory_after) == WrcOk &&
                     memory_after == memory_before + WENKERNEL_PAGE_SIZE,
                 "memory alloc accounted");
    if (page != 0) {
        mm::pmm_release_pages(page, 0);
        uint64_t restored = 0;
        check_result(wrc::kind_usage(Kind::Memory, &restored) == WrcOk &&
                         restored == memory_before,
                     "memory free unaccounted");
    }

    uint64_t fd_before = 0;
    uint64_t fd_now = 0;
    check_result(wrc::kind_usage(Kind::FileDescriptor, &fd_before) == WrcOk,
                 "fd baseline");
    fd_allocated();
    fd_allocated();
    check_result(wrc::kind_usage(Kind::FileDescriptor, &fd_now) == WrcOk &&
                     fd_now == fd_before + 2,
                 "fd install accounted");
    fd_released();
    check_result(wrc::kind_usage(Kind::FileDescriptor, &fd_now) == WrcOk &&
                     fd_now == fd_before + 1,
                 "fd release partial");
    fd_released();
    check_result(wrc::kind_usage(Kind::FileDescriptor, &fd_now) == WrcOk &&
                     fd_now == fd_before,
                 "fd release restored");

    sched::Task fake{};
    fake.pid = 0x7FFF0001ULL;
    const OwnerId owner = owner_task(static_cast<uint32_t>(fake.pid));
    uint64_t owner_ticks = 0;
    uint64_t owner_tasks = 0;
    task_created(&fake);
    check_result(wrc::owner_usage(owner, Kind::Task, &owner_tasks) == WrcOk &&
                     owner_tasks == 1,
                 "task object accounted");
    check_result(set_cpu_budget(kQuotaUnlimited, 2) == WrcOk,
                 "cpu budget set");
    for (unsigned i = 0; i < 3; i++) {
        cpu_tick(&fake);
    }
    check_result(fake.wrc_cpu_ticks == 2 && cpu_budget_exceeded(&fake),
                 "cpu budget boundary");
    check_result(cpu_usage(owner, &owner_ticks) == WrcOk && owner_ticks == 2,
                 "cpu usage accounted");
    task_destroyed(&fake);
    check_result(wrc::owner_usage(owner, Kind::Task, &owner_tasks) == WrcOk &&
                     owner_tasks == 0,
                 "task object unaccounted");
    check_result(cpu_usage(owner, &owner_ticks) == WrcOk && owner_ticks == 0,
                 "cpu usage unaccounted");
    check_result(set_cpu_budget(kQuotaUnlimited, kQuotaUnlimited) == WrcOk,
                 "cpu budget restore");

    uint64_t dma_before = 0;
    check_result(wrc::kind_usage(Kind::Dma, &dma_before) == WrcOk,
                 "dma baseline");
    const OwnerId dma_owner = owner_driver(0xA1);
    mm::DmaBuffer dbuf{};
    check_result(mm::dma_alloc_owned(8192, dma_owner, 0xDEAD, &dbuf),
                 "dma owned allocation");
    check_result(dbuf.owner == dma_owner && dbuf.device == 0xDEAD,
                 "dma owner and device tracked");
    uint64_t dma_used = 0;
    check_result(wrc::kind_usage(Kind::Dma, &dma_used) == WrcOk &&
                     dma_used == dma_before + dbuf.size,
                 "dma allocation accounted");
    check_result(mm::dma_acquire(&dbuf), "dma acquire");
    check_result(!mm::dma_free(&dbuf),
                 "dma free refused while device may access");
    check_result(wrc::kind_usage(Kind::Dma, &dma_used) == WrcOk &&
                     dma_used == dma_before + dbuf.size,
                 "refused dma free keeps accounting");
    mm::dma_release(&dbuf);

    uint64_t memory_before_fail = 0;
    check_result(wrc::kind_usage(Kind::Memory, &memory_before_fail) == WrcOk,
                 "dma failure memory baseline");
    check_result(wrc::set_quota(Kind::Dma, dma_used, kQuotaUnlimited) == WrcOk,
                 "dma quota set");
    mm::DmaBuffer dma_fail{};
    check_result(!mm::dma_alloc_owned(8192, dma_owner, 0xDEAD, &dma_fail),
                 "dma quota failure");
    uint64_t memory_after_fail = 0;
    check_result(wrc::kind_usage(Kind::Memory, &memory_after_fail) == WrcOk &&
                     memory_after_fail == memory_before_fail,
                 "failed dma alloc rolls back memory");
    check_result(wrc::kind_usage(Kind::Dma, &dma_used) == WrcOk &&
                     dma_used == dma_before + dbuf.size,
                 "failed dma alloc leaves accounting");
    check_result(wrc::set_quota(Kind::Dma, kQuotaUnlimited,
                                kQuotaUnlimited) == WrcOk,
                 "dma quota restore");
    check_result(mm::dma_free(&dbuf), "dma free after quiesce");
    check_result(wrc::kind_usage(Kind::Dma, &dma_used) == WrcOk &&
                     dma_used == dma_before,
                 "dma free unaccounted");

    uint64_t irq_before = 0;
    check_result(wrc::kind_usage(Kind::Irq, &irq_before) == WrcOk,
                 "irq baseline");
    unsigned free_gsi = arch::IRQ_MAX_GSI;
    for (unsigned gsi = 3; gsi < arch::IRQ_MAX_GSI; gsi++) {
        if (arch::irq_owner(gsi) == kOwnerNone) {
            free_gsi = gsi;
            break;
        }
    }
    check_result(free_gsi < arch::IRQ_MAX_GSI, "irq free gsi");
    const OwnerId irq_owner_id = owner_driver(0xA2);
    if (free_gsi < arch::IRQ_MAX_GSI) {
        check_result(arch::irq_request_owned(free_gsi, 0, test_irq_handler,
                                             nullptr, "wrc-test",
                                             irq_owner_id),
                     "irq owned request");
        check_result(arch::irq_owner(free_gsi) == irq_owner_id,
                     "irq owner tracked");
        uint64_t irq_used = 0;
        check_result(wrc::kind_usage(Kind::Irq, &irq_used) == WrcOk &&
                         irq_used == irq_before + 1,
                     "irq request accounted");
        check_result(arch::irq_free(free_gsi), "irq free");
        check_result(wrc::kind_usage(Kind::Irq, &irq_used) == WrcOk &&
                         irq_used == irq_before,
                     "irq free unaccounted");

        check_result(wrc::set_quota(Kind::Irq, irq_before, kQuotaUnlimited) ==
                         WrcOk,
                     "irq quota set");
        check_result(!arch::irq_request_owned(free_gsi, 0, test_irq_handler,
                                              nullptr, "wrc-test",
                                              irq_owner_id),
                     "irq quota failure");
        check_result(arch::irq_owner(free_gsi) == kOwnerNone,
                     "irq quota failure leaves slot free");
        check_result(wrc::kind_usage(Kind::Irq, &irq_used) == WrcOk &&
                         irq_used == irq_before,
                     "irq quota failure leaves accounting");
        check_result(wrc::set_quota(Kind::Irq, kQuotaUnlimited,
                                    kQuotaUnlimited) == WrcOk,
                     "irq quota restore");
    }

    uint64_t block_before = 0;
    check_result(wrc::kind_usage(Kind::BlockDevice, &block_before) == WrcOk,
                 "block baseline");
    const unsigned block_count_before = blk::blk_count();
    const int block_index =
        blk::blk_register("wrc-test", 8, blk::kSectorSize, test_blk_io,
                          nullptr);
    check_result(block_index >= 0, "block registration");
    uint64_t block_used = 0;
    check_result(wrc::kind_usage(Kind::BlockDevice, &block_used) == WrcOk &&
                     block_used == block_before + 1,
                 "block registration accounted");
    if (block_index >= 0) {
        blk::blk_unregister(static_cast<unsigned>(block_index));
    }
    check_result(wrc::kind_usage(Kind::BlockDevice, &block_used) == WrcOk &&
                     block_used == block_before,
                 "block unregister unaccounted");
    check_result(blk::blk_count() == block_count_before,
                 "block unregister restores count");

    check_result(wrc::set_quota(Kind::BlockDevice, block_before,
                                kQuotaUnlimited) == WrcOk,
                 "block quota set");
    check_result(blk::blk_register("wrc-test", 8, blk::kSectorSize,
                                   test_blk_io, nullptr) < 0,
                 "block quota failure");
    check_result(wrc::kind_usage(Kind::BlockDevice, &block_used) == WrcOk &&
                     block_used == block_before,
                 "block quota failure leaves accounting");
    check_result(blk::blk_count() == block_count_before,
                 "block quota failure leaves count");
    check_result(wrc::set_quota(Kind::BlockDevice, kQuotaUnlimited,
                                kQuotaUnlimited) == WrcOk,
                 "block quota restore");

    uint64_t net_before = 0;
    check_result(wrc::kind_usage(Kind::NetworkPort, &net_before) == WrcOk,
                 "network baseline");
    const unsigned net_count_before = net::if_count();
    const net::MacAddress test_mac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x99}};
    const int net_index = net::if_register("wrc0", test_mac, 1500, false,
                                           &kTestLinkOps, nullptr);
    check_result(net_index >= 0, "network interface registration");
    uint64_t net_used = 0;
    check_result(wrc::kind_usage(Kind::NetworkPort, &net_used) == WrcOk &&
                     net_used == net_before + 1,
                 "network interface accounted");
    if (net_index >= 0) {
        net::if_unregister(static_cast<unsigned>(net_index));
    }
    check_result(wrc::kind_usage(Kind::NetworkPort, &net_used) == WrcOk &&
                     net_used == net_before,
                 "network interface unaccounted");
    check_result(net::if_count() == net_count_before,
                 "network unregister restores count");

    check_result(wrc::set_quota(Kind::NetworkPort, net_before,
                                kQuotaUnlimited) == WrcOk,
                 "network quota set");
    check_result(net::if_register("wrc0", test_mac, 1500, false,
                                  &kTestLinkOps, nullptr) < 0,
                 "network quota failure");
    check_result(wrc::kind_usage(Kind::NetworkPort, &net_used) == WrcOk &&
                     net_used == net_before,
                 "network quota failure leaves accounting");
    check_result(net::if_count() == net_count_before,
                 "network quota failure leaves count");
    check_result(wrc::set_quota(Kind::NetworkPort, kQuotaUnlimited,
                                kQuotaUnlimited) == WrcOk,
                 "network quota restore");

    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::wrc::account


/* ---------- 模块入口：安装 ops ---------- */

static const wenkernel_wrc_modops kWrcModOps = {
    wenkernel::wrc::init,
    wenkernel::wrc::shutdown,
    wenkernel::wrc::ready,
    wenkernel::wrc::set_quota,
    wenkernel::wrc::reserve,
    wenkernel::wrc::charge,
    wenkernel::wrc::uncharge,
    wenkernel::wrc::commit,
    wenkernel::wrc::rollback,
    wenkernel::wrc::release,
    wenkernel::wrc::query,
    wenkernel::wrc::kind_usage,
    wenkernel::wrc::owner_usage,
    wenkernel::wrc::group_create,
    wenkernel::wrc::group_destroy,
    wenkernel::wrc::group_set_quota,
    wenkernel::wrc::group_bind_owner,
    wenkernel::wrc::group_usage,
    wenkernel::wrc::owner_group,
    wenkernel::wrc::pressure_subscribe,
    wenkernel::wrc::pressure_unsubscribe,
#if WENKERNEL_SELFTEST
    wenkernel::wrc::selftest,
#else
    nullptr,
#endif
    wenkernel::wrc::account::enable,
    wenkernel::wrc::account::enabled,
    wenkernel::wrc::account::memory_alloc,
    wenkernel::wrc::account::memory_free,
    wenkernel::wrc::account::task_created,
    wenkernel::wrc::account::task_destroyed,
    wenkernel::wrc::account::cpu_tick,
    wenkernel::wrc::account::fd_allocated,
    wenkernel::wrc::account::fd_released,
    wenkernel::wrc::account::dma_alloc,
    wenkernel::wrc::account::dma_free,
    wenkernel::wrc::account::irq_acquired,
    wenkernel::wrc::account::irq_released,
    wenkernel::wrc::account::block_registered,
    wenkernel::wrc::account::block_unregistered,
    wenkernel::wrc::account::net_interface_registered,
    wenkernel::wrc::account::net_interface_unregistered,
    wenkernel::wrc::account::set_cpu_budget,
    wenkernel::wrc::account::cpu_usage,
    wenkernel::wrc::account::cpu_budget_exceeded,
#if WENKERNEL_SELFTEST
    wenkernel::wrc::account::selftest,
#else
    nullptr,
#endif
};

static int wrc_mod_init(void) {
    return wenkernel_wrc_modops_install(&kWrcModOps) == 0 ? 0 : -5;
}

static void wrc_mod_exit(void) {
    (void)wenkernel_wrc_modops_install(nullptr);
}

WENKERNEL_MODULE_DEFINE("wrc", "1.1", wrc_mod_init, wrc_mod_exit);


