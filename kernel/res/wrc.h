/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_RES_WRC_H
#define WENKERNEL_KERNEL_RES_WRC_H

#include <stdint.h>



namespace wenkernel::wrc {

constexpr unsigned kMaxResources = 64;
constexpr unsigned kMaxOwners = 128;
constexpr unsigned kKindCount = 10;
constexpr uint64_t kQuotaUnlimited = ~0ULL;

enum class Kind : uint16_t {
    Memory = 1,
    Dma = 2,
    Irq = 3,
    PciBar = 4,
    BlockDevice = 5,
    Task = 6,
    FileDescriptor = 7,
    NetworkPort = 8,
    Other = 9,
    Cpu = 10,
};

enum class State : uint8_t {
    Free = 0,
    Reserved = 1,
    Committed = 2,
};

enum Status : int32_t {
    WrcOk = 0,
    WrcNotInitialized = -1,
    WrcAlreadyInitialized = -2,
    WrcInvalidArgument = -3,
    WrcNoFreeSlot = -4,
    WrcQuotaExceeded = -5,
    WrcStaleHandle = -6,
    WrcBadState = -7,
};

using OwnerId = uint64_t;

constexpr OwnerId kOwnerNone = 0;
constexpr OwnerId kOwnerKernel = 1ULL << 32;

constexpr OwnerId owner_task(uint32_t pid) { return (2ULL << 32) | pid; }
constexpr OwnerId owner_driver(uint32_t id) { return (3ULL << 32) | id; }
constexpr OwnerId owner_module(uint32_t id) { return (4ULL << 32) | id; }

using GroupId = uint32_t;

constexpr GroupId kSystemGroup = 0;
constexpr GroupId kNoGroup = 0xFFFFFFFFu;
constexpr unsigned kMaxGroups = 16;

struct Handle {
    uint32_t slot;
    uint32_t generation;
};

constexpr Handle kNoHandle = {0xFFFFFFFFu, 0};

struct Request {
    Kind kind;
    OwnerId owner;
    uint64_t amount;
    uint64_t tag;
};

struct Info {
    Kind kind;
    State state;
    OwnerId owner;
    uint64_t amount;
    uint64_t tag;
    uint32_t generation;
};

using ReleaseFn = void (*)(void* ctx);

Status init();
Status shutdown();
bool ready();

Status set_quota(Kind kind, uint64_t global_limit, uint64_t owner_limit);
Status reserve(const Request& request, Handle* out);
/*
 * 计数器式记账：不占用资源槽，用于页/字节、CPU tick、对象计数这类
 * 长生命周期且数量远大于 64 的用量。charge 与 reserve 一样检查全局、
 * 所有者与组树硬限制；uncharge 撤销同额用量（不足时按 0 处理）。
 */
Status charge(Kind kind, OwnerId owner, uint64_t amount);
Status uncharge(Kind kind, OwnerId owner, uint64_t amount);
Status commit(Handle handle, ReleaseFn release_fn, void* release_ctx);
Status rollback(Handle handle);
Status release(Handle handle);
Status query(Handle handle, Info* out);

Status kind_usage(Kind kind, uint64_t* global_used);
Status owner_usage(OwnerId owner, Kind kind, uint64_t* used);

/*
 * 层级资源组。
 *
 * 根组固定为 kSystemGroup（system），进程/驱动/模块所有者默认挂在根组，
 * 可通过 group_bind_owner 绑定到更具体的组。组树只能由 create 向下生长，
 * 子组用量始终同时计入所有祖先组。
 *
 * 每类资源分别维护 hard_limit 与 soft_limit：
 *   - hard_limit 是准入上限，reserve 超出时返回 WrcQuotaExceeded；
 *   - soft_limit 只触发压力标记 pressure，不拒绝 reserve；
 *   - 两者均可设为 kQuotaUnlimited 表示不限制。
 */
Status group_create(GroupId parent, GroupId* out);
Status group_destroy(GroupId group);
Status group_set_quota(GroupId group, Kind kind, uint64_t hard_limit,
                       uint64_t soft_limit);
Status group_bind_owner(OwnerId owner, GroupId group);
Status group_usage(GroupId group, Kind kind, uint64_t* used, uint64_t* peak,
                   bool* pressure);
Status owner_group(OwnerId owner, GroupId* out);

/*
 * 资源压力通知。
 *
 * 订阅某个组在某个资源类型上的 pressure 边沿：用量首次超过软限制时以
 * pressured=true 调用一次，回落到软限制以内时以 false 调用一次；持续
 * 高于/低于阈值不会重复通知。回调在触发本次状态变化的调用者上下文中
 * 同步执行，WRC 全局锁已释放，因此回调内可安全重入 WRC；回调不得睡眠，
 * 也不能假设自己处于任务上下文。组被销毁时其订阅自动失效。
 */
constexpr unsigned kMaxPressureSubscriptions = 16;
using SubscriptionId = uint32_t;
constexpr SubscriptionId kNoSubscription = 0;
using PressureFn = void (*)(GroupId group, Kind kind, bool pressured, void* ctx);

Status pressure_subscribe(GroupId group, Kind kind, PressureFn fn, void* ctx,
                          SubscriptionId* out);
Status pressure_unsubscribe(SubscriptionId id);

bool selftest();

} // namespace wenkernel::wrc

#endif /* WENKERNEL_KERNEL_RES_WRC_H */

