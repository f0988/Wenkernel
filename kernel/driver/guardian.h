/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_DRIVER_GUARDIAN_H
#define WENKERNEL_KERNEL_DRIVER_GUARDIAN_H

#include <stdint.h>

/*
 * Driver Guardian：WenKernel 原生驱动生命周期与资源守护。
 *
 * 设计边界：
 *   - Guardian 只管理主动接入的驱动实例，不接管任意内核异常，也不能修复
 *     驱动对内核内存的任意破坏。
 *   - 资源必须由驱动在真正获取后显式登记；失败/卸载时 Guardian 按登记
 *     逆序调用释放回调，回调在 Guardian 锁外执行且每个资源最多一次。
 *   - 设备级隔离依赖驱动提供的 reset 回调；无 reset 或重试耗尽时明确把
 *     驱动标记为 Failed/isolated，不再自动重试。
 *
 * 完整约束见 docs/driver_guardian.md。
 */

namespace wenkernel::guardian {

constexpr unsigned kMaxDrivers = 64;
constexpr unsigned kMaxResources = 16;
constexpr unsigned kMaxFaults = 16;
constexpr unsigned kMaxName = 24;
constexpr unsigned kMaxDetail = 32;
constexpr unsigned kMaxResets = 1;

/* Handle 编码为 (generation << 16) | (index + 1)，0 为无效值。 */
using Handle = uint32_t;
constexpr Handle kInvalidHandle = 0;

enum class State : uint8_t {
    Empty = 0,
    Registered = 1,
    Initialized = 2,
    Started = 3,
    Stopped = 4,
    Failed = 5,
    Unloaded = 6,
};

enum class ResourceKind : uint8_t {
    Irq = 1,
    Dma = 2,
    IoRegion = 3,
    Memory = 4,
    WorkQueue = 5,
    DeviceHandle = 6,
    Other = 7,
};

enum class FaultKind : uint8_t {
    None = 0,
    InitFailed = 1,
    StartFailed = 2,
    Timeout = 3,
    ErrorReturn = 4,
    DeviceLost = 5,
    DuplicateInterrupt = 6,
    ResetFailed = 7,
};

using ReleaseFn = void (*)(void* ctx);

struct Ops {
    bool (*init)(void* ctx);
    bool (*start)(void* ctx);
    void (*stop)(void* ctx);
    bool (*reset)(void* ctx);
    void (*unload)(void* ctx);
};

struct Fault {
    FaultKind kind;
    long code;
    unsigned long long tick;
    char detail[kMaxDetail];
};

struct Status {
    char name[kMaxName];
    State state;
    bool isolated;
    unsigned resources;
    unsigned faults;
    unsigned resets;
    unsigned long long last_activity;
    unsigned long long timeout_ticks;
};

/* 注册驱动实例（仅记录状态，不调用任何驱动回调）。 */
Handle register_driver(const char* name, const Ops& ops, void* ctx);
bool init(Handle handle);
/* 与 init 相同，但把「init 回调返回 false」按设备缺席处理：不记 fault、
 * 不进入 Failed/isolated。给 absent_ok 驱动用（IDE 空通道、NVMe 无
 * namespace）——它们的 probe 失败是"没有设备"，不是故障。 */
bool init_absent_ok(Handle handle);
bool start(Handle handle);
bool stop(Handle handle);
/* 显式设备级重置；每个实例最多成功 kMaxResets 次，失败即 Failed。 */
bool reset(Handle handle);
/* 停止（若在运行）、调用 unload 回调并逆序释放剩余资源。 */
bool unload(Handle handle);

/* 驱动在资源真正获取后登记；失败时返回 false，调用方应自行回收本次资源。
 * 相同 (kind, tag) 已登记时返回 true 且不重复登记，手动/自动登记可共存。 */
bool add_resource(Handle handle, ResourceKind kind, uint64_t tag,
                  ReleaseFn release, void* ctx);
/* 逆序释放该实例登记的全部资源，返回释放条目数。 */
unsigned release_all(Handle handle);

/*
 * 资源自动登记上下文。
 *
 * 设备模型在调用驱动的 probe/start 前 push_context，调用后 pop_context；
 * DMA/IRQ/块设备/网络接口等公共资源分配 API 在成功时查询 current_handle()
 * 并把资源登记到当前驱动。这样驱动无需逐个调用 add_resource，probe 失败
 * 或卸载时由 Guardian 统一逆序回收。
 *
 * 上下文只覆盖探测/启动窗口，运行期分配（例如按帧申请 DMA）不会自动登记；
 * 需要长期跟踪的运行期资源仍显式 add_resource。当前为单核实现，栈深 4
 * 仅用于兼容 probe 内嵌套打开设备的场景。
 */
constexpr unsigned kMaxContextDepth = 4;

void push_context(Handle handle, uint64_t wrc_owner);
void pop_context();
Handle current_handle();
/* 当前驱动的 WRC owner；无上下文时返回 kOwnerKernel 由调用方决定。 */
uint64_t current_owner();
/* 把资源登记到当前驱动上下文；无上下文返回 false（资源归属调用方）。 */
bool track_resource(ResourceKind kind, uint64_t tag, ReleaseFn release,
                    void* ctx);

/* 记录可观测故障；不自动改变状态。 */
bool report_fault(Handle handle, FaultKind kind, long code, const char* detail);
/* 记录故障后尝试一次有界 reset；成功返回 true，失败/耗尽返回 false。 */
bool recover(Handle handle);

bool set_timeout(Handle handle, unsigned long long timeout_ticks);
bool note_progress(Handle handle);
/* 按调用方提供的单调 tick 检查超时；超时后尝试 recover。 */
bool check_timeout(Handle handle, unsigned long long now_ticks);

State state(Handle handle);
bool status(Handle handle, Status* out);
bool fault_at(Handle handle, unsigned index, Fault* out);
unsigned count();
Handle handle_at(unsigned index);

const char* state_name(State state);
const char* resource_name(ResourceKind kind);
const char* fault_name(FaultKind kind);
void log_summary();

/*
 * 模块化（M9.13）：Guardian 实现位于可加载模块 modules/guardian_mod.cpp，
 * 核心侧为 trampoline。active() 返回 ops 是否已安装——模块未加载时所有
 * 守护 API 走降级路径（返回失败/空），设备模型退回无守护直接 probe。
 */
bool active();

/* 覆盖初始化失败逆序回收、正常卸载、超时/重置耗尽与真实 DMA 回收。 */
bool selftest();

} // namespace wenkernel::guardian

#endif /* WENKERNEL_KERNEL_DRIVER_GUARDIAN_H */

