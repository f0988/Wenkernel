/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Driver Guardian 模块化实现（M9.13，由 kernel/driver/guardian.cpp 迁移）。
 *
 * 本文件按模块约束编译（ET_REL、-mcmodel=large），主体与原实现一致；
 * 对核心符号的引用经 kallsyms 解析，统一走 extern "C" 桥：
 *   - 串口/memcpy/memset 为 C 符号，直接调用；
 *   - wenkernel::time::timer_ticks 与 wenkernel::mm::dma_* 由下方 namespace
 *     shim 转发到 wenkernel_mod_* 桥（实现见 kernel/init/modexport.cpp）。
 * 核心侧调用经 kernel/driver/guardian.cpp 的 trampoline 与
 * wenkernel_guardian_modops_install 安装的 ops 表进入本模块。
 */

#include "kernel/driver/guardian.h"
#include "kernel/driver/guardian_mod.h"
#include "modules/wenkernel_module.h"

#include "config/build.h"
#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/res/wrc.h"
#include "kernel/time/timer.h"

/* ---------- 核心符号桥（kallsyms 按名解析） ---------- */

extern "C" {
unsigned long long wenkernel_mod_timer_ticks(void);
bool wenkernel_mod_dma_alloc(unsigned long long bytes, wenkernel::mm::DmaBuffer* out);
bool wenkernel_mod_dma_free(wenkernel::mm::DmaBuffer* buffer);
unsigned long long wenkernel_mod_dma_total_bytes(void);
}

/* namespace shim：把主体代码对核心的调用重定向到桥。
 * 签名与 kernel/time/timer.h、kernel/mm/dma.h 的声明一致。 */
namespace wenkernel::time {
unsigned long long timer_ticks() {
    return wenkernel_mod_timer_ticks();
}
} // namespace wenkernel::time

namespace wenkernel::mm {
bool dma_alloc(uint64_t bytes, DmaBuffer* out) {
    return wenkernel_mod_dma_alloc(bytes, out);
}
bool dma_free(DmaBuffer* buffer) {
    return wenkernel_mod_dma_free(buffer);
}
uint64_t dma_total_bytes() {
    return wenkernel_mod_dma_total_bytes();
}
} // namespace wenkernel::mm

namespace wenkernel::guardian {

namespace {

struct ContextEntry {
    Handle handle;
    uint64_t owner;
};

ContextEntry s_context[kMaxContextDepth] = {};
unsigned s_context_depth = 0;

struct Resource {
    bool used;
    ResourceKind kind;
    uint64_t tag;
    ReleaseFn release;
    void* ctx;
};

struct DriverSlot {
    bool used;
    char name[kMaxName];
    Ops ops;
    void* ctx;
    State state;
    bool isolated;
    unsigned generation;
    Resource resources[kMaxResources];
    Fault faults[kMaxFaults];
    unsigned fault_count;
    unsigned fault_next;
    unsigned resets;
    unsigned long long last_activity;
    unsigned long long timeout_ticks;
};

DriverSlot s_slots[kMaxDrivers] = {};

inline unsigned long long irq_save_disable() {
    unsigned long long flags;
    __asm__ volatile("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

inline void irq_restore(unsigned long long flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

void copy_string(char* dst, unsigned cap, const char* src) {
    if (dst == nullptr || cap == 0) {
        return;
    }
    unsigned n = 0;
    if (src != nullptr) {
        while (n + 1 < cap && src[n] != '\0') {
            n++;
        }
        if (n > 0) {
            memcpy(dst, src, n);
        }
    }
    dst[n] = '\0';
}

Handle make_handle(unsigned index, unsigned generation) {
    return ((generation & 0xFFFFu) << 16) | (index + 1);
}

DriverSlot* resolve_locked(Handle handle) {
    if (handle == kInvalidHandle) {
        return nullptr;
    }
    const unsigned index = (handle & 0xFFFFu) - 1;
    if (index >= kMaxDrivers) {
        return nullptr;
    }
    DriverSlot& slot = s_slots[index];
    if (!slot.used || ((handle >> 16) & 0xFFFFu) != slot.generation) {
        return nullptr;
    }
    return &slot;
}

void record_fault_locked(DriverSlot& slot, FaultKind kind, long code,
                         const char* detail) {
    Fault& fault = slot.faults[slot.fault_next];
    fault = Fault{};
    fault.kind = kind;
    fault.code = code;
    fault.tick = wenkernel::time::timer_ticks();
    copy_string(fault.detail, sizeof(fault.detail), detail);
    slot.fault_next = (slot.fault_next + 1) % kMaxFaults;
    slot.fault_count++;
}

#if WENKERNEL_SELFTEST
/* 自测故障注入期间静默故障日志：注入的 fake-* 是预期用例，正常启动
 * 日志不应出现 "fault=... failed" 之类的假故障。 */
bool g_log_fault_quiet = false;
#endif

void log_fault(const char* name, FaultKind kind, long code, const char* detail) {
#if WENKERNEL_SELFTEST
    if (g_log_fault_quiet) {
        return;
    }
#endif
    serial_write_str("[guardian] ");
    serial_write_str(name != nullptr ? name : "driver");
    serial_write_str(" fault=");
    serial_write_str(fault_name(kind));
    serial_write_str(" code=");
    serial_write_hex(static_cast<unsigned long long>(code));
    if (detail != nullptr && detail[0] != '\0') {
        serial_write_str(" detail=");
        serial_write_str(detail);
    }
    serial_write_str("\r\n");
}

/* 标记不可恢复并回收全部登记资源；资源回调在锁外执行。 */
bool fail(Handle handle, FaultKind kind, long code, const char* detail) {
    char name[kMaxName];
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr) {
            irq_restore(flags);
            return false;
        }
        copy_string(name, sizeof(name), slot->name);
        record_fault_locked(*slot, kind, code, detail);
        slot->state = State::Failed;
        slot->isolated = true;
        irq_restore(flags);
    }
    log_fault(name, kind, code, detail);
    (void)release_all(handle);
    return false;
}

} // namespace

Handle register_driver(const char* name, const Ops& ops, void* ctx) {
    if (name == nullptr || name[0] == '\0') {
        return kInvalidHandle;
    }

    const unsigned long long flags = irq_save_disable();
    int selected = -1;
    bool reuse = false;
    for (unsigned i = 0; i < kMaxDrivers; i++) {
        if (!s_slots[i].used) {
            selected = static_cast<int>(i);
            break;
        }
        if (s_slots[i].state == State::Unloaded) {
            selected = static_cast<int>(i);
            reuse = true;
            break;
        }
    }
    if (selected < 0) {
        irq_restore(flags);
        return kInvalidHandle;
    }

    DriverSlot& slot = s_slots[selected];
    unsigned generation = slot.generation;
    if (reuse) {
        generation = (generation + 1) & 0xFFFFu;
    }
    slot = DriverSlot{};
    slot.used = true;
    slot.generation = generation;
    slot.state = State::Registered;
    slot.ops = ops;
    slot.ctx = ctx;
    copy_string(slot.name, sizeof(slot.name), name);
    const Handle handle = make_handle(static_cast<unsigned>(selected), generation);
    irq_restore(flags);
    return handle;
}

static bool init_impl(Handle handle, bool absent_ok) {
    Ops ops{};
    void* ctx = nullptr;
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr || slot->state != State::Registered) {
            irq_restore(flags);
            return false;
        }
        ops = slot->ops;
        ctx = slot->ctx;
        irq_restore(flags);
    }

    const bool ok = (ops.init == nullptr) ? true : ops.init(ctx);
    if (!ok) {
        /* absent_ok：probe 失败 = 没有设备（IDE 空通道 / NVMe 无 namespace），
         * 不是故障。退回 Unloaded 让槽位可复用，不记 fault、不标 isolated，
         * 也不写 [guardian] fault=init 那行——否则每次无盘启动都会有一条
         * 假错误，真正的驱动故障反而被淹没。 */
        if (absent_ok) {
            {
                const unsigned long long flags = irq_save_disable();
                DriverSlot* slot = resolve_locked(handle);
                if (slot != nullptr && slot->state == State::Registered) {
                    slot->state = State::Unloaded;
                }
                irq_restore(flags);
            }
            /* probe 中途可能已经登记过资源：与 fail() 一样逆序回收，只是
             * 不记故障、不标 isolated。 */
            (void)release_all(handle);
            return false;
        }
        return fail(handle, FaultKind::InitFailed, -1, "init failed");
    }

    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr || slot->state != State::Registered) {
        irq_restore(flags);
        return false;
    }
    slot->state = State::Initialized;
    slot->last_activity = wenkernel::time::timer_ticks();
    irq_restore(flags);
    return true;
}

bool init(Handle handle) { return init_impl(handle, false); }

bool init_absent_ok(Handle handle) { return init_impl(handle, true); }

bool start(Handle handle) {
    Ops ops{};
    void* ctx = nullptr;
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr || slot->state != State::Initialized) {
            irq_restore(flags);
            return false;
        }
        ops = slot->ops;
        ctx = slot->ctx;
        irq_restore(flags);
    }

    const bool ok = (ops.start == nullptr) ? true : ops.start(ctx);
    if (!ok) {
        return fail(handle, FaultKind::StartFailed, -1, "start failed");
    }

    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr || slot->state != State::Initialized) {
        irq_restore(flags);
        return false;
    }
    slot->state = State::Started;
    slot->last_activity = wenkernel::time::timer_ticks();
    irq_restore(flags);
    return true;
}

bool stop(Handle handle) {
    Ops ops{};
    void* ctx = nullptr;
    State current = State::Empty;
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr) {
            irq_restore(flags);
            return false;
        }
        current = slot->state;
        if (current == State::Stopped) {
            irq_restore(flags);
            return true;
        }
        if (current != State::Started && current != State::Initialized) {
            irq_restore(flags);
            return false;
        }
        ops = slot->ops;
        ctx = slot->ctx;
        irq_restore(flags);
    }

    if (ops.stop != nullptr) {
        ops.stop(ctx);
    }

    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    slot->state = State::Stopped;
    irq_restore(flags);
    return true;
}

bool reset(Handle handle) {
    Ops ops{};
    void* ctx = nullptr;
    unsigned attempts = 0;
    char name[kMaxName];
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr) {
            irq_restore(flags);
            return false;
        }
        if (slot->state != State::Started && slot->state != State::Stopped) {
            irq_restore(flags);
            return false;
        }
        attempts = slot->resets;
        if (attempts >= kMaxResets || slot->ops.reset == nullptr) {
            irq_restore(flags);
            return false;
        }
        ops = slot->ops;
        ctx = slot->ctx;
        copy_string(name, sizeof(name), slot->name);
        irq_restore(flags);
    }

    const bool ok = ops.reset(ctx);
    if (!ok) {
        (void)fail(handle, FaultKind::ResetFailed, -1, "reset failed");
        return false;
    }

    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    slot->resets++;
    slot->state = State::Started;
    slot->last_activity = wenkernel::time::timer_ticks();
    irq_restore(flags);

    serial_write_str("[guardian] ");
    serial_write_str(name);
    serial_puts_line(" reset ok");
    return true;
}

bool unload(Handle handle) {
    Ops ops{};
    void* ctx = nullptr;
    State current = State::Empty;
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr) {
            irq_restore(flags);
            return false;
        }
        current = slot->state;
        if (current == State::Unloaded) {
            irq_restore(flags);
            return true;
        }
        ops = slot->ops;
        ctx = slot->ctx;
        irq_restore(flags);
    }

    if (current == State::Started) {
        (void)stop(handle);
    }

    /* 初始化失败的实例可能只完成了一部分，不调用 unload 回调以免二次释放；
     * 已登记资源仍由 Guardian 逆序回收。 */
    if (current != State::Failed && current != State::Registered &&
        ops.unload != nullptr) {
        ops.unload(ctx);
    }
    (void)release_all(handle);

    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    slot->state = State::Unloaded;
    irq_restore(flags);
    return true;
}

bool add_resource(Handle handle, ResourceKind kind, uint64_t tag,
                  ReleaseFn release, void* ctx) {
    if (release == nullptr) {
        return false;
    }
    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    if (slot->state != State::Registered && slot->state != State::Initialized &&
        slot->state != State::Started && slot->state != State::Stopped) {
        irq_restore(flags);
        return false;
    }
    /* 同一资源只登记一次：手动 add_resource 与公共分配 API 的自动登记
     * 可能命中同一 (kind, tag)，去重避免卸载时重复释放。 */
    for (unsigned i = 0; i < kMaxResources; i++) {
        if (slot->resources[i].used && slot->resources[i].kind == kind &&
            slot->resources[i].tag == tag) {
            irq_restore(flags);
            return true;
        }
    }
    for (unsigned i = 0; i < kMaxResources; i++) {
        if (slot->resources[i].used) {
            continue;
        }
        slot->resources[i].used = true;
        slot->resources[i].kind = kind;
        slot->resources[i].tag = tag;
        slot->resources[i].release = release;
        slot->resources[i].ctx = ctx;
        irq_restore(flags);
        return true;
    }
    irq_restore(flags);
    return false;
}

void push_context(Handle handle, uint64_t wrc_owner) {
    const unsigned long long flags = irq_save_disable();
    if (handle != kInvalidHandle && s_context_depth < kMaxContextDepth) {
        s_context[s_context_depth].handle = handle;
        s_context[s_context_depth].owner = wrc_owner;
        s_context_depth++;
    }
    irq_restore(flags);
}

void pop_context() {
    const unsigned long long flags = irq_save_disable();
    if (s_context_depth > 0) {
        s_context_depth--;
        s_context[s_context_depth] = ContextEntry{};
    }
    irq_restore(flags);
}

Handle current_handle() {
    const unsigned long long flags = irq_save_disable();
    const Handle handle =
        s_context_depth > 0 ? s_context[s_context_depth - 1].handle
                            : kInvalidHandle;
    irq_restore(flags);
    return handle;
}

uint64_t current_owner() {
    const unsigned long long flags = irq_save_disable();
    const uint64_t owner = s_context_depth > 0
                               ? s_context[s_context_depth - 1].owner
                               : wrc::kOwnerKernel;
    irq_restore(flags);
    return owner;
}

bool track_resource(ResourceKind kind, uint64_t tag, ReleaseFn release,
                    void* ctx) {
    if (release == nullptr) {
        return false;
    }
    const Handle handle = current_handle();
    if (handle == kInvalidHandle) {
        return false;
    }
    return add_resource(handle, kind, tag, release, ctx);
}

unsigned release_all(Handle handle) {
    Resource pending[kMaxResources];
    unsigned count = 0;
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr) {
            irq_restore(flags);
            return 0;
        }
        for (unsigned i = 0; i < kMaxResources; i++) {
            if (!slot->resources[i].used) {
                continue;
            }
            pending[count++] = slot->resources[i];
            slot->resources[i] = Resource{};
        }
        irq_restore(flags);
    }

    for (unsigned i = count; i > 0; i--) {
        const Resource& resource = pending[i - 1];
        if (resource.release != nullptr) {
            resource.release(resource.ctx);
        }
    }
    return count;
}

bool report_fault(Handle handle, FaultKind kind, long code, const char* detail) {
    char name[kMaxName];
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr || slot->state == State::Unloaded) {
            irq_restore(flags);
            return false;
        }
        copy_string(name, sizeof(name), slot->name);
        record_fault_locked(*slot, kind, code, detail);
        irq_restore(flags);
    }
    log_fault(name, kind, code, detail);
    return true;
}

bool recover(Handle handle) {
    return reset(handle);
}

bool set_timeout(Handle handle, unsigned long long timeout_ticks) {
    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    slot->timeout_ticks = timeout_ticks;
    slot->last_activity = wenkernel::time::timer_ticks();
    irq_restore(flags);
    return true;
}

bool note_progress(Handle handle) {
    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    slot->last_activity = wenkernel::time::timer_ticks();
    irq_restore(flags);
    return true;
}

bool check_timeout(Handle handle, unsigned long long now_ticks) {
    unsigned long long timeout = 0;
    unsigned long long last = 0;
    {
        const unsigned long long flags = irq_save_disable();
        DriverSlot* slot = resolve_locked(handle);
        if (slot == nullptr || slot->state != State::Started) {
            irq_restore(flags);
            return false;
        }
        timeout = slot->timeout_ticks;
        last = slot->last_activity;
        irq_restore(flags);
    }

    if (timeout == 0 || now_ticks < last || now_ticks - last <= timeout) {
        return false;
    }

    (void)report_fault(handle, FaultKind::Timeout, -110, "watchdog timeout");
    if (recover(handle)) {
        return true;
    }
    if (state(handle) != State::Failed) {
        (void)fail(handle, FaultKind::Timeout, -110, "timeout unrecoverable");
    }
    return false;
}

State state(Handle handle) {
    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    const State result = (slot == nullptr) ? State::Empty : slot->state;
    irq_restore(flags);
    return result;
}

bool status(Handle handle, Status* out) {
    if (out == nullptr) {
        return false;
    }
    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    Status result{};
    copy_string(result.name, sizeof(result.name), slot->name);
    result.state = slot->state;
    result.isolated = slot->isolated;
    result.faults = slot->fault_count;
    result.resets = slot->resets;
    result.last_activity = slot->last_activity;
    result.timeout_ticks = slot->timeout_ticks;
    for (unsigned i = 0; i < kMaxResources; i++) {
        if (slot->resources[i].used) {
            result.resources++;
        }
    }
    *out = result;
    irq_restore(flags);
    return true;
}

bool fault_at(Handle handle, unsigned index, Fault* out) {
    if (out == nullptr) {
        return false;
    }
    const unsigned long long flags = irq_save_disable();
    DriverSlot* slot = resolve_locked(handle);
    if (slot == nullptr) {
        irq_restore(flags);
        return false;
    }
    const unsigned retained =
        slot->fault_count < kMaxFaults ? slot->fault_count : kMaxFaults;
    if (index >= retained) {
        irq_restore(flags);
        return false;
    }
    const unsigned start =
        slot->fault_count < kMaxFaults ? 0 : slot->fault_next;
    *out = slot->faults[(start + index) % kMaxFaults];
    irq_restore(flags);
    return true;
}

unsigned count() {
    const unsigned long long flags = irq_save_disable();
    unsigned total = 0;
    for (unsigned i = 0; i < kMaxDrivers; i++) {
        if (s_slots[i].used) {
            total++;
        }
    }
    irq_restore(flags);
    return total;
}

Handle handle_at(unsigned index) {
    const unsigned long long flags = irq_save_disable();
    unsigned seen = 0;
    Handle result = kInvalidHandle;
    for (unsigned i = 0; i < kMaxDrivers; i++) {
        if (!s_slots[i].used) {
            continue;
        }
        if (seen == index) {
            result = make_handle(i, s_slots[i].generation);
            break;
        }
        seen++;
    }
    irq_restore(flags);
    return result;
}

const char* state_name(State state) {
    switch (state) {
    case State::Empty: return "Empty";
    case State::Registered: return "Registered";
    case State::Initialized: return "Initialized";
    case State::Started: return "Started";
    case State::Stopped: return "Stopped";
    case State::Failed: return "Failed";
    case State::Unloaded: return "Unloaded";
    }
    return "Unknown";
}

const char* resource_name(ResourceKind kind) {
    switch (kind) {
    case ResourceKind::Irq: return "irq";
    case ResourceKind::Dma: return "dma";
    case ResourceKind::IoRegion: return "io";
    case ResourceKind::Memory: return "memory";
    case ResourceKind::WorkQueue: return "workqueue";
    case ResourceKind::DeviceHandle: return "device";
    case ResourceKind::Other: return "other";
    }
    return "unknown";
}

const char* fault_name(FaultKind kind) {
    switch (kind) {
    case FaultKind::None: return "none";
    case FaultKind::InitFailed: return "init";
    case FaultKind::StartFailed: return "start";
    case FaultKind::Timeout: return "timeout";
    case FaultKind::ErrorReturn: return "error";
    case FaultKind::DeviceLost: return "lost";
    case FaultKind::DuplicateInterrupt: return "duplicate-irq";
    case FaultKind::ResetFailed: return "reset";
    }
    return "unknown";
}

void log_summary() {
    const unsigned total = count();
    for (unsigned i = 0; i < total; i++) {
        const Handle handle = handle_at(i);
        Status st{};
        if (!status(handle, &st) || st.state == State::Unloaded) {
            continue;
        }
        serial_write_str("[guardian] ");
        serial_write_str(st.name);
        serial_write_str(" state=");
        serial_write_str(state_name(st.state));
        serial_write_str(" res=");
        serial_write_dec(st.resources);
        serial_write_str(" faults=");
        serial_write_dec(st.faults);
        serial_write_str(" resets=");
        serial_write_dec(st.resets);
        if (st.isolated) {
            serial_write_str(" isolated");
        }
        serial_write_str("\r\n");
    }
}

#if WENKERNEL_SELFTEST
/* ------------------------------ self-test ------------------------------ */

namespace {

struct FakeCtx;

struct FakeRes {
    FakeCtx* ctx;
    int tag;
};

struct FakeCtx {
    Handle self;
    bool init_ok;
    bool start_ok;
    bool reset_ok;
    bool add_resources;
    bool use_real_dma;
    unsigned resource_count;
    ResourceKind kinds[kMaxResources];
    FakeRes resources[kMaxResources];
    int init_calls;
    int start_calls;
    int stop_calls;
    int reset_calls;
    int unload_calls;
    int release_count;
    int order[kMaxResources];
    int real_dma_released;
    wenkernel::mm::DmaBuffer dma;
};

void fake_release(void* ctx) {
    FakeRes* res = static_cast<FakeRes*>(ctx);
    if (res == nullptr || res->ctx == nullptr) {
        return;
    }
    FakeCtx* fake = res->ctx;
    if (fake->release_count < static_cast<int>(kMaxResources)) {
        fake->order[fake->release_count] = res->tag;
    }
    fake->release_count++;
}

void real_dma_release(void* ctx) {
    FakeCtx* fake = static_cast<FakeCtx*>(ctx);
    if (fake != nullptr && wenkernel::mm::dma_free(&fake->dma)) {
        fake->real_dma_released++;
    }
}

bool fake_init(void* ctx) {
    FakeCtx* fake = static_cast<FakeCtx*>(ctx);
    if (fake == nullptr) {
        return false;
    }
    fake->init_calls++;
    bool ok = true;
    if (fake->use_real_dma) {
        ok = add_resource(fake->self, ResourceKind::Dma, fake->dma.phys,
                          real_dma_release, fake) && ok;
    }
    if (fake->add_resources) {
        for (unsigned i = 0; i < fake->resource_count; i++) {
            fake->resources[i].ctx = fake;
            fake->resources[i].tag = static_cast<int>(i) + 1;
            ok = add_resource(fake->self, fake->kinds[i], i, fake_release,
                              &fake->resources[i]) && ok;
        }
    }
    return ok && fake->init_ok;
}

bool fake_start(void* ctx) {
    FakeCtx* fake = static_cast<FakeCtx*>(ctx);
    if (fake == nullptr) {
        return false;
    }
    fake->start_calls++;
    return fake->start_ok;
}

void fake_stop(void* ctx) {
    FakeCtx* fake = static_cast<FakeCtx*>(ctx);
    if (fake != nullptr) {
        fake->stop_calls++;
    }
}

bool fake_reset(void* ctx) {
    FakeCtx* fake = static_cast<FakeCtx*>(ctx);
    if (fake == nullptr) {
        return false;
    }
    fake->reset_calls++;
    return fake->reset_ok;
}

void fake_unload(void* ctx) {
    FakeCtx* fake = static_cast<FakeCtx*>(ctx);
    if (fake != nullptr) {
        fake->unload_calls++;
    }
}

const Ops kFakeOps = {fake_init, fake_start, fake_stop, fake_reset, fake_unload};

bool test_init_failure_cleanup() {
    FakeCtx fake{};
    fake.init_ok = false;
    fake.add_resources = true;
    fake.resource_count = 5;
    fake.kinds[0] = ResourceKind::Irq;
    fake.kinds[1] = ResourceKind::Dma;
    fake.kinds[2] = ResourceKind::IoRegion;
    fake.kinds[3] = ResourceKind::Memory;
    fake.kinds[4] = ResourceKind::DeviceHandle;

    const Handle handle = register_driver("fake-init-fail", kFakeOps, &fake);
    if (handle == kInvalidHandle) {
        return false;
    }
    fake.self = handle;
    if (init(handle)) {
        return false;
    }

    Status st{};
    bool ok = status(handle, &st);
    ok = ok && st.state == State::Failed && st.isolated;
    ok = ok && st.resources == 0 && fake.release_count == 5;
    for (unsigned i = 0; i < 5; i++) {
        ok = ok && fake.order[i] == static_cast<int>(5 - i);
    }
    ok = ok && release_all(handle) == 0;
    ok = ok && unload(handle) && state(handle) == State::Unloaded;
    return ok;
}

bool test_normal_unload() {
    FakeCtx fake{};
    fake.init_ok = true;
    fake.start_ok = true;
    fake.reset_ok = true;
    fake.add_resources = true;
    fake.resource_count = 3;
    fake.kinds[0] = ResourceKind::Irq;
    fake.kinds[1] = ResourceKind::Dma;
    fake.kinds[2] = ResourceKind::Memory;

    const Handle handle = register_driver("fake-unload", kFakeOps, &fake);
    if (handle == kInvalidHandle) {
        return false;
    }
    fake.self = handle;
    bool ok = init(handle) && start(handle);
    Status st{};
    ok = ok && status(handle, &st) && st.state == State::Started &&
         st.resources == 3;
    ok = ok && report_fault(handle, FaultKind::ErrorReturn, -5, "io error");
    ok = ok && status(handle, &st) && st.faults == 1 &&
         st.state == State::Started;
    ok = ok && unload(handle);
    ok = ok && status(handle, &st) && st.state == State::Unloaded;
    ok = ok && fake.stop_calls == 1 && fake.unload_calls == 1;
    ok = ok && fake.release_count == 3;
    for (unsigned i = 0; i < 3; i++) {
        ok = ok && fake.order[i] == static_cast<int>(3 - i);
    }
    return ok;
}

bool test_timeout_and_reset_bound() {
    FakeCtx fake{};
    fake.init_ok = true;
    fake.start_ok = true;
    fake.reset_ok = true;
    fake.add_resources = true;
    fake.resource_count = 1;
    fake.kinds[0] = ResourceKind::Irq;

    const Handle handle = register_driver("fake-timeout", kFakeOps, &fake);
    if (handle == kInvalidHandle) {
        return false;
    }
    fake.self = handle;
    bool ok = init(handle) && start(handle) && set_timeout(handle, 10);
    Status st{};
    ok = ok && status(handle, &st);

    ok = ok && check_timeout(handle, st.last_activity + 11);
    ok = ok && status(handle, &st) && st.state == State::Started &&
         st.resets == 1 && fake.reset_calls == 1 && fake.release_count == 0;

    const unsigned long long next = st.last_activity + 11;
    ok = ok && !check_timeout(handle, next);
    ok = ok && status(handle, &st) && st.state == State::Failed &&
         st.isolated && fake.release_count == 1 && fake.reset_calls == 1;
    ok = ok && unload(handle);
    return ok;
}

bool test_real_dma_reclaim() {
    FakeCtx fake{};
    fake.init_ok = false;
    fake.use_real_dma = true;
    /* 基线必须在分配之前取样：分配本身会增加 dma_total_bytes。 */
    const uint64_t before = wenkernel_mod_dma_total_bytes();
    if (!wenkernel_mod_dma_alloc(4096, &fake.dma)) {
        return false;
    }

    const Handle handle = register_driver("fake-dma", kFakeOps, &fake);
    if (handle == kInvalidHandle) {
        wenkernel_mod_dma_free(&fake.dma);
        return false;
    }
    fake.self = handle;
    bool ok = !init(handle);
    ok = ok && fake.real_dma_released == 1;
    ok = ok && wenkernel_mod_dma_total_bytes() == before;
    ok = ok && unload(handle);
    return ok;
}

bool test_context_auto_track() {
    FakeCtx fake{};
    fake.init_ok = true;
    fake.start_ok = true;

    const Handle handle = register_driver("fake-context", kFakeOps, &fake);
    if (handle == kInvalidHandle) {
        return false;
    }
    fake.self = handle;
    if (!init(handle) || !start(handle)) {
        return false;
    }

    const uint64_t before = wenkernel_mod_dma_total_bytes();
    push_context(handle, wrc::owner_driver(7));
    const bool owner_ok = current_owner() == wrc::owner_driver(7);
    wenkernel::mm::DmaBuffer buffer{};
    const bool allocated = wenkernel_mod_dma_alloc(4096, &buffer);
    pop_context();
    const bool no_context = current_handle() == kInvalidHandle;

    /* DMA 生命周期归驱动显式管理：dma_alloc 不再自动登记进资源表，
     * 卸载不代为释放，由驱动/测试自行 dma_free。 */
    Status st{};
    bool ok = owner_ok && allocated && no_context;
    ok = ok && status(handle, &st) && st.resources == 0;
    ok = ok && unload(handle) && buffer.valid;
    ok = ok && wenkernel_mod_dma_free(&buffer);
    ok = ok && wenkernel_mod_dma_total_bytes() == before;
    return ok;
}

} // namespace

bool selftest() {
    const bool prev_quiet = g_log_fault_quiet;
    g_log_fault_quiet = true;
    bool ok = true;
    if (ok && !test_init_failure_cleanup()) {
        serial_puts_line("[guardian] selftest detail failed: init cleanup");
        ok = false;
    }
    if (ok && !test_normal_unload()) {
        serial_puts_line("[guardian] selftest detail failed: normal unload");
        ok = false;
    }
    if (ok && !test_timeout_and_reset_bound()) {
        serial_puts_line("[guardian] selftest detail failed: timeout bound");
        ok = false;
    }
    if (ok && !test_real_dma_reclaim()) {
        serial_puts_line("[guardian] selftest detail failed: dma reclaim");
        ok = false;
    }
    if (ok && !test_context_auto_track()) {
        serial_puts_line("[guardian] selftest detail failed: context track");
        ok = false;
    }
    g_log_fault_quiet = prev_quiet;
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::guardian

/* ---------- 模块入口：安装 ops 表 ---------- */

static const wenkernel_guardian_modops kGuardianModOps = {
    wenkernel::guardian::register_driver,
    wenkernel::guardian::init,
    wenkernel::guardian::init_absent_ok,
    wenkernel::guardian::start,
    wenkernel::guardian::stop,
    wenkernel::guardian::reset,
    wenkernel::guardian::unload,
    wenkernel::guardian::add_resource,
    wenkernel::guardian::release_all,
    wenkernel::guardian::push_context,
    wenkernel::guardian::pop_context,
    wenkernel::guardian::current_handle,
    wenkernel::guardian::current_owner,
    wenkernel::guardian::track_resource,
    wenkernel::guardian::report_fault,
    wenkernel::guardian::recover,
    wenkernel::guardian::set_timeout,
    wenkernel::guardian::note_progress,
    wenkernel::guardian::check_timeout,
    wenkernel::guardian::state,
    wenkernel::guardian::status,
    wenkernel::guardian::fault_at,
    wenkernel::guardian::count,
    wenkernel::guardian::handle_at,
    wenkernel::guardian::state_name,
    wenkernel::guardian::resource_name,
    wenkernel::guardian::fault_name,
    wenkernel::guardian::log_summary,
#if WENKERNEL_SELFTEST
    wenkernel::guardian::selftest,
#else
    nullptr,
#endif
};

static int guardian_mod_init(void) {
    return wenkernel_guardian_modops_install(&kGuardianModOps) == 0 ? 0 : -5;
}

static void guardian_mod_exit(void) {
    (void)wenkernel_guardian_modops_install(nullptr);
}

WENKERNEL_MODULE_DEFINE("guardian", "1.1", guardian_mod_init, guardian_mod_exit);


