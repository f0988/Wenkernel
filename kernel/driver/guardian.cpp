/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Driver Guardian 核心侧 trampoline（M9.13 模块化）。
 *
 * 实现已迁移至 modules/guardian_mod.cpp（可加载 .ko 模块）。本文件保留
 * kernel/driver/guardian.h 声明的全部 C++ 接口：调用方（device/irq/dma/
 * net/驱动）零改动，运行时经 wenkernel_guardian_modops_install 安装的 ops
 * 表转发到模块实现；模块未加载时走降级路径（见各分支）。
 *
 * 降级语义（与原实现“无守护”行为对齐的基线）：
 *   - register_driver 返回 kInvalidHandle；其余生命周期 API 返回 false；
 *   - current_owner 返回 wrc::kOwnerKernel，current_handle 返回
 *     kInvalidHandle（blk/net 的 guardian_available 对 0 句柄视为无守护）；
 *   - track_resource 返回 false（资源归属调用方，与原“无上下文”一致）；
 *   - irq/dma 侧自动登记随之退化为不登记，行为与模块未上线前相同。
 */

#include "config/build.h"
#include "kernel/driver/guardian.h"
#include "kernel/driver/guardian_mod.h"

#include "config/serial.h"
#include "kernel/lib/memory.h"
#include "kernel/res/wrc.h"

namespace wenkernel::guardian {

namespace {

const wenkernel_guardian_modops* g_ops = nullptr;

} // namespace

bool active() {
    return g_ops != nullptr;
}

Handle register_driver(const char* name, const Ops& ops, void* ctx) {
    if (g_ops != nullptr) {
        return g_ops->register_driver(name, ops, ctx);
    }
    return kInvalidHandle;
}

bool init(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->init(handle);
    }
    return false;
}

bool init_absent_ok(Handle handle) {
    if (g_ops != nullptr && g_ops->init_absent_ok != nullptr) {
        return g_ops->init_absent_ok(handle);
    }
    return false;
}

bool start(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->start(handle);
    }
    return false;
}

bool stop(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->stop(handle);
    }
    return false;
}

bool reset(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->reset(handle);
    }
    return false;
}

bool unload(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->unload(handle);
    }
    return false;
}

bool add_resource(Handle handle, ResourceKind kind, uint64_t tag,
                  ReleaseFn release, void* ctx) {
    if (g_ops != nullptr) {
        return g_ops->add_resource(handle, kind, tag, release, ctx);
    }
    return false;
}

unsigned release_all(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->release_all(handle);
    }
    return 0;
}

void push_context(Handle handle, uint64_t wrc_owner) {
    if (g_ops != nullptr) {
        g_ops->push_context(handle, wrc_owner);
    }
}

void pop_context() {
    if (g_ops != nullptr) {
        g_ops->pop_context();
    }
}

Handle current_handle() {
    if (g_ops != nullptr) {
        return g_ops->current_handle();
    }
    return kInvalidHandle;
}

uint64_t current_owner() {
    if (g_ops != nullptr) {
        return g_ops->current_owner();
    }
    return wrc::kOwnerKernel;
}

bool track_resource(ResourceKind kind, uint64_t tag, ReleaseFn release,
                    void* ctx) {
    if (g_ops != nullptr) {
        return g_ops->track_resource(kind, tag, release, ctx);
    }
    return false;
}

bool report_fault(Handle handle, FaultKind kind, long code,
                  const char* detail) {
    if (g_ops != nullptr) {
        return g_ops->report_fault(handle, kind, code, detail);
    }
    return false;
}

bool recover(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->recover(handle);
    }
    return false;
}

bool set_timeout(Handle handle, unsigned long long timeout_ticks) {
    if (g_ops != nullptr) {
        return g_ops->set_timeout(handle, timeout_ticks);
    }
    return false;
}

bool note_progress(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->note_progress(handle);
    }
    return false;
}

bool check_timeout(Handle handle, unsigned long long now_ticks) {
    if (g_ops != nullptr) {
        return g_ops->check_timeout(handle, now_ticks);
    }
    return false;
}

State state(Handle handle) {
    if (g_ops != nullptr) {
        return g_ops->state(handle);
    }
    return State::Empty;
}

bool status(Handle handle, Status* out) {
    if (g_ops != nullptr) {
        return g_ops->status(handle, out);
    }
    return false;
}

bool fault_at(Handle handle, unsigned index, Fault* out) {
    if (g_ops != nullptr) {
        return g_ops->fault_at(handle, index, out);
    }
    return false;
}

unsigned count() {
    if (g_ops != nullptr) {
        return g_ops->count();
    }
    return 0;
}

Handle handle_at(unsigned index) {
    if (g_ops != nullptr) {
        return g_ops->handle_at(index);
    }
    return kInvalidHandle;
}

const char* state_name(State state) {
    if (g_ops != nullptr) {
        return g_ops->state_name(state);
    }
    return "?";
}

const char* resource_name(ResourceKind kind) {
    if (g_ops != nullptr) {
        return g_ops->resource_name(kind);
    }
    return "?";
}

const char* fault_name(FaultKind kind) {
    if (g_ops != nullptr) {
        return g_ops->fault_name(kind);
    }
    return "?";
}

void log_summary() {
    if (g_ops != nullptr) {
        g_ops->log_summary();
        return;
    }
    serial_puts_line("[guardian] module not loaded; no drivers under guard");
}

#if WENKERNEL_SELFTEST
bool selftest() {
    if (g_ops != nullptr) {
        return g_ops->selftest();
    }
    return false;
}
#endif /* WENKERNEL_SELFTEST */

/*
 * 模块 ops 安装入口（kallsyms 导出，模块 init/exit 调用）。
 * 重复安装拒绝（模块表保证同名模块唯一，防御性返回错误）。
 * 定义在 namespace 内以直接访问匿名空间的 g_ops。
 */
extern "C" int wenkernel_guardian_modops_install(
    const struct wenkernel_guardian_modops* ops) {
    if (g_ops != nullptr && ops != nullptr) {
        return -1; /* 已在运行，拒绝热替换 */
    }
    g_ops = ops;
    return 0;
}

} // namespace wenkernel::guardian

