/* SPDX-License-Identifier: GPL-3.0-or-later */


#include "config/build.h"
#include "kernel/res/wrc.h"
#include "kernel/res/wrc_mod.h"

namespace wenkernel::wrc {

namespace {

const wenkernel_wrc_modops* g_ops = nullptr;

} // namespace

/* account trampoline（wrc_account.cpp）共享本表：共享访问器。 */
const wenkernel_wrc_modops* modops_current() {
    return g_ops;
}

Status init() {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->init());
    }
    return WrcNotInitialized;
}

Status shutdown() {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->shutdown());
    }
    return WrcNotInitialized;
}

bool ready() {
    if (g_ops != nullptr) {
        return g_ops->ready();
    }
    return false;
}

Status set_quota(Kind kind, uint64_t global_limit, uint64_t owner_limit) {
    if (g_ops != nullptr) {
        return static_cast<Status>(
            g_ops->set_quota(kind, global_limit, owner_limit));
    }
    return WrcNotInitialized;
}

Status reserve(const Request& request, Handle* out) {
    if (g_ops != nullptr) {
        return g_ops->reserve(request, out);
    }
    return WrcNotInitialized;
}

Status charge(Kind kind, OwnerId owner, uint64_t amount) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->charge(kind, owner, amount));
    }
    return WrcNotInitialized;
}

Status uncharge(Kind kind, OwnerId owner, uint64_t amount) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->uncharge(kind, owner, amount));
    }
    return WrcNotInitialized;
}

Status commit(Handle handle, ReleaseFn release_fn, void* release_ctx) {
    if (g_ops != nullptr) {
        return static_cast<Status>(
            g_ops->commit(handle, release_fn, release_ctx));
    }
    return WrcNotInitialized;
}

Status rollback(Handle handle) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->rollback(handle));
    }
    return WrcNotInitialized;
}

Status release(Handle handle) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->release(handle));
    }
    return WrcNotInitialized;
}

Status query(Handle handle, Info* out) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->query(handle, out));
    }
    return WrcNotInitialized;
}

Status kind_usage(Kind kind, uint64_t* global_used) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->kind_usage(kind, global_used));
    }
    return WrcNotInitialized;
}

Status owner_usage(OwnerId owner, Kind kind, uint64_t* used) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->owner_usage(owner, kind, used));
    }
    return WrcNotInitialized;
}

Status group_create(GroupId parent, GroupId* out) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->group_create(parent, out));
    }
    return WrcNotInitialized;
}

Status group_destroy(GroupId group) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->group_destroy(group));
    }
    return WrcNotInitialized;
}

Status group_set_quota(GroupId group, Kind kind, uint64_t hard_limit,
                       uint64_t soft_limit) {
    if (g_ops != nullptr) {
        return static_cast<Status>(
            g_ops->group_set_quota(group, kind, hard_limit, soft_limit));
    }
    return WrcNotInitialized;
}

Status group_bind_owner(OwnerId owner, GroupId group) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->group_bind_owner(owner, group));
    }
    return WrcNotInitialized;
}

Status group_usage(GroupId group, Kind kind, uint64_t* used, uint64_t* peak,
                   bool* pressure) {
    if (g_ops != nullptr) {
        return static_cast<Status>(
            g_ops->group_usage(group, kind, used, peak, pressure));
    }
    return WrcNotInitialized;
}

Status owner_group(OwnerId owner, GroupId* out) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->owner_group(owner, out));
    }
    return WrcNotInitialized;
}

Status pressure_subscribe(GroupId group, Kind kind, PressureFn fn, void* ctx,
                          SubscriptionId* out) {
    if (g_ops != nullptr) {
        return static_cast<Status>(
            g_ops->pressure_subscribe(group, kind, fn, ctx, out));
    }
    return WrcNotInitialized;
}

Status pressure_unsubscribe(SubscriptionId id) {
    if (g_ops != nullptr) {
        return static_cast<Status>(g_ops->pressure_unsubscribe(id));
    }
    return WrcNotInitialized;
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
extern "C" int wenkernel_wrc_modops_install(const struct wenkernel_wrc_modops* ops) {
    if (g_ops != nullptr && ops != nullptr) {
        return -1; /* 已在运行，拒绝热替换 */
    }
    g_ops = ops;
    return 0;
}

} // namespace wenkernel::wrc

