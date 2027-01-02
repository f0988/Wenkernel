/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "arch/x86_64/irq/msi.h"

#include <stdint.h>

#include "config/serial.h"
#include "kernel/driver/guardian.h"
#include "kernel/lib/memory.h"
#include "kernel/res/wrc.h"
#include "kernel/res/wrc_account.h"

namespace wenkernel::arch {

namespace {

inline uint64_t irq_save_disable() {
    uint64_t flags;
    __asm__ volatile("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

inline void irq_restore(uint64_t flags) {
    __asm__ volatile("push %0; popfq" :: "r"(flags) : "memory");
}

struct MsiSlot {
    bool used;
    bool in_service;
    MsiHandler handler;
    void* ctx;
    const char* name;
    uint64_t owner;
    unsigned long long count;
};

MsiSlot s_slots[MSI_VECTOR_COUNT];
unsigned s_count;
unsigned s_unhandled;
unsigned s_duplicate;

void release_tracked_msi(void* ctx) {
    (void)msi_free(static_cast<unsigned>(
        reinterpret_cast<uintptr_t>(ctx)));
}

} /* namespace */

bool msi_init() {
    const uint64_t flags = irq_save_disable();
    for (unsigned i = 0; i < MSI_VECTOR_COUNT; ++i) {
        s_slots[i] = MsiSlot{};
    }
    s_count = 0;
    s_unhandled = 0;
    s_duplicate = 0;
    irq_restore(flags);
    serial_puts_line("[msi] core ready (vectors 0x50..0xFE)");
    return true;
}

int msi_request(MsiHandler handler, void* ctx, const char* name) {
    if (handler == nullptr) {
        return -1;
    }
    uint64_t owner = wrc::kOwnerKernel;
    if (wrc::account::enabled()) {
        owner = wenkernel::guardian::current_owner();
    }
    wrc::account::irq_acquired(owner);

    const uint64_t flags = irq_save_disable();
    int slot = -1;
    for (unsigned i = 0; i < MSI_VECTOR_COUNT; ++i) {
        if (!s_slots[i].used) {
            slot = static_cast<int>(i);
            break;
        }
    }
    if (slot < 0) {
        irq_restore(flags);
        wrc::account::irq_released(owner);
        return -1;
    }
    MsiSlot& s = s_slots[slot];
    s.used = true;
    s.in_service = false;
    s.handler = handler;
    s.ctx = ctx;
    s.name = name;
    s.owner = owner;
    s.count = 0;
    ++s_count;
    irq_restore(flags);

    const unsigned vector = MSI_VECTOR_BASE + slot;
    (void)wenkernel::guardian::track_resource(
        wenkernel::guardian::ResourceKind::Irq, vector, release_tracked_msi,
        reinterpret_cast<void*>(static_cast<uintptr_t>(vector)));
    return static_cast<int>(vector);
}

bool msi_free(unsigned vector) {
    if (vector < MSI_VECTOR_BASE ||
        vector >= MSI_VECTOR_BASE + MSI_VECTOR_COUNT) {
        return false;
    }
    const unsigned slot = vector - MSI_VECTOR_BASE;
    const uint64_t flags = irq_save_disable();
    if (!s_slots[slot].used || s_slots[slot].in_service) {
        irq_restore(flags);
        return false;
    }
    const uint64_t owner = s_slots[slot].owner;
    s_slots[slot] = MsiSlot{};
    if (s_count > 0) {
        --s_count;
    }
    irq_restore(flags);
    wrc::account::irq_released(owner);
    return true;
}

void msi_dispatch(unsigned vector) {
    if (vector < MSI_VECTOR_BASE ||
        vector >= MSI_VECTOR_BASE + MSI_VECTOR_COUNT) {
        ++s_unhandled;
        return;
    }
    const unsigned slot = vector - MSI_VECTOR_BASE;
    MsiSlot& s = s_slots[slot];
    if (!s.used) {
        ++s_unhandled;
        return;
    }
    if (s.in_service) {
        /* 重入：本向量处理中又收到同向量消息（共享向量时的罕见场景）。
         * 不再递归调用，交给 LAPIC EOI 吞掉即可。 */
        ++s_duplicate;
        return;
    }
    s.in_service = true;
    ++s.count;
    const bool handled = s.handler(vector, s.ctx);
    s.in_service = false;
    if (!handled) {
        ++s_unhandled;
    }
}

unsigned msi_count() {
    return s_count;
}

unsigned msi_unhandled_count() {
    return s_unhandled;
}

unsigned msi_duplicate_count() {
    return s_duplicate;
}

namespace {

int g_selftest_calls;
unsigned g_selftest_vector;
unsigned g_selftest_reentrant;

#if WENKERNEL_SELFTEST
bool selftest_handler(unsigned vector, void* ctx) {
    ++g_selftest_calls;
    g_selftest_vector = vector;
    if (ctx != nullptr && *static_cast<int*>(ctx) == 1) {
        /* 模拟重入：处理中再次派发同向量，应计 duplicate 不递归。 */
        ++g_selftest_reentrant;
        msi_dispatch(vector);
        return true;
    }
    return true;
}
#endif /* WENKERNEL_SELFTEST */

} /* namespace */

#if WENKERNEL_SELFTEST
bool msi_selftest() {
    g_selftest_calls = 0;
    g_selftest_vector = 0;
    g_selftest_reentrant = 0;

    const int vec = msi_request(selftest_handler, nullptr, "msi-selftest");
    if (vec < 0) {
        return false;
    }
    const unsigned c0 = msi_count();
    msi_dispatch(static_cast<unsigned>(vec));
    msi_dispatch(static_cast<unsigned>(vec));
    if (g_selftest_calls != 2 ||
        g_selftest_vector != static_cast<unsigned>(vec)) {
        msi_free(static_cast<unsigned>(vec));
        return false;
    }
    if (!msi_free(static_cast<unsigned>(vec)) ||
        msi_count() != c0 - 1) {
        return false;
    }

    int reenter = 1;
    const int vec2 = msi_request(selftest_handler, &reenter,
                                  "msi-selftest-reentrancy");
    if (vec2 < 0) {
        return false;
    }
    const unsigned dup_before = msi_duplicate_count();
    msi_dispatch(static_cast<unsigned>(vec2));
    if (g_selftest_calls != 3 ||
        g_selftest_reentrant != 1 ||
        msi_duplicate_count() != dup_before + 1) {
        msi_free(static_cast<unsigned>(vec2));
        return false;
    }
    return msi_free(static_cast<unsigned>(vec2));
}
#endif /* WENKERNEL_SELFTEST */

} /* namespace wenkernel::arch */


