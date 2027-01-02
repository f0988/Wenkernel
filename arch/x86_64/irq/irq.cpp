/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "arch/x86_64/irq/irq.h"
#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/apic/ioapic.h"
#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/irq/pic.h"
#include "kernel/driver/guardian.h"
#include "kernel/res/wrc.h"
#include "kernel/res/wrc_account.h"
#include "kernel/time/timer.h"
#include "config/serial.h"

namespace wenkernel::arch {

namespace {

struct IrqSlot {
    bool used;
    bool enabled;
    bool via_ioapic;
    bool in_service;
    uint16_t flags;
    IrqHandler handler;
    void* ctx;
    const char* name;
    uint64_t owner;
    volatile unsigned long long count;
};

IrqSlot s_slots[IRQ_MAX_GSI] = {};

volatile unsigned s_unhandled = 0;
volatile unsigned s_spurious = 0;
volatile unsigned s_duplicate = 0;

inline uint64_t irq_save_disable() {
    uint64_t flags;
    __asm__ volatile("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

inline void irq_restore(uint64_t flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile("sti" ::: "memory");
    }
}

void eoi(unsigned gsi, bool via_ioapic) {
    if (via_ioapic) {
        lapic_eoi();
        if (ioapic_is_level(gsi)) {
            ioapic_eoi(gsi);
        }
    } else {
        pic_eoi(static_cast<uint8_t>(gsi));
    }
}

} // namespace

bool irq_init() {
    const uint64_t flags = irq_save_disable();
    for (unsigned i = 0; i < IRQ_MAX_GSI; i++) {
        s_slots[i] = IrqSlot{};
    }
    s_unhandled = 0;
    s_spurious = 0;
    s_duplicate = 0;
    irq_restore(flags);

    if (ioapic_available()) {
        serial_puts_line("[irq] core ready (I/O APIC, vectors 0x20..0x37)");
    } else {
        serial_puts_line("[irq] core ready (PIC fallback, GSI 0..15)");
    }
    return true;
}

bool irq_request(unsigned gsi, uint16_t flags, IrqHandler handler,
                 void* ctx, const char* name) {
    /* 与 DMA 一致：WRC 启用前的注册仍记内核 owner，避免 enable() 基线
     * 与实际 owner 不一致。 */
    uint64_t owner = wenkernel::guardian::current_owner();
    if (!wrc::account::enabled()) {
        owner = wrc::kOwnerKernel;
    }
    return irq_request_owned(gsi, flags, handler, ctx, name, owner);
}

void release_tracked_irq(void* ctx) {
    const unsigned gsi =
        static_cast<unsigned>(reinterpret_cast<uintptr_t>(ctx));
    /* irq_free 要求线路已屏蔽且不在服务中；卸载/隔离发生在任务上下文，
     * 这里先屏蔽再释放，仍在服务的条目会被 irq_free 拒绝并留在槽位。 */
    (void)irq_disable(gsi);
    (void)irq_free(gsi);
}

bool irq_request_owned(unsigned gsi, uint16_t flags, IrqHandler handler,
                       void* ctx, const char* name, uint64_t owner) {
    if (gsi >= IRQ_MAX_GSI || handler == nullptr) {
        return false;
    }
    if (gsi == 0 || gsi == 2) {
        serial_puts_line("[irq] request rejected: GSI reserved for timer/cascade");
        return false;
    }
    if (owner == wrc::kOwnerNone) {
        owner = wrc::kOwnerKernel;
    }
    /* 记账在 IRQ 锁外完成：charge 的压力回调可能重入 IRQ API。 */
    if (!wrc::account::irq_acquired(owner)) {
        return false;
    }

    const uint64_t irq_flags = irq_save_disable();
    IrqSlot& slot = s_slots[gsi];
    if (slot.used) {
        irq_restore(irq_flags);
        wrc::account::irq_released(owner);
        return false;
    }

    bool via_ioapic = ioapic_available() && gsi < ioapic_gsi_count();
    const bool level = (flags & IRQ_FLAG_LEVEL) != 0;
    const bool active_low = (flags & IRQ_FLAG_ACTIVE_LOW) != 0;
    if (via_ioapic) {
        const uint8_t vector = static_cast<uint8_t>(IRQ_VECTOR_BASE + gsi);
        via_ioapic = ioapic_program(gsi, vector, level, active_low, true);
    }
    if (!via_ioapic && gsi >= 16) {
        irq_restore(irq_flags);
        wrc::account::irq_released(owner);
        serial_puts_line("[irq] request rejected: GSI outside PIC range");
        return false;
    }

    slot.used = true;
    slot.enabled = false;
    slot.via_ioapic = via_ioapic;
    slot.in_service = false;
    slot.flags = flags;
    slot.handler = handler;
    slot.ctx = ctx;
    slot.name = (name != nullptr) ? name : "irq";
    slot.owner = owner;
    slot.count = 0;

    if (gsi < 16) {
        /* 走 I/O APIC 时必须屏蔽同一条 PIC 线路，避免双重投递。 */
        pic_mask(static_cast<uint8_t>(gsi));
    }
    irq_restore(irq_flags);
    (void)wenkernel::guardian::track_resource(
        wenkernel::guardian::ResourceKind::Irq, gsi, release_tracked_irq,
        reinterpret_cast<void*>(static_cast<uintptr_t>(gsi)));
    return true;
}

uint64_t irq_owner(unsigned gsi) {
    if (gsi >= IRQ_MAX_GSI) {
        return 0;
    }
    const uint64_t irq_flags = irq_save_disable();
    const uint64_t owner = s_slots[gsi].used ? s_slots[gsi].owner : 0;
    irq_restore(irq_flags);
    return owner;
}

bool irq_free(unsigned gsi) {
    if (gsi >= IRQ_MAX_GSI) {
        return false;
    }
    uint64_t owner = 0;
    {
        const uint64_t flags = irq_save_disable();
        IrqSlot& slot = s_slots[gsi];
        if (!slot.used || slot.enabled || slot.in_service) {
            irq_restore(flags);
            return false;
        }
        owner = slot.owner;
        if (slot.via_ioapic) {
            ioapic_mask(gsi, true);
        } else {
            pic_mask(static_cast<uint8_t>(gsi));
        }
        slot = IrqSlot{};
        irq_restore(flags);
    }
    wrc::account::irq_released(owner);
    return true;
}

bool irq_enable(unsigned gsi) {
    if (gsi >= IRQ_MAX_GSI) {
        return false;
    }
    const uint64_t flags = irq_save_disable();
    IrqSlot& slot = s_slots[gsi];
    if (!slot.used) {
        irq_restore(flags);
        return false;
    }
    if (slot.via_ioapic) {
        if (!ioapic_mask(gsi, false)) {
            irq_restore(flags);
            return false;
        }
    } else {
        pic_unmask(static_cast<uint8_t>(gsi));
    }
    slot.enabled = true;
    irq_restore(flags);
    return true;
}

bool irq_disable(unsigned gsi) {
    if (gsi >= IRQ_MAX_GSI) {
        return false;
    }
    const uint64_t flags = irq_save_disable();
    IrqSlot& slot = s_slots[gsi];
    if (!slot.used) {
        irq_restore(flags);
        return false;
    }
    if (slot.via_ioapic) {
        ioapic_mask(gsi, true);
    } else {
        pic_mask(static_cast<uint8_t>(gsi));
    }
    slot.enabled = false;
    irq_restore(flags);
    return true;
}

bool irq_owns(unsigned gsi) {
    return gsi < IRQ_MAX_GSI && s_slots[gsi].used && s_slots[gsi].enabled;
}

void irq_note_spurious(unsigned gsi) {
    (void)gsi;
    s_spurious = s_spurious + 1;
}

void irq_dispatch(unsigned gsi) {
    if (gsi >= IRQ_MAX_GSI) {
        s_unhandled = s_unhandled + 1;
        return;
    }
    IrqSlot& slot = s_slots[gsi];
    if (!slot.used) {
        s_unhandled = s_unhandled + 1;
        return;
    }
    if (slot.in_service) {
        /* 同一条 GSI 在 handler 未返回前再次投递：记录异常，本次不再 EOI，
         * 由外层 handler 返回后统一 EOI，避免提前结束中断。 */
        s_duplicate = s_duplicate + 1;
        return;
    }

    slot.in_service = true;
    slot.count = slot.count + 1;
    const bool handled = slot.handler ? slot.handler(gsi, slot.ctx) : false;
    if (!handled) {
        s_unhandled = s_unhandled + 1;
    }
    slot.in_service = false;
    eoi(gsi, slot.via_ioapic);
}

bool irq_isa_to_gsi(uint8_t isa_irq, uint32_t* gsi, uint16_t* flags) {
    if (gsi == nullptr || isa_irq == 0xFF) {
        return false;
    }
    if (flags != nullptr) {
        *flags = 0;
    }
    const AcpiInfo& info = acpi_info();
    for (uint32_t i = 0; i < info.irq_override_count; i++) {
        const AcpiIrqOverride& override_entry = info.irq_overrides[i];
        if (override_entry.source == isa_irq) {
            *gsi = override_entry.gsi;
            if (flags != nullptr) {
                *flags = override_entry.flags;
            }
            return true;
        }
    }
    *gsi = isa_irq;
    if (flags != nullptr) {
        *flags = 0;
    }
    return true;
}

bool irq_wait(unsigned gsi, unsigned long long timeout_ticks) {
    if (gsi >= IRQ_MAX_GSI) {
        return false;
    }
    IrqSlot& slot = s_slots[gsi];
    if (!slot.used || !slot.enabled) {
        return false;
    }
    const unsigned long long start_count = slot.count;
    const unsigned long long start = wenkernel::time::timer_ticks();
    for (;;) {
        if (slot.count != start_count) {
            return true;
        }
        if (timeout_ticks == 0 ||
            wenkernel::time::timer_ticks() - start >= timeout_ticks) {
            return false;
        }
        __asm__ volatile("hlt");
    }
}

bool irq_using_ioapic() {
    return ioapic_available();
}

unsigned irq_unhandled_count() {
    return s_unhandled;
}

unsigned irq_spurious_count() {
    return s_spurious;
}

unsigned irq_duplicate_count() {
    return s_duplicate;
}

namespace {

volatile unsigned s_test_calls = 0;

struct TestCtx {
    unsigned calls;
    bool nested;
    bool free_refused;
};

#if WENKERNEL_SELFTEST
bool test_handler(unsigned gsi, void* ctx) {
    s_test_calls = s_test_calls + 1;
    auto* test = static_cast<TestCtx*>(ctx);
    test->calls++;
    if (!test->nested) {
        test->nested = true;
        irq_dispatch(gsi); /* 验证 in_service 期间的重复投递检测 */
    }
    if (!test->free_refused) {
        /* handler 执行期间不允许注销自身。 */
        test->free_refused = !irq_free(gsi);
    }
    return true;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

#if WENKERNEL_SELFTEST
bool irq_selftest() {
    unsigned gsi = 10;
    if (ioapic_available() && ioapic_gsi_count() > 0) {
        gsi = ioapic_gsi_count() - 1;
    }
    if (gsi == 0 || gsi == 2) {
        gsi = 3;
    }

    s_test_calls = 0;
    TestCtx ctx = {0, false, false};
    const unsigned duplicates_before = irq_duplicate_count();
    if (!irq_request(gsi, 0, test_handler, &ctx, "selftest")) {
        serial_puts_line("[irq] self-test -> FAIL (request)");
        return false;
    }

    irq_dispatch(gsi);
    const bool ok = ctx.calls == 1 && s_test_calls == 1 &&
                    irq_duplicate_count() == duplicates_before + 1 &&
                    ctx.free_refused;
    if (!irq_free(gsi)) {
        serial_puts_line("[irq] self-test -> FAIL (free)");
        return false;
    }

    const unsigned unhandled_before = irq_unhandled_count();
    irq_dispatch(gsi);
    const bool unhandled_ok = irq_unhandled_count() == unhandled_before + 1;

    serial_write_str("[irq] self-test -> ");
    serial_write_str((ok && unhandled_ok) ? "PASS" : "FAIL");
    serial_write_str(" (gsi=");
    serial_write_dec(gsi);
    serial_write_str(")\r\n");
    return ok && unhandled_ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::arch


