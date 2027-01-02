/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/hpet/hpet.h"

#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"

namespace wenkernel::hpet {

namespace {

/* HPET MMIO 寄存器布局（依据 ACPI/HPET 公开规范）。 */
constexpr uint32_t kRegCaps         = 0x00; /* GCAP_ID：周期/计时器数等 */
constexpr uint32_t kRegConfig       = 0x08; /* GEN_CONF：bit0 启用计数器 */
constexpr uint32_t kRegMainCounter  = 0xF0; /* 主计数器值 */

constexpr uint64_t kCapsCountSize64 = 1ULL << 63;  /* 64 位计数能力 */
constexpr uint32_t kCapsTimerCountShift = 41;       /* NUM_TIM_CAP bits 47:41 */
constexpr uint32_t kCapsTimerCountMask = 0x7F;
constexpr uint32_t kConfigEnableCnf = 1u << 0;

/* 时钟周期（飞秒）合理性：14.3 MHz≈69905 fs，QEMU 100 MHz=10000 fs；
 * 上限放宽到 1 ms 极慢时钟，下限 1 fs 防除零。 */
constexpr uint64_t kMinClockPeriodFs = 1;
constexpr uint64_t kMaxClockPeriodFs = 1000000000000ull; /* 1 ms */
constexpr uint64_t kFsPerSecond = 1000000000000000ull;

/* 等待计数前进的自旋上界兜底：合法 HPET 频率 >= 1 kHz，多次自旋必然前进。 */
constexpr unsigned kCounterAdvanceSpins = 5000000u;

struct HpetState {
    volatile unsigned char* regs;
    bool     present;
    uint32_t clock_period_fs;
    uint8_t  timer_count;
    bool     count64;
};

HpetState g_hpet{};

uint32_t read32(unsigned offset) {
    return *reinterpret_cast<const volatile uint32_t*>(g_hpet.regs + offset);
}

void write32(unsigned offset, uint32_t value) {
    *reinterpret_cast<volatile uint32_t*>(g_hpet.regs + offset) = value;
}

} // namespace

bool init() {
    const auto& acpi = wenkernel::arch::acpi_info();
    if (!acpi.has_hpet || acpi.hpet_base_address == 0) {
        return false;
    }

    const uint64_t virt = wenkernel::arch::mmio_map(acpi.hpet_base_address, 0x100);
    if (virt == 0) {
        return false;
    }

    HpetState s{};
    s.regs = reinterpret_cast<volatile unsigned char*>(virt);
    const uint64_t caps = *reinterpret_cast<const volatile uint64_t*>(s.regs + kRegCaps);
    s.clock_period_fs = static_cast<uint32_t>(caps & 0xFFFFFFFFu);
    s.timer_count = static_cast<uint8_t>(((caps >> kCapsTimerCountShift) & kCapsTimerCountMask) + 1);
    s.count64 = (caps & kCapsCountSize64) != 0;

    if (s.clock_period_fs < kMinClockPeriodFs ||
        s.clock_period_fs > kMaxClockPeriodFs || s.timer_count < 1) {
        serial_puts_line("[hpet] caps invalid; ignoring");
        return false;
    }

    g_hpet = s;
    const uint32_t config = read32(kRegConfig);
    if ((config & kConfigEnableCnf) == 0) {
        write32(kRegConfig, config | kConfigEnableCnf);
    } else {
        /* 已被固件启用：直接沿用，不重设其他位。 */
    }
    g_hpet.present = true;

    serial_write_str("[hpet] base=");
    serial_write_hex(acpi.hpet_base_address);
    serial_write_str(" timers=");
    serial_write_dec(g_hpet.timer_count);
    serial_write_str(g_hpet.count64 ? " count64" : " count32");
    serial_write_str(" freq_hz=");
    serial_write_dec(frequency_hz());
    serial_write_str("\r\n");
    return true;
}

bool present() {
    return g_hpet.present;
}

unsigned long long read_counter() {
    if (!g_hpet.present) {
        return 0;
    }
    if (g_hpet.count64) {
        return *reinterpret_cast<volatile uint64_t*>(g_hpet.regs + kRegMainCounter);
    }
    return *reinterpret_cast<volatile uint32_t*>(g_hpet.regs + kRegMainCounter);
}

unsigned long long frequency_hz() {
    if (!g_hpet.present || g_hpet.clock_period_fs == 0) {
        return 0;
    }
    return static_cast<unsigned long long>(kFsPerSecond / g_hpet.clock_period_fs);
}

#if WENKERNEL_SELFTEST
int selftest() {
    if (!g_hpet.present) {
        return -1;
    }
    const unsigned long long first = read_counter();
    unsigned spins = 0;
    while (read_counter() == first) {
        if (++spins >= kCounterAdvanceSpins) {
            return 0; /* 已启用却完全不前进。 */
        }
    }
    const unsigned long long second = read_counter();
    if (read_counter() < second) {
        return 0; /* 非单调。 */
    }
    /* 观测时间内应前进多个 tick（相对频率至少百 Hz 量级）。 */
    return (second > first) ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::hpet


