/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/vga/vga.h"

#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"
#include "kernel/lib/memory.h"

namespace wenkernel::vga {

namespace {

/* 文本窗口：0xB8000 起 80x25x2 = 4000 字节（仅映射需要的 0x1000）。 */
constexpr uint64_t kVramPhys = 0xB8000;
constexpr uint64_t kVramBytes = kCols * kRows * 2;
constexpr unsigned kProbeCol = kCols - 1; /* 右下角作为回读探测格 */
constexpr unsigned kProbeRow = kRows - 1;
constexpr uint16_t kProbeValue = 0x1F41; /* 白底蓝 'A'（任意可辨识值） */

volatile uint16_t* g_screen = nullptr;
bool g_present = false;

inline volatile uint16_t* cell(uint8_t col, uint8_t row) {
    return g_screen + static_cast<unsigned>(row) * kCols + col;
}

} // namespace

bool present() { return g_present; }

void put_at(uint8_t col, uint8_t row, char ch, uint8_t attr) {
    if (!g_present || col >= kCols || row >= kRows) {
        return;
    }
    *cell(col, row) = static_cast<uint16_t>(
        static_cast<uint16_t>(static_cast<uint8_t>(ch)) |
        (static_cast<uint16_t>(attr) << 8));
}

void clear(uint8_t attr) {
    if (!g_present) {
        return;
    }
    const uint16_t blank = static_cast<uint16_t>(0x20) |
                           (static_cast<uint16_t>(attr) << 8);
    for (unsigned i = 0; i < static_cast<unsigned>(kCols) * kRows; i++) {
        g_screen[i] = blank;
    }
}

bool init() {
    if (g_present) {
        return true;
    }
    const uint64_t mapped =
        wenkernel::arch::mmio_map(kVramPhys, static_cast<uint64_t>(kVramBytes));
    if (mapped == 0) {
        return false;
    }
    g_screen = reinterpret_cast<volatile uint16_t*>(mapped);

    /* 回读探测：写探测格原值取反后回读一致才认定文本窗口在位。 */
    volatile uint16_t* probe = cell(kProbeCol, kProbeRow);
    const uint16_t original = *probe;
    const uint16_t pattern = static_cast<uint16_t>(~original);
    *probe = pattern;
    const bool ok = (*probe == pattern);
    *probe = original;
    __asm__ volatile("" ::: "memory");
    if (!ok) {
        g_screen = nullptr;
        return false;
    }
    g_present = true;
    return true;
}

#if WENKERNEL_SELFTEST
int selftest() {
    if (!g_present) {
        return -1;
    }
    volatile uint16_t* probe = cell(kProbeCol, kProbeRow);
    const uint16_t original = *probe;
    *probe = kProbeValue;
    const int result = (*probe == kProbeValue) ? 1 : 0;
    *probe = original;
    __asm__ volatile("" ::: "memory");
    return result;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::vga


