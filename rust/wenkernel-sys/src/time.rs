// SPDX-License-Identifier: GPL-3.0-or-later
//! 内核时间戳助手（Rust 侧）。

unsafe extern "C" {
    fn wenkernel_timer_frequency() -> u64;
    fn wenkernel_rtc_boot_epoch() -> i64;
    fn wenkernel_monotonic_ns() -> u64;
}

/// 单调时钟纳秒值（自 timer_init 起）。定时器尚未初始化时返回 0。
pub(crate) fn monotonic_ns() -> u128 {
    if unsafe { wenkernel_timer_frequency() } == 0 {
        return 0;
    }
    (unsafe { wenkernel_monotonic_ns() }) as u128
}

/// 当前 Unix 时间，返回 (sec, nsec)。定时器尚未初始化时返回 (0, 0)。
pub(crate) fn unix_now() -> (i64, u64) {
    let ns = monotonic_ns();
    if ns == 0 {
        return (0, 0);
    }
    let boot = unsafe { wenkernel_rtc_boot_epoch() };
    let sec = boot + (ns / 1_000_000_000u128) as i64;
    let nsec = (ns % 1_000_000_000u128) as u64;
    (sec, nsec)
}
