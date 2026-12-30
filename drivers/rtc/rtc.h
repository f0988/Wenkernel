/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_RTC_RTC_H
#define WENKERNEL_DRIVERS_RTC_RTC_H

/*
 * MC146818A 兼容 CMOS 实时钟（RTC）驱动。
 *
 * 该层只负责端口寄存器级操作并把墙钟换算为 Unix epoch；
 * 不实现闹钟/周期中断（那是 IRQ 核心的职责，未来需要时再接）。
 * 所有等待路径都必须有上界，不能在缺失设备或异常状态下死等。
 */

#ifdef __cplusplus
extern "C" {
#endif

/* 探测 CMOS RTC 并读取启动时刻墙钟（内部缓存为 boot epoch）。
 * 成功返回 1；探测失败（VRT 位无效或读出的时间不合理）返回 0，
 * 此时 rtc_boot_epoch() 恒返回 0，上层按"无 RTC"退化处理。 */
int rtc_init(void);

/* 启动时刻的 Unix epoch（秒）。无 RTC 时返回 0。 */
long long rtc_boot_epoch(void);

/* 现场读一次墙钟并换算为 Unix epoch。读取失败或数值不合理返回 -1。 */
long long rtc_read_epoch_now(void);

/* 自测：再次读取墙钟，与 boot epoch 交叉校验（差值有界、范围合理）。
 * 返回 1/0。 */
int rtc_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_DRIVERS_RTC_RTC_H */
