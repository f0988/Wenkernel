/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/rtc/rtc.h"
#include "kernel/lib/io.h"

/*
 * CMOS RTC：地址口 0x70 / 数据口 0x71。
 *
 * 时间寄存器：0=秒 2=分 4=时 6=日 7=月 8=年(两位) 0x32=世纪(可选)。
 * 状态 A（0x0A）：bit7 = UIP（update in progress）。
 * 状态 B（0x0B）：bit2 = 二进制编码（否则 BCD）；bit1 = 24 小时制；
 *                 bit0 = 夏令时（本驱动忽略，按 UTC 语义处理）。
 */

#define RTC_REG_PORT 0x70
#define RTC_DATA_PORT 0x71

#define RTC_REG_SECONDS 0x00
#define RTC_REG_MINUTES 0x02
#define RTC_REG_HOURS   0x04
#define RTC_REG_DAY     0x07
#define RTC_REG_MONTH   0x08
#define RTC_REG_YEAR    0x09
#define RTC_REG_STATUS_A 0x0A
#define RTC_REG_STATUS_B 0x0B
#define RTC_REG_CENTURY 0x32

#define RTC_STA_A_UIP 0x80
#define RTC_STA_B_BINARY 0x04
#define RTC_STA_B_24H     0x02

/* 自旋上界：UIP 每秒最多持续约 2 ms；异常时直接放弃等待按超时处理。 */
#define RTC_UIP_SPINS 400000u
/* 整体重读次数：读到两次完全一致为止，防更新窗口撕裂。 */
#define RTC_READ_RETRIES 8u

/* 合理性窗口（含闰）：QEMU/实机均落在 1980..=2070 内。 */
#define RTC_EPOCH_MIN 315532800LL   /* 1980-01-01 */
#define RTC_EPOCH_MAX 4102444800LL  /* 2100-01-01 */

static long long g_boot_epoch = 0;
static int g_rtc_present = 0;

static unsigned char rtc_read_reg(unsigned char reg) {
    io_outb(RTC_REG_PORT, reg);
    return io_inb(RTC_DATA_PORT);
}

static void rtc_write_reg(unsigned char reg, unsigned char value) {
    io_outb(RTC_REG_PORT, reg);
    io_outb(RTC_DATA_PORT, value);
}

/* 等待 UIP 清零（正在更新时寄存器不可读）。返回是否确认清零。 */
static int rtc_wait_not_updating(void) {
    unsigned spins = 0;
    while ((rtc_read_reg(RTC_REG_STATUS_A) & RTC_STA_A_UIP) != 0) {
        if (++spins >= RTC_UIP_SPINS) {
            return 0; /* 按超时处理：调用方对读值做范围校验兜底。 */
        }
    }
    return 1;
}

typedef struct {
    unsigned year;   /* 完整年份，如 2026 */
    unsigned month;  /* 1..12 */
    unsigned day;    /* 1..31 */
    unsigned hour;   /* 0..23 */
    unsigned minute; /* 0..59 */
    unsigned second; /* 0..59 */
} rtc_datetime;

static unsigned bcd_to_bin(unsigned char v) {
    return (unsigned)(v & 0x0Fu) + 10u * (unsigned)((v >> 4) & 0x0Fu);
}

static int rtc_datetime_valid(const rtc_datetime* t) {
    if (t->year < 1980 || t->year > 2099) return 0;
    if (t->month < 1 || t->month > 12) return 0;
    if (t->day < 1 || t->day > 31) return 0;
    if (t->hour > 23 || t->minute > 59 || t->second > 59) return 0;
    return 1;
}

/* Howard Hinnant days_from_civil：公历天数 -> 1970-01-01 起的天数。 */
static long long days_from_civil(long long y, unsigned m, unsigned d) {
    y -= (m <= 2) ? 1 : 0;
    const long long era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned mp = (m + (m > 2 ? -3 : 9)) % 12; /* 3 月起算 */
    const unsigned doy = (153u * mp + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (long long)doe - 719468;
}

static long long rtc_to_epoch(const rtc_datetime* t) {
    return days_from_civil((long long)t->year, t->month, t->day) * 86400LL
         + (long long)t->hour * 3600
         + (long long)t->minute * 60
         + (long long)t->second;
}

/* 读一组时间寄存器（不做一致性重试）。返回是否通过范围校验。 */
static int rtc_read_once(rtc_datetime* out) {
    (void)rtc_wait_not_updating();

    const unsigned char sta_b = rtc_read_reg(RTC_REG_STATUS_B);
    const int binary = (sta_b & RTC_STA_B_BINARY) != 0;
    const int hour24 = (sta_b & RTC_STA_B_24H) != 0;

    unsigned char sec = rtc_read_reg(RTC_REG_SECONDS);
    unsigned char min = rtc_read_reg(RTC_REG_MINUTES);
    unsigned char hour = rtc_read_reg(RTC_REG_HOURS);
    unsigned char day = rtc_read_reg(RTC_REG_DAY);
    unsigned char mon = rtc_read_reg(RTC_REG_MONTH);
    unsigned char year = rtc_read_reg(RTC_REG_YEAR);
    unsigned char century = rtc_read_reg(RTC_REG_CENTURY);

    if (!binary) {
        sec = (unsigned char)bcd_to_bin(sec);
        min = (unsigned char)bcd_to_bin(min);
        day = (unsigned char)bcd_to_bin(day);
        mon = (unsigned char)bcd_to_bin(mon);
        year = (unsigned char)bcd_to_bin(year);
        if (century != 0xFF && century != 0x00) {
            century = (unsigned char)bcd_to_bin(century);
        }
        /* 小时寄存器必须无条件按 BCD 解码：24 小时制下它同样是 BCD
         * （如 20 点读作 0x20），漏解码会把 10..17 点错读成 16..23 点、
         * 把 18..23 点读成 24..35 而被范围校验判成"无 RTC"。
         * 12 小时制的 bit7 是 PM 标志，不是 BCD 数字，先摘掉再补回。 */
        hour = (unsigned char)(bcd_to_bin((unsigned char)(hour & 0x7F)) | (unsigned char)(hour & 0x80));
    } else if (!hour24) {
        hour &= 0x7F;
    }

    if (!hour24) {
        /* 12 小时制（BCD 已先解为 1..12）：12 AM -> 0，x PM -> x + 12。 */
        const int pm = (hour & 0x80) != 0;
        hour &= 0x7F;
        if (hour >= 1 && hour <= 12) {
            hour = (unsigned char)(hour % 12u + (pm ? 12u : 0u));
        }
    }

    unsigned full_year;
    if (century >= 19 && century <= 20) {
        full_year = (unsigned)century * 100u + year;
    } else {
        /* 无世纪寄存器：两位年 >= 70 视为 19xx，否则 20xx。 */
        full_year = (year >= 70) ? (1900u + year) : (2000u + year);
    }

    out->year = full_year;
    out->month = mon;
    out->day = day;
    out->hour = hour;
    out->minute = min;
    out->second = sec;
    return rtc_datetime_valid(out);
}

/* 读取墙钟：最多重试 RTC_READ_RETRIES 次，直到两次读数完全一致。 */
static int rtc_read_datetime(rtc_datetime* out) {
    rtc_datetime first;
    if (!rtc_read_once(&first)) {
        return 0;
    }
    for (unsigned i = 0; i < RTC_READ_RETRIES; ++i) {
        rtc_datetime again;
        if (!rtc_read_once(&again)) {
            return 0;
        }
        if (again.year == first.year && again.month == first.month
            && again.day == first.day && again.hour == first.hour
            && again.minute == first.minute && again.second == first.second) {
            *out = first;
            return 1;
        }
        first = again; /* 更新窗口撕裂：以新读数继续比对。 */
    }
    return 0;
}

long long rtc_boot_epoch(void) {
    return g_rtc_present ? g_boot_epoch : 0;
}

long long rtc_read_epoch_now(void) {
    rtc_datetime t;
    if (!g_rtc_present || !rtc_read_datetime(&t)) {
        return -1;
    }
    const long long epoch = rtc_to_epoch(&t);
    if (epoch < RTC_EPOCH_MIN || epoch >= RTC_EPOCH_MAX) {
        return -1;
    }
    return epoch;
}

int rtc_init(void) {
    /* 状态 B bit7=SET：置 1 冻结更新，保证读寄存器不被撕裂；读完恢复。 */
    unsigned char sta_b = rtc_read_reg(RTC_REG_STATUS_B);
    rtc_write_reg(RTC_REG_STATUS_B, (unsigned char)(sta_b | 0x80));

    rtc_datetime t;
    const int ok = rtc_read_datetime(&t);

    rtc_write_reg(RTC_REG_STATUS_B, sta_b);

    if (!ok) {
        g_rtc_present = 0;
        g_boot_epoch = 0;
        return 0;
    }

    g_boot_epoch = rtc_to_epoch(&t);
    if (g_boot_epoch < RTC_EPOCH_MIN || g_boot_epoch >= RTC_EPOCH_MAX) {
        g_rtc_present = 0;
        g_boot_epoch = 0;
        return 0;
    }
    g_rtc_present = 1;
    return 1;
}

#if WENKERNEL_SELFTEST
int rtc_selftest(void) {
    if (!g_rtc_present) {
        return 0;
    }
    const long long now = rtc_read_epoch_now();
    if (now < 0) {
        return 0;
    }
    /* 自测时刻不会早于启动时刻，也不会离谱地远（允许 1 天裕量）。 */
    return now >= g_boot_epoch && (now - g_boot_epoch) < 86400;
}
#endif /* WENKERNEL_SELFTEST */
