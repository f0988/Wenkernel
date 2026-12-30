/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_VGA_VGA_H
#define WENKERNEL_DRIVERS_VGA_VGA_H

#include <stdint.h>

/* M9.8 第二批：VGA 文本模式控制台驱动入口（C++ 侧）。
 * pc/q35 默认自带 std VGA 文本窗口（0xB8000，80x25x2）；无 tty 接入、
 * 不接管日志（串口 COM1 仍是唯一验收输出），只提供 put/clear 原语与
 * 启动自检。映射失败或读回不一致时 absent，调用方一律安全返回。 */

namespace wenkernel::vga {

/* 探测并映射文本窗口；present 时不进入其他模式。 */
bool init();

/* 文本窗口是否可用（映射完成且回读一致）。 */
bool present();

/* 写入一个字符单元（col<80、row<25；attr 为 BIOS 色）。 */
void put_at(uint8_t col, uint8_t row, char ch, uint8_t attr);

/* 整屏以空格 + attr 填充。 */
void clear(uint8_t attr);

/* 自测：-1 = 文本窗口缺席；1 = 写入/读回一致；0 = 读回不一致。 */
int selftest();

constexpr uint8_t kCols = 80;
constexpr uint8_t kRows = 25;

} // namespace wenkernel::vga

#endif /* WENKERNEL_DRIVERS_VGA_VGA_H */

