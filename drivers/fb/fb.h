/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_FB_FB_H
#define WENKERNEL_DRIVERS_FB_FB_H

/*
 * M9.11：线性帧缓冲 + 文本控制台（fbcon）。
 *
 * 动机是真机可用性：Surface 一类设备没有 COM1，串口日志没有物理出口，
 * 没有 fbcon 就无法验收任何驱动。帧缓冲信息由 bootloader 通过 Linux
 * boot protocol 的 screen_info（boot_params 偏移 0x00）传入：GRUB 在
 * gfxpayload=keep 下从自己的视频后端（UEFI 上是 GOP）填，自研 EFI stub
 * 直接从 EFI_GRAPHICS_OUTPUT_PROTOCOL 填。screen_info 缺席时本模块静默
 * 不启用，串口路径不受影响。
 *
 * 只支持 24/32 bpp 的真彩像素格式，分量位置与位宽取自 screen_info，
 * 不假设 BGRA/RGBA 布局。字形为 8x16 点阵（Spleen，BSD-2-Clause），按整数
 * 倍放大适配高 PPI 面板；每个单元带 16 色属性，ANSI SGR 会被解析成颜色。
 * 输出是同步直写（无 vsync、无双缓冲、无滚动加速）；映射用 PCD，
 * 写合并（PAT WC）是后续优化项。
 */

struct screen_info;

namespace wenkernel {
namespace fb {

/* 帧缓冲几何与文本网格；present() 为 false 时字段无意义。 */
struct Info {
    unsigned long long phys; /* 帧缓冲物理基址（64 位，含 screen_info 的高位段） */
    unsigned long long size; /* 实际映射字节数，页对齐，>= height*pitch */
    unsigned width;          /* 像素 */
    unsigned height;         /* 像素 */
    unsigned pitch;          /* 字节/行 */
    unsigned depth;          /* 位/像素，24 或 32 */
    unsigned scale;          /* 8x16 字形的整数放大倍数 */
    unsigned cell_w;         /* 8*scale */
    unsigned cell_h;         /* 16*scale */
    unsigned cols;           /* 文本列数 = width/cell_w */
    unsigned rows;           /* 文本行数 = height/cell_h */
};

/*
 * 解析 screen_info 并映射帧缓冲。成功返回 true 并启用 fbcon。
 * 失败（缺席、分辨率或色深不支持、映射不连续）返回 false，可安全重复调用。
 */
bool init_from_screen_info(const struct screen_info* si);

bool present();
const Info* info();

/* M11.2：DRM fbcon 后端取线性帧缓冲内核虚拟基址；未启用返回 nullptr。 */
unsigned char* frame();

/* 单字符输出：处理 '\n'、'\r'、'\b'、'\t'，其余控制字符忽略，越界滚动。 */
void putc(char c);

void write(const char* s, unsigned long n);

/* 用背景色填满文本区并把光标归零。 */
void clear();

/* 前景/背景色为 0xRRGGBB；内部按 screen_info 的分量布局打包缓存。 */
void set_colors(unsigned rgb_fg, unsigned rgb_bg);

/* 虚拟终端数：tty1..tty6 各有一份独立文本缓冲，Ctrl+Alt+F1..F6 切换。 */
constexpr unsigned kVtCount = 6;

/* 向指定 VT（0..kVtCount-1）写字符/字符串，不受当前显示终端影响。 */
void vt_putc(unsigned vt, char c);
void vt_write(unsigned vt, const char* s, unsigned long n);

/* 切换当前显示的 VT（仅重绘，不改动各 VT 的输入/行规程状态）。 */
void set_active_vt(unsigned vt);
unsigned active_vt();

/* Linux KD_GRAPHICS/KD_TEXT: per-VT text console pixel output gate. */
void set_graphics_mode(unsigned vt, bool on);
bool get_graphics_mode(unsigned vt);

/* 清掉全部 VT 文本缓冲并回到 VT0；发行版模式交给 init 前调用。 */
void reset_all_vts();

/* M26：滚动历史。scroll_lines 正数向上翻（看更早的输出）、负数回实时屏；
 * scroll_pages 按可见行数翻页。view_offset() 是当前 VT 向上翻的行数
 * （0 = 实时屏）。 */
void scroll_lines(int lines);
void scroll_pages(int pages);
/* 立即回到实时屏（键盘有输入时调用，避免"翻着历史打字看不到回显"）。 */
void scroll_bottom();
unsigned view_offset();

/* -1 = 无帧缓冲（SKIP）；1 = 像素回读一致（PASS）；0 = 有帧缓冲但回读失败。 */
int selftest();

} // namespace fb
} // namespace wenkernel

#ifdef __cplusplus
extern "C" {
#endif

/*
 * kernel/lib/serial.c 的日志前端对每个字符调用，使启动日志镜像到屏幕。
 * fbcon 未启用或日志镜像关闭（发行版模式进入登录屏后）时是空操作。
 * 本函数绝不回调 serial_*，因此不会形成递归。
 */
void wenkernel_fb_putchar(char c);

/* tty 行规程输出绕过日志镜像，直接写它所属的 VT。 */
void wenkernel_fb_vt_putchar(unsigned vt, char c);
void wenkernel_fb_vt_write(unsigned vt, const char* s, unsigned long n);
void wenkernel_fb_vt_set_active(unsigned vt);
void wenkernel_fb_vt_reset(void);

/* 0 = 停止把内核日志画到屏幕（保留 tty 输出）；非 0 = 恢复镜像。 */
void wenkernel_fb_log_mirror(int on);

/* M26：滚动历史翻页桥（Shift+PageUp/PageDown、Shift+Up/Down）。
 * pages/lines > 0 向上看历史，< 0 回到实时屏。 */
void wenkernel_fb_scroll_pages(int pages);
void wenkernel_fb_scroll_lines(int lines);
void wenkernel_fb_scroll_bottom(void);
unsigned wenkernel_fb_view_offset(void);

/* Console graphics-mode gate (KD_GRAPHICS / KD_TEXT). */
int wenkernel_fb_set_graphics(unsigned vt, int on);
int wenkernel_fb_get_graphics(unsigned vt);

/* /dev/fb0 and fbdev ioctl support. */
int wenkernel_fb_present(void);
long wenkernel_fb_dev_read(unsigned char* buf, unsigned long long off,
                           unsigned long long len);
long wenkernel_fb_dev_write(const unsigned char* buf, unsigned long long off,
                            unsigned long long len);
int wenkernel_fb_geometry(unsigned long long* phys, unsigned long long* size,
                          unsigned* width, unsigned* height, unsigned* pitch,
                          unsigned* depth, unsigned* rpos, unsigned* rlen,
                          unsigned* gpos, unsigned* glen, unsigned* bpos,
                          unsigned* blen);
int wenkernel_fb_cmap_get(unsigned start, unsigned len, unsigned short* red,
                          unsigned short* green, unsigned short* blue,
                          unsigned short* transp);
int wenkernel_fb_cmap_set(unsigned start, unsigned len,
                          const unsigned short* red,
                          const unsigned short* green,
                          const unsigned short* blue,
                          const unsigned short* transp);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_DRIVERS_FB_FB_H */

