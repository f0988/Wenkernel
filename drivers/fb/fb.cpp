/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/fb/fb.h"

#include "arch/x86_64/boot/bootparam.h"
#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"
#include "drivers/fb/font8x16.h"

/*
 * M9.11：线性帧缓冲与文本控制台实现。
 *
 * 映射策略：mmio_map() 单次上限 2 MiB，而真机面板（如 2736x1824x32bpp 约
 * 20 MiB）远超此限，因此按 2 MiB 分组连续映射。mmio_map 内部用单调递增的
 * s_mmio_next 分配虚拟地址，连续调用返回的虚拟区间天然相邻；这里仍逐组校验
 * 相邻性，一旦不相邻就放弃启用，避免写出映射区。所有分组都从页对齐的物理
 * 地址开始，页内偏移只在最终基址上加一次。
 *
 * M25：字形从 8x8 换成 8x16（Spleen，BSD-2-Clause，见 font8x16.h），并且
 * 每个文本单元带一个属性字节（低 4 位前景色、高 4 位背景色，16 色 VGA/
 * Linux 控制台调色板）。有了属性字节，SGR（ESC[...m）才有落点：启动日志、
 * `ls --color`、`top` 的颜色都靠它；重绘/滚动时颜色跟着字符一起搬。
 */

namespace wenkernel {
namespace fb {
namespace {

constexpr unsigned long long kPage = 4096ULL;
constexpr unsigned long long kMapChunk = 2ULL << 20; /* mmio_map 单次上限 */

/* 文本缓冲上限：1920x1080 时 8x16 的网格远小于此值；VT 缓冲放在 BSS，
 * 不依赖内核堆（fbcon 初始化早于 Rust heap）。 */
constexpr unsigned kMaxCols = 256;
constexpr unsigned kMaxRows = 128;

/* M26：滚动历史行数（每个 VT 一份环形缓冲）。512 行 ≈ 10 屏 1024x768
 * （48 行/屏），够翻回启动日志。历史行按 kMaxCols 定长存放，与实时缓冲
 * 的行距（cols）不同，两者之间的换算集中在 line_cells()。 */
constexpr unsigned kHistLines = 512;

/* 属性字节：低 4 位前景色，高 4 位背景色。默认亮灰前景 + 黑背景，
 * 与 Linux 控制台的默认配色一致（不是纯白，纯白长时间看刺眼）。 */
constexpr unsigned char kAttrDefault = 0x07;

/* Linux 控制台 16 色调色板（VGA 顺序）。0..7 是常规色，8..15 是亮色。 */
constexpr unsigned kPalette[16] = {
    0x000000u, 0xAA0000u, 0x00AA00u, 0xAA5500u,
    0x0000AAu, 0xAA00AAu, 0x00AAAAu, 0xAAAAAAu,
    0x555555u, 0xFF5555u, 0x55FF55u, 0xFFFF55u,
    0x5555FFu, 0xFF55FFu, 0x55FFFFu, 0xFFFFFFu,
};

struct FbState {
    bool present;
    unsigned char* virt;
    unsigned long long phys;
    unsigned long long size;
    unsigned width;
    unsigned height;
    unsigned pitch;
    unsigned depth;
    unsigned bpp;
    unsigned scale;
    unsigned cell_w;
    unsigned cell_h;
    unsigned cols;
    unsigned rows;
    /* M24：六个 VT 各有独立文本缓冲与光标；active 决定物理屏幕显示哪一份。 */
    unsigned col[kVtCount];
    unsigned row[kVtCount];
    /* M25：每个单元 = (属性 << 8) | 字符。属性让颜色随字符一起滚动/重绘。 */
    unsigned short text[kVtCount][kMaxCols * kMaxRows];
    /* M26：滚动历史。hist 是环形行缓冲（每行 kMaxCols 个单元），
     * hist_pos 是下一次写入槽位，hist_count 是有效行数（<= kHistLines）。
     * view 是"向上翻了多少行"：0 = 实时屏，>0 = 正在看历史。 */
    unsigned short hist[kVtCount][kHistLines * kMaxCols];
    unsigned hist_pos[kVtCount];
    unsigned hist_count[kVtCount];
    unsigned view[kVtCount];
    /* 每个 VT 当前的 SGR 属性（后续写入的字符用它）。 */
    unsigned char cur_attr[kVtCount];
    unsigned active;
    /* per-VT KD_GRAPHICS gate: stop touching virt while text state updates */
    bool graphics[kVtCount];
    unsigned char red_pos;
    unsigned char red_size;
    unsigned char green_pos;
    unsigned char green_size;
    unsigned char blue_pos;
    unsigned char blue_size;
    unsigned fg;
    unsigned bg;
    /* 调色板打包结果（按 screen_info 的分量布局预先 pack，绘制时零开销）。 */
    unsigned pal[16];
    /* M24：ANSI 转义序列解析状态（每 VT 一份——一条序列可能被拆到多次
     * write 里，也可能被不同 VT 的输出交错）。st: 0=空闲 1=已见 ESC
     * 2=CSI(ESC[) 3=SS3(ESC O)；priv 是 CSI 的私有前缀（'?' '>' 等）。 */
    struct EscState {
        unsigned char st;
        unsigned char np;   /* 已收集的参数个数（最多 8） */
        unsigned char has;  /* 当前参数是否有数字（区分 "0" 与缺省） */
        unsigned char priv; /* CSI 私有前缀字节，0 表示无 */
        unsigned val;       /* 当前参数值 */
        unsigned p[8];
    };
    EscState esc[kVtCount];
};

FbState s_fb;

/* 按 screen_info 的分量布局把 0xRRGGBB 打包成像素值（小端存储）。 */
unsigned pack_rgb(unsigned rgb) {
    const unsigned r = (rgb >> 16) & 0xFFu;
    const unsigned g = (rgb >> 8) & 0xFFu;
    const unsigned b = rgb & 0xFFu;
    unsigned v = 0;
    if (s_fb.red_size > 0 && s_fb.red_size <= 8) {
        v |= (r >> (8u - s_fb.red_size)) << s_fb.red_pos;
    }
    if (s_fb.green_size > 0 && s_fb.green_size <= 8) {
        v |= (g >> (8u - s_fb.green_size)) << s_fb.green_pos;
    }
    if (s_fb.blue_size > 0 && s_fb.blue_size <= 8) {
        v |= (b >> (8u - s_fb.blue_size)) << s_fb.blue_pos;
    }
    return v;
}

unsigned long long pixel_offset(unsigned x, unsigned y) {
    return (unsigned long long)y * s_fb.pitch + (unsigned long long)x * s_fb.bpp;
}

void store_pixel(unsigned long long off, unsigned v) {
    unsigned char* p = s_fb.virt + off;
    p[0] = static_cast<unsigned char>(v & 0xFFu);
    if (s_fb.bpp >= 2) {
        p[1] = static_cast<unsigned char>((v >> 8) & 0xFFu);
    }
    if (s_fb.bpp >= 3) {
        p[2] = static_cast<unsigned char>((v >> 16) & 0xFFu);
    }
    if (s_fb.bpp >= 4) {
        p[3] = static_cast<unsigned char>((v >> 24) & 0xFFu);
    }
}

unsigned load_pixel(unsigned long long off) {
    const unsigned char* p = s_fb.virt + off;
    unsigned v = p[0];
    if (s_fb.bpp >= 2) {
        v |= (unsigned)p[1] << 8;
    }
    if (s_fb.bpp >= 3) {
        v |= (unsigned)p[2] << 16;
    }
    if (s_fb.bpp >= 4) {
        v |= (unsigned)p[3] << 24;
    }
    return v;
}

void put_pixel(unsigned x, unsigned y, unsigned packed) {
    if (x >= s_fb.width || y >= s_fb.height) {
        return;
    }
    store_pixel(pixel_offset(x, y), packed);
}

/* 用背景色填满 [from,to) 字节区间；to 会夹到映射长度。
 * M26 性能：bpp==4 时按 64 位整字填（一次写两个像素），否则逐像素。
 * 这一路在滚屏时每行要刷 64 KiB，逐像素版本是 16k 次带分支的 store。 */
void fill_band(unsigned long long from, unsigned long long to) {
    if (to > s_fb.size) {
        to = s_fb.size;
    }
    if (from >= to) {
        return;
    }
    const unsigned packed = s_fb.bg;
    unsigned long long off = from;
    if (s_fb.bpp == 4) {
        const uint64_t pair = static_cast<uint64_t>(packed) |
                              (static_cast<uint64_t>(packed) << 32);
        for (; off + 8 <= to; off += 8) {
            *reinterpret_cast<uint64_t*>(s_fb.virt + off) = pair;
        }
    }
    for (; off + s_fb.bpp <= to; off += s_fb.bpp) {
        store_pixel(off, packed);
    }
}

unsigned cell_index(unsigned cx, unsigned cy) {
    return cy * s_fb.cols + cx;
}

unsigned clamp_vt(unsigned vt) {
    return vt < kVtCount ? vt : 0;
}

inline unsigned char cell_ch(unsigned short cell) {
    return static_cast<unsigned char>(cell & 0xFFu);
}

inline unsigned char cell_attr(unsigned short cell) {
    return static_cast<unsigned char>(cell >> 8);
}

inline unsigned short make_cell(unsigned char attr, unsigned char ch) {
    return static_cast<unsigned short>((static_cast<unsigned short>(attr) << 8) | ch);
}

/* 当前 VT 的 SGR 属性；越界索引（不该发生）回落到默认色。 */
inline unsigned char cur_attr_of(unsigned vt) {
    return vt < kVtCount ? s_fb.cur_attr[vt] : kAttrDefault;
}

/* 绝对行号 k 的单元数组：k < hist_count 走历史环，否则是实时屏的第
 * (k - hist_count) 行。历史行距是 kMaxCols，实时行距是 cols。 */
const unsigned short* line_cells(unsigned vt, unsigned k) {
    if (k < s_fb.hist_count[vt]) {
        const unsigned oldest =
            (s_fb.hist_pos[vt] + kHistLines - s_fb.hist_count[vt]) % kHistLines;
        return &s_fb.hist[vt][((oldest + k) % kHistLines) * kMaxCols];
    }
    return &s_fb.text[vt][(k - s_fb.hist_count[vt]) * s_fb.cols];
}

/* 实时屏正在显示（该 VT 可见且没翻历史）时才画像素。翻历史时屏幕内容
 * 由 redraw_vt 决定，后续输出只更新文本缓冲。 */
inline bool live_visible(unsigned vt) {
    return vt == s_fb.active && s_fb.view[vt] == 0 && !s_fb.graphics[vt];
}

/* 把实时屏的顶行压进历史环（调用方保证 cols > 0）。 */
void push_history_line(unsigned vt) {
    unsigned short* dst = &s_fb.hist[vt][s_fb.hist_pos[vt] * kMaxCols];
    const unsigned short* src = &s_fb.text[vt][0];
    for (unsigned col = 0; col < s_fb.cols; ++col) {
        dst[col] = src[col];
    }
    for (unsigned col = s_fb.cols; col < kMaxCols; ++col) {
        dst[col] = make_cell(kAttrDefault, ' ');
    }
    s_fb.hist_pos[vt] = (s_fb.hist_pos[vt] + 1) % kHistLines;
    if (s_fb.hist_count[vt] < kHistLines) {
        s_fb.hist_count[vt]++;
    }
}

/* 写一行字形（8 个像素）到帧缓冲。scale==1 专用快路径。
 *
 * 旧实现每个像素都走 put_pixel() -> store_pixel()：一次边界比较 + 按 bpp
 * 逐字节分支。一个字符 16x8=128 个像素，就是 128 次函数调用、上千条指令；
 * 滚屏时每行还要再来一次。这里改成"无分支选色 + 整字写入"：
 *   - bpp==4：4 个 64 位字（每个字两个像素）
 *   - bpp==3：8 个三字节像素
 *   - bpp==2：4 个 32 位字
 * 选色用 `0 - bit` 造掩码，避免逐像素跳转（位图随机，分支预测必失败）。 */
void put_glyph_row(unsigned char* dst, unsigned char bits, unsigned fg,
                   unsigned bg) {
    unsigned px[8];
    for (unsigned k = 0; k < 8; ++k) {
        const unsigned mask = 0u - ((bits >> (7u - k)) & 1u);
        px[k] = (fg & mask) | (bg & ~mask);
    }
    if (s_fb.bpp == 4) {
        for (unsigned k = 0; k < 4; ++k) {
            const uint64_t word = static_cast<uint64_t>(px[2 * k]) |
                                  (static_cast<uint64_t>(px[2 * k + 1]) << 32);
            *reinterpret_cast<uint64_t*>(dst + k * 8) = word;
        }
    } else if (s_fb.bpp == 3) {
        for (unsigned k = 0; k < 8; ++k) {
            dst[k * 3 + 0] = static_cast<unsigned char>(px[k]);
            dst[k * 3 + 1] = static_cast<unsigned char>(px[k] >> 8);
            dst[k * 3 + 2] = static_cast<unsigned char>(px[k] >> 16);
        }
    } else {
        for (unsigned k = 0; k < 8; ++k) {
            dst[k * 2 + 0] = static_cast<unsigned char>(px[k]);
            dst[k * 2 + 1] = static_cast<unsigned char>(px[k] >> 8);
        }
    }
}

void draw_cell_vt(unsigned vt, unsigned cx, unsigned cy, unsigned short cell) {
    const unsigned char ch = cell_ch(cell);
    const unsigned char attr = cell_attr(cell);
    const unsigned char* glyph = nullptr;
    if (ch >= 0x20 && ch <= 0x7E) {
        glyph = kFont8x16[ch - 0x20];
    }
    const unsigned fg = s_fb.pal[attr & 0x0Fu];
    const unsigned bg = s_fb.pal[(attr >> 4) & 0x0Fu];
    const unsigned x0 = cx * s_fb.cell_w;
    const unsigned y0 = cy * s_fb.cell_h;

    /* 快路径：不放大且整格在屏内 —— 一行字形一次整字写入。 */
    if (s_fb.scale == 1 && x0 + kFontWidth <= s_fb.width &&
        y0 + kFontHeight <= s_fb.height) {
        unsigned char* dst = s_fb.virt +
                             static_cast<unsigned long long>(y0) * s_fb.pitch +
                             static_cast<unsigned long long>(x0) * s_fb.bpp;
        for (unsigned sy = 0; sy < kFontHeight; ++sy) {
            put_glyph_row(dst, glyph != nullptr ? glyph[sy] : 0, fg, bg);
            dst += s_fb.pitch;
        }
        return;
    }

    const unsigned scale = s_fb.scale;
    for (unsigned sy = 0; sy < kFontHeight; sy++) {
        const unsigned char bits = glyph != nullptr ? glyph[sy] : 0;
        for (unsigned dy = 0; dy < scale; dy++) {
            const unsigned y = y0 + sy * scale + dy;
            if (y >= s_fb.height) {
                return;
            }
            for (unsigned sx = 0; sx < kFontWidth; sx++) {
                const unsigned packed = (bits & (0x80u >> sx)) != 0 ? fg : bg;
                const unsigned x = x0 + sx * scale;
                for (unsigned dx = 0; dx < scale; dx++) {
                    put_pixel(x + dx, y, packed);
                }
            }
        }
    }
    (void)vt; /* 字形绘制只看当前物理缓冲，vt 用于选择 text[]。 */
}

void redraw_vt(unsigned vt) {
    if (!s_fb.present || vt >= kVtCount) {
        return;
    }
    if (s_fb.graphics[vt]) {
        return;
    }
    /* 屏幕顶行对应的绝对行号：实时屏共 hist_count + rows 行，向上翻
     * view 行后顶行是 hist_count - view。 */
    const unsigned base = s_fb.hist_count[vt] - s_fb.view[vt];
    for (unsigned row = 0; row < s_fb.rows; ++row) {
        const unsigned short* cells = line_cells(vt, base + row);
        for (unsigned col = 0; col < s_fb.cols; ++col) {
            draw_cell_vt(vt, col, row, cells[col]);
        }
    }
}

/* 帧缓冲整体上移一行。M26 性能：原来是 `virt[i] = virt[i+shift]` 逐字节，
 * 1024x768x32 一次滚屏就是 3.08 MB / 300 万次 load+store，控制台滚屏因此
 * 只有每秒几十行。改成 8 字节整字（src/dst 都是 8 字节对齐：virt 页对齐，
 * shift = cell_h*pitch 恒为 8 的倍数），指令数直接少一个数量级。
 * dst < src 且区间重叠，向前搬移是 memmove 的正确方向。 */
void scroll_copy(unsigned long long total, unsigned long long shift) {
    unsigned char* dst = s_fb.virt;
    const unsigned char* src = s_fb.virt + shift;
    unsigned long long i = 0;
    for (; i + 8 <= total; i += 8) {
        *reinterpret_cast<uint64_t*>(dst + i) =
            *reinterpret_cast<const uint64_t*>(src + i);
    }
    for (; i < total; ++i) {
        dst[i] = src[i];
    }
}

/* 文本缓冲上移一行。缓冲区是行主序（index = row*cols + col），整段是
 * 连续的 (rows-1)*cols 个单元，直接整字搬；旧代码按"列外层、行内层"访问，
 * 每取一个单元就跨一条缓存行（stride = cols*2 = 256 B），等于全表 miss。 */
void move_cells_up(unsigned vt) {
    unsigned short* base = s_fb.text[vt];
    const unsigned cols = s_fb.cols;
    const unsigned total = (s_fb.rows - 1) * cols;
    unsigned i = 0;
    for (; i + 4 <= total; i += 4) {
        *reinterpret_cast<uint64_t*>(base + i) =
            *reinterpret_cast<const uint64_t*>(base + i + cols);
    }
    for (; i < total; ++i) {
        base[i] = base[i + cols];
    }
    /* 新露出的末行用默认色，避免把上一行的背景色拖成整屏色带。 */
    unsigned short* last = base + total;
    const unsigned short blank = make_cell(kAttrDefault, ' ');
    for (unsigned col = 0; col < cols; ++col) {
        last[col] = blank;
    }
}

void scroll_up_vt(unsigned vt) {
    if (s_fb.rows < 2 || s_fb.cols == 0) {
        return;
    }
    /* 即将离开屏幕的顶行进历史（翻着历史时也一样，保证不丢内容）。 */
    push_history_line(vt);
    move_cells_up(vt);
    if (s_fb.view[vt] > 0) {
        /* 正在翻历史：底部又新增一行，view 跟着加一，屏幕内容保持不动
         * （直到 view 撞上 hist_count，再往后就按历史滑动）。 */
        if (s_fb.view[vt] < s_fb.hist_count[vt]) {
            s_fb.view[vt]++;
        }
        return;
    }
    if (vt == s_fb.active && !s_fb.graphics[vt]) {
        const unsigned long long shift = (unsigned long long)s_fb.cell_h * s_fb.pitch;
        const unsigned long long total = (unsigned long long)(s_fb.rows - 1) * shift;
        scroll_copy(total, shift);
        fill_band(total, total + shift);
    }
}

void newline_vt(unsigned vt) {
    s_fb.col[vt] = 0;
    if (s_fb.row[vt] + 1 >= s_fb.rows) {
        scroll_up_vt(vt);
    } else {
        s_fb.row[vt]++;
    }
}

void advance_vt(unsigned vt) {
    if (s_fb.col[vt] + 1 >= s_fb.cols) {
        newline_vt(vt);
    } else {
        s_fb.col[vt]++;
    }
}

void clear_text_vt(unsigned vt) {
    /* 只清可见网格（rows*cols），不必清满 kMaxRows 的预留区。 */
    const unsigned total = s_fb.rows * s_fb.cols;
    const unsigned short blank = make_cell(kAttrDefault, ' ');
    for (unsigned i = 0; i < total; ++i) {
        s_fb.text[vt][i] = blank;
    }
    s_fb.col[vt] = 0;
    s_fb.row[vt] = 0;
    s_fb.cur_attr[vt] = kAttrDefault;
    /* 清屏回到实时屏；历史保留（Linux 控制台的 clear 也不清 scrollback，
     * reset_all_vts 才会连历史一起丢）。 */
    s_fb.view[vt] = 0;
}

/* 把 [from,to) 这段线性单元擦成空格（同时重绘当前显示的那一份）。
 * 用当前 SGR 属性擦：`ESC[41m ESC[K` 这种"用背景色刷到行尾"的写法
 * 才能得到整行色条（top/less 的状态行依赖它）。 */
void erase_cells_vt(unsigned vt, unsigned from, unsigned to) {
    const unsigned total = s_fb.cols * s_fb.rows;
    if (to > total) {
        to = total;
    }
    if (from >= to) {
        return;
    }
    const unsigned short blank = make_cell(cur_attr_of(vt), ' ');
    for (unsigned i = from; i < to; ++i) {
        s_fb.text[vt][i] = blank;
    }
    if (live_visible(vt)) {
        for (unsigned i = from; i < to; ++i) {
            draw_cell_vt(vt, i % s_fb.cols, i / s_fb.cols, blank);
        }
    }
}

void esc_push_param(FbState::EscState& e) {
    if (e.np < 8) {
        e.p[e.np] = e.has ? e.val : 0;
        e.np++;
    }
    e.has = 0;
    e.val = 0;
}

/* SGR：ESC[...m。只落地 16 色 + 粗体/反显，其余（斜体/下划线/闪烁/
 * 真彩 38;5/38;2）忽略——位图字形没有这些效果，乱猜反而会串色。 */
void esc_apply_sgr(unsigned vt, const FbState::EscState& e) {
    unsigned char& a = s_fb.cur_attr[vt];
    if (e.np == 0) {
        a = kAttrDefault;
        return;
    }
    for (unsigned i = 0; i < e.np; ++i) {
        const unsigned p = e.p[i];
        unsigned fg = a & 0x0Fu;
        unsigned bg = (a >> 4) & 0x0Fu;
        if (p == 0) {
            a = kAttrDefault;
        } else if (p == 1) { /* 粗体：前景升到亮色档 */
            if (fg < 8) {
                fg += 8;
            }
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p == 22) { /* 取消粗体 */
            if (fg >= 8) {
                fg -= 8;
            }
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p >= 30 && p <= 37) {
            fg = (fg & 0x8u) | (p - 30u);
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p == 39) {
            fg = 7;
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p >= 40 && p <= 47) {
            bg = p - 40u;
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p == 49) {
            bg = 0;
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p >= 90 && p <= 97) {
            fg = p - 90u + 8u;
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p >= 100 && p <= 107) {
            bg = p - 100u + 8u;
            a = static_cast<unsigned char>((bg << 4) | fg);
        } else if (p == 7 || p == 27) { /* 反显开/关：对调前后景 */
            a = static_cast<unsigned char>(((fg & 0x0Fu) << 4) | (bg & 0x0Fu));
        }
        /* 2 半亮 / 3 斜体 / 4 下划线 / 5 闪烁 / 8 隐藏 / 21 双下划线：忽略 */
    }
}

/* CSI 终止字节的落地动作。只实现"画得对"所必需的那几个；DSR（ESC[6n
 * 查询）、私有模式（?25 光标显隐）等静默忽略——本控制台无光标，且行规程
 * 会吞掉输入方向的转义序列，回 CPR 没有意义（busybox 超时后取缺省值）。 */
void esc_apply_csi(unsigned vt, const FbState::EscState& e, unsigned char fin) {
    const unsigned a = e.np > 0 ? e.p[0] : 0;
    const unsigned b = e.np > 1 ? e.p[1] : 0;
    const int last_row = static_cast<int>(s_fb.rows) - 1;
    const int last_col = static_cast<int>(s_fb.cols) - 1;
    int row = static_cast<int>(s_fb.row[vt]);
    int col = static_cast<int>(s_fb.col[vt]);
    switch (fin) {
    case 'A': /* CUU：上移 n 行 */
        row -= static_cast<int>(a ? a : 1);
        if (row < 0) row = 0;
        break;
    case 'B': /* CUD */
        row += static_cast<int>(a ? a : 1);
        if (row > last_row) row = last_row;
        break;
    case 'C': /* CUF */
        col += static_cast<int>(a ? a : 1);
        if (col > last_col) col = last_col;
        break;
    case 'D': /* CUB */
        col -= static_cast<int>(a ? a : 1);
        if (col < 0) col = 0;
        break;
    case 'H': /* CUP */
    case 'f': /* HVP */
        row = static_cast<int>(a ? a : 1) - 1;
        col = static_cast<int>(b ? b : 1) - 1;
        if (row > last_row) row = last_row;
        if (col > last_col) col = last_col;
        if (row < 0) row = 0;
        if (col < 0) col = 0;
        break;
    case 'J': /* ED：0=光标到屏尾 1=屏首到光标 2/3=整屏 */
        if (a == 0) {
            erase_cells_vt(vt, static_cast<unsigned>(row * (int)s_fb.cols + col),
                           s_fb.cols * s_fb.rows);
        } else if (a == 1) {
            erase_cells_vt(vt, 0, static_cast<unsigned>(row * (int)s_fb.cols + col + 1));
        } else {
            erase_cells_vt(vt, 0, s_fb.cols * s_fb.rows);
        }
        break;
    case 'K': /* EL：0=到行尾 1=行首到光标 2=整行 */
        if (a == 0) {
            erase_cells_vt(vt, static_cast<unsigned>(row * (int)s_fb.cols + col),
                           static_cast<unsigned>((row + 1) * (int)s_fb.cols));
        } else if (a == 1) {
            erase_cells_vt(vt, static_cast<unsigned>(row * (int)s_fb.cols),
                           static_cast<unsigned>(row * (int)s_fb.cols + col + 1));
        } else {
            erase_cells_vt(vt, static_cast<unsigned>(row * (int)s_fb.cols),
                           static_cast<unsigned>((row + 1) * (int)s_fb.cols));
        }
        break;
    case 'm': /* SGR：颜色/粗体/反显 */
        esc_apply_sgr(vt, e);
        break;
    default: /* 'n' DSR、'h'/'l' 私有模式等：忽略 */
        break;
    }
    s_fb.row[vt] = static_cast<unsigned>(row);
    s_fb.col[vt] = static_cast<unsigned>(col);
}

/* 转义序列状态机。任何非法/未实现的序列整体丢弃，绝不把参数字节漏到屏上。 */
void esc_feed(unsigned vt, unsigned char ch) {
    FbState::EscState& e = s_fb.esc[vt];
    if (e.st == 0) {
        /* 调用方只在 ch == ESC 时进来 */
        e.st = 1;
        e.np = 0;
        e.has = 0;
        e.val = 0;
        e.priv = 0;
        return;
    }
    if (e.st == 1) {
        if (ch == '[') {
            e.st = 2;
            e.np = 0;
            e.has = 0;
            e.val = 0;
            e.priv = 0;
        } else if (ch == 'O') {
            e.st = 3; /* SS3：ESC O <byte>，吃掉一个字节 */
        } else {
            e.st = 0;
            if (ch == 'c') { /* RIS：复位到左上角、清屏、颜色回默认 */
                clear_text_vt(vt);
                if (vt == s_fb.active) {
                    redraw_vt(vt);
                }
            }
        }
        return;
    }
    if (e.st == 3) {
        e.st = 0;
        return;
    }
    /* CSI 参数体 */
    if (ch >= '0' && ch <= '9') {
        if (e.val < 10000u) {
            e.val = e.val * 10u + static_cast<unsigned>(ch - '0');
        }
        e.has = 1;
        return;
    }
    if (ch == ';') {
        esc_push_param(e);
        return;
    }
    if (ch >= 0x40 && ch <= 0x7E) { /* 终止字节 */
        esc_push_param(e);
        e.st = 0;
        esc_apply_csi(vt, e, ch);
        return;
    }
    if (ch >= 0x20 && ch <= 0x2F) {
        /* 中间字节（含 '?' '>' '!' 等私有前缀）忽略，继续等终止字节。 */
        e.priv = ch;
        return;
    }
    /* 其它（含被截断的序列遇到 \r\n）：放弃本条，不吞掉这个字节之后的内容。 */
    e.st = 0;
}

void putc_vt(unsigned vt, char c) {
    if (!s_fb.present || s_fb.cols == 0 || s_fb.rows == 0) {
        return;
    }
    vt = clamp_vt(vt);
    const unsigned char ch = static_cast<unsigned char>(c);
    /* M24：先走 ANSI 转义序列状态机，再谈可见字符。
     * 为什么必须在这里吃掉：busybox 行编辑在打印提示符前会发 ESC[6n 查询
     * 光标位置（FEATURE_EDITING_ASK_TERMINAL）。老代码把所有 <0x20 的控制
     * 字节直接 return，于是 ESC 被吞、后面的 "[6n" 当成普通字符画了出来——
     * 屏幕上就多出一行 "[6n"。这里按 CSI 语法整体吃掉，并给常用序列
     * （光标定位/擦除/清屏/SGR 颜色）真实效果，ls --color、less、top 才能
     * 正常显示。 */
    if (s_fb.esc[vt].st != 0 || ch == 0x1B) {
        esc_feed(vt, ch);
        return;
    }
    if (ch == '\n') {
        newline_vt(vt);
        return;
    }
    if (ch == '\r') {
        s_fb.col[vt] = 0;
        return;
    }
    if (ch == '\b') {
        if (s_fb.col[vt] > 0) {
            s_fb.col[vt]--;
            const unsigned idx = cell_index(s_fb.col[vt], s_fb.row[vt]);
            const unsigned short blank = make_cell(cur_attr_of(vt), ' ');
            s_fb.text[vt][idx] = blank;
            if (live_visible(vt)) {
                draw_cell_vt(vt, s_fb.col[vt], s_fb.row[vt], blank);
            }
        }
        return;
    }
    if (ch == '\t') {
        const unsigned next = (s_fb.col[vt] + 8u) & ~7u;
        if (next >= s_fb.cols) {
            newline_vt(vt);
        } else {
            s_fb.col[vt] = next;
        }
        return;
    }
    if (ch < 0x20 || ch == 0x7F) {
        return;
    }
    if (s_fb.col[vt] >= s_fb.cols || s_fb.row[vt] >= s_fb.rows) {
        newline_vt(vt);
    }
    const unsigned short cell = make_cell(cur_attr_of(vt), ch);
    s_fb.text[vt][cell_index(s_fb.col[vt], s_fb.row[vt])] = cell;
    if (live_visible(vt)) {
        draw_cell_vt(vt, s_fb.col[vt], s_fb.row[vt], cell);
    }
    advance_vt(vt);
}

void zero_state() {
    unsigned char* p = reinterpret_cast<unsigned char*>(&s_fb);
    for (unsigned i = 0; i < sizeof(FbState); i++) {
        p[i] = 0;
    }
}

} // namespace

bool init_from_screen_info(const screen_info* si) {
    if (si == nullptr) {
        return false;
    }
    if (si->lfb_width == 0 || si->lfb_height == 0 || si->lfb_depth == 0) {
        return false;
    }
    const unsigned width = si->lfb_width;
    const unsigned height = si->lfb_height;
    const unsigned depth = si->lfb_depth;
    if (depth != 24 && depth != 32) {
        serial_write_str("[fb] unsupported depth=");
        serial_write_dec(depth);
        serial_puts_line(" (only 24/32 bpp); fbcon disabled");
        return false;
    }
    const unsigned bpp = depth / 8u;
    const unsigned min_pitch = width * bpp;
    /* lfb_linelength 缺失时按紧凑布局推算；小于紧凑值说明数值不可信。 */
    const unsigned pitch =
        si->lfb_linelength >= min_pitch ? si->lfb_linelength : min_pitch;

    const unsigned long long phys = (unsigned long long)si->lfb_base |
                                    ((unsigned long long)si->ext_lfb_base << 32);
    if (phys == 0) {
        serial_puts_line("[fb] screen_info has no framebuffer base; fbcon disabled");
        return false;
    }
    /*
     * 映射长度按 height*pitch 实算，不采信 screen_info.lfb_size：该字段在
     * VESA/GRUB 语义里是 64 KiB 单位，各处填法不一致，按字节解释会映射不足。
     */
    const unsigned long long need = (unsigned long long)height * pitch;
    if (need == 0 || need >> 32 != 0) {
        return false;
    }

    const unsigned long long page_off = phys & (kPage - 1);
    const unsigned long long map_phys = phys - page_off;
    const unsigned long long map_need = need + page_off;
    const unsigned long long pages = (map_need + kPage - 1) / kPage;

    zero_state();
    unsigned long long done_pages = 0;
    unsigned char* base = nullptr;
    while (done_pages < pages) {
        unsigned long long group = (kMapChunk) / kPage;
        if (done_pages + group > pages) {
            group = pages - done_pages;
        }
        const uint64_t v =
            wenkernel::arch::mmio_map(map_phys + done_pages * kPage, group * kPage);
        if (v == 0) {
            serial_puts_line("[fb] framebuffer mapping failed; fbcon disabled");
            zero_state();
            return false;
        }
        if (base == nullptr) {
            base = reinterpret_cast<unsigned char*>(v);
        } else if (reinterpret_cast<unsigned char*>(v) != base + done_pages * kPage) {
            serial_puts_line("[fb] framebuffer mapping not contiguous; fbcon disabled");
            zero_state();
            return false;
        }
        done_pages += group;
    }

    s_fb.present = true;
    /* pages==0（need==0）时循环不会执行，base 仍为 nullptr；先挡住，
     * 避免空指针加 page_off 的未定义行为。 */
    if (base == nullptr || pages == 0) {
        serial_puts_line("[fb] empty framebuffer range; fbcon disabled");
        zero_state();
        return false;
    }
    s_fb.virt = base + page_off;
    s_fb.phys = phys;
    s_fb.size = pages * kPage;
    s_fb.width = width;
    s_fb.height = height;
    s_fb.pitch = pitch;
    s_fb.depth = depth;
    s_fb.bpp = bpp;

    s_fb.red_pos = si->red_pos;
    s_fb.red_size = si->red_size;
    s_fb.green_pos = si->green_pos;
    s_fb.green_size = si->green_size;
    s_fb.blue_pos = si->blue_pos;
    s_fb.blue_size = si->blue_size;
    if (s_fb.red_size == 0 || s_fb.green_size == 0 || s_fb.blue_size == 0) {
        /* 分量布局缺失时按 0x00RRGGBB 的小端解释（BGRA/8:8:8）。 */
        s_fb.red_pos = 16;
        s_fb.red_size = 8;
        s_fb.green_pos = 8;
        s_fb.green_size = 8;
        s_fb.blue_pos = 0;
        s_fb.blue_size = 8;
    }

    /* 8x16 字形本身已有一倍于旧 8x8 的纵向空间，放大倍数因此下调一档：
     * 1024x768 用 1 倍得到经典 128x48 终端网格，高分屏才放大。 */
    unsigned scale = 1;
    if (height >= 1600) {
        scale = 3;
    } else if (height >= 900) {
        scale = 2;
    }
    s_fb.scale = scale;
    s_fb.cell_w = kFontWidth * scale;
    s_fb.cell_h = kFontHeight * scale;
    s_fb.cols = width / s_fb.cell_w;
    s_fb.rows = height / s_fb.cell_h;
    if (s_fb.cols == 0 || s_fb.rows == 0 || s_fb.cols > kMaxCols || s_fb.rows > kMaxRows) {
        serial_puts_line("[fb] text grid out of range for vt buffers; fbcon disabled");
        zero_state();
        return false;
    }

    for (unsigned i = 0; i < 16; ++i) {
        s_fb.pal[i] = pack_rgb(kPalette[i]);
    }
    set_colors(0xBFBFBFu, 0x000000u);
    reset_all_vts();

    serial_write_str("[fb] fbcon ready base=");
    serial_write_hex(s_fb.phys);
    serial_write_str(" mapped=");
    serial_write_hex(s_fb.size);
    serial_write_str(" res=");
    serial_write_dec(width);
    serial_write_str("x");
    serial_write_dec(height);
    serial_write_str(" depth=");
    serial_write_dec(depth);
    serial_write_str(" pitch=");
    serial_write_dec(pitch);
    serial_write_str(" grid=");
    serial_write_dec(s_fb.cols);
    serial_write_str("x");
    serial_write_dec(s_fb.rows);
    serial_write_str(" scale=");
    serial_write_dec(scale);
    serial_write_str(" rgb=");
    serial_write_dec(s_fb.red_size);
    serial_write_str("/");
    serial_write_dec(s_fb.red_pos);
    serial_write_str(" ");
    serial_write_dec(s_fb.green_size);
    serial_write_str("/");
    serial_write_dec(s_fb.green_pos);
    serial_write_str(" ");
    serial_write_dec(s_fb.blue_size);
    serial_write_str("/");
    serial_write_dec(s_fb.blue_pos);
    serial_puts_line("");
    return true;
}

bool present() { return s_fb.present; }

unsigned char* frame() { return s_fb.present ? s_fb.virt : nullptr; }

const Info* info() {
    static Info out;
    if (!s_fb.present) {
        return nullptr;
    }
    out.phys = s_fb.phys;
    out.size = s_fb.size;
    out.width = s_fb.width;
    out.height = s_fb.height;
    out.pitch = s_fb.pitch;
    out.depth = s_fb.depth;
    out.scale = s_fb.scale;
    out.cell_w = s_fb.cell_w;
    out.cell_h = s_fb.cell_h;
    out.cols = s_fb.cols;
    out.rows = s_fb.rows;
    return &out;
}

void putc(char c) { putc_vt(s_fb.active, c); }

void vt_putc(unsigned vt, char c) { putc_vt(vt, c); }

void write(const char* s, unsigned long n) {
    if (s == nullptr) {
        return;
    }
    for (unsigned long i = 0; i < n; i++) {
        putc(s[i]);
    }
}

void vt_write(unsigned vt, const char* s, unsigned long n) {
    if (s == nullptr) {
        return;
    }
    for (unsigned long i = 0; i < n; i++) {
        vt_putc(vt, s[i]);
    }
}

unsigned active_vt() { return s_fb.active; }

void set_active_vt(unsigned vt) {
    if (!s_fb.present) {
        return;
    }
    vt = clamp_vt(vt);
    if (vt == s_fb.active) {
        return;
    }
    s_fb.active = vt;
    redraw_vt(vt);
}

/* M26：翻看滚动历史。lines > 0 向上（看更早的输出），< 0 向下（回实时屏），
 * 越界自动夹到 [0, hist_count]。 */
void scroll_lines(int lines) {
    if (!s_fb.present) {
        return;
    }
    const unsigned vt = s_fb.active;
    /* 用 64 位算：调用方会用 ±INT_MAX 表示"跳到顶/底"，32 位相加会溢出。 */
    long long target = static_cast<long long>(s_fb.view[vt]) + lines;
    if (target < 0) {
        target = 0;
    }
    if (target > static_cast<long long>(s_fb.hist_count[vt])) {
        target = static_cast<long long>(s_fb.hist_count[vt]);
    }
    if (static_cast<unsigned>(target) == s_fb.view[vt]) {
        return;
    }
    s_fb.view[vt] = static_cast<unsigned>(target);
    redraw_vt(vt);
}

/* 按页翻（PageUp/PageDown）：一页 = 可见行数，与常见终端一致。 */
void scroll_pages(int pages) {
    if (!s_fb.present || pages == 0) {
        return;
    }
    const int step = static_cast<int>(s_fb.rows > 1 ? s_fb.rows - 1 : 1);
    scroll_lines(pages * step);
}

/* 回到实时屏（有键盘输入时调用：翻着历史还继续打字会让人以为输入丢了）。 */
void scroll_bottom() {
    if (!s_fb.present || s_fb.view[s_fb.active] == 0) {
        return;
    }
    s_fb.view[s_fb.active] = 0;
    redraw_vt(s_fb.active);
}

unsigned view_offset() {
    return s_fb.present ? s_fb.view[s_fb.active] : 0;
}

void reset_all_vts() {
    if (!s_fb.present) {
        return;
    }
    for (unsigned vt = 0; vt < kVtCount; ++vt) {
        clear_text_vt(vt);
        /* M26：复位连滚动历史一起丢掉，否则下次登录还能翻到上一次会话。 */
        s_fb.hist_pos[vt] = 0;
        s_fb.hist_count[vt] = 0;
        s_fb.view[vt] = 0;
        /* 复位时丢掉半条转义序列，否则下一条输出会接着解析残体。 */
        s_fb.esc[vt].st = 0;
        s_fb.esc[vt].np = 0;
        s_fb.esc[vt].has = 0;
        s_fb.esc[vt].val = 0;
        s_fb.esc[vt].priv = 0;
        s_fb.graphics[vt] = false;
    }
    s_fb.active = 0;
    fill_band(0, (unsigned long long)s_fb.rows * s_fb.cell_h * s_fb.pitch);
}

void clear() {
    if (!s_fb.present) {
        return;
    }
    clear_text_vt(s_fb.active);
    if (!s_fb.graphics[s_fb.active]) {
        fill_band(0, (unsigned long long)s_fb.rows * s_fb.cell_h * s_fb.pitch);
    }
}

void set_graphics_mode(unsigned vt, bool on) {
    if (vt >= kVtCount) {
        return;
    }
    s_fb.graphics[vt] = on;
    if (!on && s_fb.present && vt == s_fb.active) {
        redraw_vt(vt);
    }
}

bool get_graphics_mode(unsigned vt) {
    return vt < kVtCount ? s_fb.graphics[vt] : false;
}

void set_colors(unsigned rgb_fg, unsigned rgb_bg) {
    s_fb.fg = pack_rgb(rgb_fg);
    s_fb.bg = pack_rgb(rgb_bg);
    /* 调色板的 7 号（默认前景）与 0 号（默认背景）跟随调用方指定的值：
     * 这样既保留 16 色 SGR，又允许发行版模式用更柔和的灰做正文色。 */
    s_fb.pal[7] = s_fb.fg;
    s_fb.pal[0] = s_fb.bg;
}

#if WENKERNEL_SELFTEST
int selftest() {
    if (!s_fb.present) {
        serial_puts_line("[fb] selftest SKIP (no linear framebuffer)");
        return -1;
    }
    const unsigned long long off = pixel_offset(s_fb.width - 1, s_fb.height - 1);
    const unsigned saved = load_pixel(off);
    store_pixel(off, s_fb.fg);
    const unsigned readback = load_pixel(off);
    store_pixel(off, saved);

    /* M25：SGR 落点自测——在 VT0 左上角写一个 "ESC[31mX"，检查单元属性
     * 是否变成"红字黑底"，随后把单元、属性、光标原样恢复，不污染屏幕。
     * 颜色链路（解析 → 属性字节 → 调色板）任何一环断了这里都会 FAIL。 */
    const unsigned save_col = s_fb.col[0];
    const unsigned save_row = s_fb.row[0];
    const unsigned char save_attr = s_fb.cur_attr[0];
    const unsigned short save_cell = s_fb.text[0][0];
    s_fb.col[0] = 0;
    s_fb.row[0] = 0;
    const char sgr[] = "\x1b[31mX";
    for (unsigned i = 0; i < sizeof(sgr) - 1; ++i) {
        putc_vt(0, sgr[i]);
    }
    const bool sgr_ok =
        cell_ch(s_fb.text[0][0]) == 'X' && cell_attr(s_fb.text[0][0]) == 0x01;
    s_fb.text[0][0] = save_cell;
    s_fb.cur_attr[0] = save_attr;
    s_fb.col[0] = save_col;
    s_fb.row[0] = save_row;
    if (s_fb.active == 0) {
        draw_cell_vt(0, 0, 0, save_cell);
    }

    const bool ok = readback == s_fb.fg && s_fb.cols > 0 && s_fb.rows > 0 &&
                    s_fb.size >= (unsigned long long)s_fb.height * s_fb.pitch &&
                    sgr_ok;

    /* M26：滚动历史自测——往 VT1 写两屏多的行，顶行必须落进历史环；
     * 翻页后 view 落在 (0, hist_count]，再翻回底部归零。测试结束清空 VT1
     * 的历史与文本，并重绘当前屏，屏幕不留痕迹。 */
    bool hist_ok = true;
    {
        const unsigned save_active = s_fb.active;
        clear_text_vt(1);
        s_fb.hist_pos[1] = 0;
        s_fb.hist_count[1] = 0;
        for (unsigned i = 0; i < s_fb.rows * 2 + 2; ++i) {
            putc_vt(1, static_cast<char>('a' + (i % 26)));
            putc_vt(1, '\n');
        }
        hist_ok = hist_ok && s_fb.hist_count[1] >= s_fb.rows;
        const unsigned short* oldest = line_cells(1, 0);
        hist_ok = hist_ok && cell_ch(oldest[0]) >= 'a' && cell_ch(oldest[0]) <= 'z';
        const unsigned saved_count = s_fb.hist_count[1];
        s_fb.active = 1;
        scroll_pages(1);
        hist_ok = hist_ok && s_fb.view[1] > 0 && s_fb.view[1] <= saved_count;
        scroll_lines(-0x7FFFFFFF);
        hist_ok = hist_ok && s_fb.view[1] == 0;
        s_fb.active = save_active;
        clear_text_vt(1);
        s_fb.hist_pos[1] = 0;
        s_fb.hist_count[1] = 0;
        if (s_fb.active == 0) {
            redraw_vt(0);
        }
    }

    if (ok && hist_ok) {
        serial_puts_line("[fb] selftest PASS (pixel write/readback, SGR attr, scrollback)");
        return 1;
    }
    serial_puts_line("[fb] selftest FAIL (pixel readback / SGR attr / scrollback mismatch)");
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

int fbdev_geometry(unsigned long long* phys, unsigned long long* size,
                   unsigned* width, unsigned* height, unsigned* pitch,
                   unsigned* depth, unsigned* rpos, unsigned* rlen,
                   unsigned* gpos, unsigned* glen, unsigned* bpos,
                   unsigned* blen) {
    if (!s_fb.present) {
        return -19;
    }
    if (phys == nullptr || size == nullptr || width == nullptr ||
        height == nullptr || pitch == nullptr || depth == nullptr ||
        rpos == nullptr || rlen == nullptr || gpos == nullptr ||
        glen == nullptr || bpos == nullptr || blen == nullptr) {
        return -22;
    }
    *phys = s_fb.phys;
    *size = s_fb.size;
    *width = s_fb.width;
    *height = s_fb.height;
    *pitch = s_fb.pitch;
    *depth = s_fb.depth;
    *rpos = s_fb.red_pos;
    *rlen = s_fb.red_size;
    *gpos = s_fb.green_pos;
    *glen = s_fb.green_size;
    *bpos = s_fb.blue_pos;
    *blen = s_fb.blue_size;
    return 0;
}

unsigned short fbdev_expand_color(unsigned value, unsigned bits) {
    if (bits == 0) {
        return 0;
    }
    if (bits >= 16) {
        return static_cast<unsigned short>(value >> (bits - 16));
    }
    const unsigned long long mask = (1ULL << bits) - 1ULL;
    return static_cast<unsigned short>((static_cast<unsigned long long>(value & mask) * 65535ULL) / mask);
}

unsigned fbdev_palette_value(unsigned rgb) {
    const unsigned r = (rgb >> 16) & 0xFF;
    const unsigned g = (rgb >> 8) & 0xFF;
    const unsigned b = rgb & 0xFF;
    return (r << s_fb.red_pos) | (g << s_fb.green_pos) | (b << s_fb.blue_pos);
}

int fbdev_cmap_get(unsigned start, unsigned len, unsigned short* red,
                   unsigned short* green, unsigned short* blue,
                   unsigned short* transp) {
    if (!s_fb.present) {
        return -19;
    }
    if (len == 0) {
        return 0;
    }
    if (start >= 16 || len > 16 - start) {
        return -22;
    }
    for (unsigned i = 0; i < len; ++i) {
        const unsigned p = s_fb.pal[start + i];
        const unsigned r = (p >> s_fb.red_pos) & ((1u << s_fb.red_size) - 1u);
        const unsigned g = (p >> s_fb.green_pos) & ((1u << s_fb.green_size) - 1u);
        const unsigned b = (p >> s_fb.blue_pos) & ((1u << s_fb.blue_size) - 1u);
        if (red != nullptr) red[i] = fbdev_expand_color(r, s_fb.red_size);
        if (green != nullptr) green[i] = fbdev_expand_color(g, s_fb.green_size);
        if (blue != nullptr) blue[i] = fbdev_expand_color(b, s_fb.blue_size);
        if (transp != nullptr) transp[i] = 0;
    }
    return 0;
}

int fbdev_cmap_set(unsigned start, unsigned len, const unsigned short* red,
                   const unsigned short* green, const unsigned short* blue,
                   const unsigned short* transp) {
    (void)transp;
    if (!s_fb.present) {
        return -19;
    }
    if (len == 0) {
        return 0;
    }
    if (start >= 16 || len > 16 - start) {
        return -22;
    }
    for (unsigned i = 0; i < len; ++i) {
        const unsigned r = red != nullptr ? (red[i] >> 8) : 0;
        const unsigned g = green != nullptr ? (green[i] >> 8) : 0;
        const unsigned b = blue != nullptr ? (blue[i] >> 8) : 0;
        s_fb.pal[start + i] = fbdev_palette_value((r << 16) | (g << 8) | b);
    }
    return 0;
}

} // namespace fb
} // namespace wenkernel

namespace {
/* 启动日志镜像开关：dist 模式进入登录屏前关闭，避免 getty 输出与自测日志
 * 混在同一屏。tty 行规程走 wenkernel_fb_vt_putchar，不受此开关影响。 */
bool s_log_mirror = true;
}

extern "C" void wenkernel_fb_putchar(char c) {
    if (s_log_mirror && wenkernel::fb::present()) {
        wenkernel::fb::putc(c);
    }
}

extern "C" void wenkernel_fb_vt_putchar(unsigned vt, char c) {
    if (wenkernel::fb::present()) {
        wenkernel::fb::vt_putc(vt, c);
    }
}

extern "C" void wenkernel_fb_vt_write(unsigned vt, const char* s, unsigned long n) {
    if (wenkernel::fb::present()) {
        wenkernel::fb::vt_write(vt, s, n);
    }
}

extern "C" void wenkernel_fb_vt_set_active(unsigned vt) {
    wenkernel::fb::set_active_vt(vt);
}

extern "C" void wenkernel_fb_vt_reset(void) {
    wenkernel::fb::reset_all_vts();
}

/* M26：滚动历史翻页。pages > 0 向上看历史，< 0 回到实时屏；
 * lines 同理按行。键盘驱动在 Shift+PageUp/PageDown、Shift+Up/Down 时调用，
 * 先于行规程消费——cooked 模式会把 ESC 序列整体吞掉，方向键到不了应用。 */
extern "C" void wenkernel_fb_scroll_pages(int pages) {
    if (wenkernel::fb::present()) {
        wenkernel::fb::scroll_pages(pages);
    }
}

extern "C" void wenkernel_fb_scroll_lines(int lines) {
    if (wenkernel::fb::present()) {
        wenkernel::fb::scroll_lines(lines);
    }
}

extern "C" void wenkernel_fb_scroll_bottom(void) {
    if (wenkernel::fb::present()) {
        wenkernel::fb::scroll_bottom();
    }
}

extern "C" unsigned wenkernel_fb_view_offset(void) {
    return wenkernel::fb::view_offset();
}

extern "C" void wenkernel_fb_log_mirror(int on) {
    s_log_mirror = on != 0;
}

extern "C" int wenkernel_fb_set_graphics(unsigned vt, int on) {
    if (vt >= wenkernel::fb::kVtCount) {
        return -22;
    }
    wenkernel::fb::set_graphics_mode(vt, on != 0);
    return 0;
}

extern "C" int wenkernel_fb_get_graphics(unsigned vt) {
    return wenkernel::fb::get_graphics_mode(vt) ? 1 : 0;
}

extern "C" int wenkernel_fb_present(void) {
    return wenkernel::fb::present() ? 1 : 0;
}

extern "C" long wenkernel_fb_dev_read(unsigned char* buf,
                                      unsigned long long off,
                                      unsigned long long len) {
    if (!wenkernel::fb::present()) {
        return -19;
    }
    const wenkernel::fb::Info* info = wenkernel::fb::info();
    const unsigned char* frame = wenkernel::fb::frame();
    if (info == nullptr || frame == nullptr || buf == nullptr) {
        return -22;
    }
    if (off >= info->size || len == 0) {
        return 0;
    }
    unsigned long long n = len;
    if (n > info->size - off) {
        n = info->size - off;
    }
    for (unsigned long long i = 0; i < n; ++i) {
        buf[i] = frame[off + i];
    }
    return static_cast<long>(n);
}

extern "C" long wenkernel_fb_dev_write(const unsigned char* buf,
                                       unsigned long long off,
                                       unsigned long long len) {
    if (!wenkernel::fb::present()) {
        return -19;
    }
    const wenkernel::fb::Info* info = wenkernel::fb::info();
    unsigned char* frame = wenkernel::fb::frame();
    if (info == nullptr || frame == nullptr || buf == nullptr) {
        return -22;
    }
    if (off >= info->size || len == 0) {
        return 0;
    }
    unsigned long long n = len;
    if (n > info->size - off) {
        n = info->size - off;
    }
    for (unsigned long long i = 0; i < n; ++i) {
        frame[off + i] = buf[i];
    }
    return static_cast<long>(n);
}

extern "C" int wenkernel_fb_geometry(
    unsigned long long* phys, unsigned long long* size, unsigned* width,
    unsigned* height, unsigned* pitch, unsigned* depth, unsigned* rpos,
    unsigned* rlen, unsigned* gpos, unsigned* glen, unsigned* bpos,
    unsigned* blen) {
    return wenkernel::fb::fbdev_geometry(phys, size, width, height, pitch,
                                         depth, rpos, rlen, gpos, glen, bpos,
                                         blen);
}

extern "C" int wenkernel_fb_cmap_get(unsigned start, unsigned len,
                                     unsigned short* red,
                                     unsigned short* green,
                                     unsigned short* blue,
                                     unsigned short* transp) {
    return wenkernel::fb::fbdev_cmap_get(start, len, red, green, blue, transp);
}

extern "C" int wenkernel_fb_cmap_set(unsigned start, unsigned len,
                                     const unsigned short* red,
                                     const unsigned short* green,
                                     const unsigned short* blue,
                                     const unsigned short* transp) {
    return wenkernel::fb::fbdev_cmap_set(start, len, red, green, blue, transp);
}
