#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""BDF -> C 头文件转换器（fbcon 位图字库）。

用法: bdf2font.py <font.bdf> <out.h> <symbol> <cell_w> <cell_h> <first> <last>

只导出 [first,last] 区间的字形（本仓库只需要可打印 ASCII）。每个字形按
cell_h 字节输出，每字节一行、最高位为最左列；字形在自己的 BBX 里按
BDF 的 y 轴（原点在基线，向上为正）落到单元格内的正确行。
"""

import sys


def parse_bdf(path):
    glyphs = {}
    enc = None
    bbx = None
    rows = []
    in_bitmap = False
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("STARTCHAR"):
                enc = None
                bbx = None
                rows = []
                in_bitmap = False
            elif line.startswith("ENCODING"):
                enc = int(line.split()[1])
            elif line.startswith("BBX"):
                parts = line.split()
                bbx = tuple(int(v) for v in parts[1:5])  # w h xoff yoff
            elif line.startswith("BITMAP"):
                in_bitmap = True
            elif line.startswith("ENDCHAR"):
                if enc is not None and bbx is not None:
                    glyphs[enc] = (bbx, rows)
            elif in_bitmap:
                rows.append(line)
    return glyphs


def render(bbx, rows, cell_w, cell_h, ascent):
    w, h, xoff, yoff = bbx
    out = [0] * cell_h
    # BDF: 第一行是字形最上面一行；基线位于单元格底线上方 ascent 像素。
    top = ascent - (h + yoff)
    for ry, hexrow in enumerate(rows):
        if ry >= h:
            break
        bits = int(hexrow, 16) if hexrow else 0
        # 字形宽度可能小于单元格（居中放置：xoff 是相对原点的左偏移）
        for rx in range(w):
            if bits & (1 << (w - 1 - rx)):
                x = xoff + rx
                y = top + ry
                if 0 <= x < cell_w and 0 <= y < cell_h:
                    out[y] |= 0x80 >> x
    return out


def main():
    bdf, out_path, symbol, cw, ch, first, last = sys.argv[1:8]
    cell_w, cell_h, first, last = int(cw), int(ch), int(first), int(last)
    glyphs = parse_bdf(bdf)

    # 用 'A' 或 'H' 的 BBX 推断基线高度；缺省取 cell_h-4。
    ascent = cell_h - 4
    if ord("H") in glyphs:
        _, h, _, yoff = glyphs[ord("H")][0]
        ascent = h + yoff

    lines = []
    for code in range(first, last + 1):
        if code not in glyphs:
            data = [0] * cell_h
        else:
            bbx, rows = glyphs[code]
            data = render(bbx, rows, cell_w, cell_h, ascent)
        body = ", ".join("0x%02X" % b for b in data)
        ch_repr = chr(code)
        if ch_repr == "\\":
            ch_repr = "backslash"
        elif ch_repr == "'":
            ch_repr = "apostrophe"
        lines.append("    { %s }, /* 0x%02X */" % (body, code))

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("/* 由 tools/bdf2font.py 从 BDF 生成，请勿手工编辑。 */\n")
        f.write("static const unsigned char %s[%d][%d] = {\n" %
                (symbol, last - first + 1, cell_h))
        f.write("\n".join(lines))
        f.write("\n};\n")
    print("wrote %s: %d glyphs %dx%d" % (out_path, last - first + 1, cell_w, cell_h))


if __name__ == "__main__":
    main()
