// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::fsabi::{
    Attr, InodeOps, Superblock, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE, NODE_SOCKET,
    NODE_SYMLINK,
};

/// 卷上超级块魔数（小端 "hsqs"）。
const SQ_MAGIC: u32 = 0x7371_7368;
/// 内核侧超级块 magic（沿用 WenKernel 各后端的 "WENKERN*" 惯例）。
const SQ_FS_MAGIC: u64 = 0x5745_4E4B_4552_4E53; /* "WENKERNS" */
/// 目录项里最长可上送 VFS 的名字（WENKERNEL_VFS_NAME_MAX - 1）。
const VFS_NAME_MAX: usize = 256;
/// 超级块里表示「该表不存在」的 u64。
const INVALID_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// 文件 inode 里表示「没有 fragment」的 fragment 索引。
const NO_FRAGMENT: u32 = 0xFFFF_FFFF;
/// 元数据块解压后的上限。
const METADATA_MAX: usize = 8192;
/// 每个元数据块能容纳的 fragment 条目数。
const FRAGMENTS_PER_BLOCK: usize = METADATA_MAX / 16;
/// 每个元数据块能容纳的 id 条目数。
const IDS_PER_BLOCK: usize = METADATA_MAX / 4;
/// 一个游标最多连续读多少个元数据块（防损坏镜像自旋）。
const MAX_CURSOR_BLOCKS: u32 = 4096;
/// 目录 file_size 的读取上限（防损坏镜像诱导巨大分配）。
const MAX_DIR_BYTES: u64 = 1 << 20;
/// 单个文件的普通块数上限（防损坏镜像诱导超长扫描）。
const MAX_FILE_BLOCKS: u64 = 1 << 20;
/// 单个 symlink 目标长度上限（与 Linux PATH_MAX 对齐）。
const MAX_SYMLINK: u32 = 4096;
/// zlib 头的 compression method（DEFLATE = 8）。
const ZLIB_CM_DEFLATE: u8 = 8;
/// DEFLATE 最大码长。
const MAX_BITS: usize = 15;

const ENODEV: i32 = -19;
const EIO: i32 = -5;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EROFS: i32 = -30;
const ENOENT: i32 = -2;
const ENAMETOOLONG: i32 = -36;
const EOPNOTSUPP: i32 = -95;

unsafe extern "C" {
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_blk_testimage_register(data: *const u8, len: u64) -> i32;
    fn wenkernel_blk_testimage_release(index: u32);
}

/* ------------------------------------------------------------------ */
/* 小端读取（全部走 get()/try_from，越界返回 -EIO，不做裸下标）        */
/* ------------------------------------------------------------------ */

fn bytes_at(b: &[u8], off: usize, n: usize) -> Result<&[u8], i32> {
    let end = off.checked_add(n).ok_or(EIO)?;
    b.get(off..end).ok_or(EIO)
}

fn rd16(b: &[u8], off: usize) -> Result<u16, i32> {
    let s = bytes_at(b, off, 2)?;
    let a: [u8; 2] = s.try_into().map_err(|_| EIO)?;
    Ok(u16::from_le_bytes(a))
}

fn rd32(b: &[u8], off: usize) -> Result<u32, i32> {
    let s = bytes_at(b, off, 4)?;
    let a: [u8; 4] = s.try_into().map_err(|_| EIO)?;
    Ok(u32::from_le_bytes(a))
}

fn rd64(b: &[u8], off: usize) -> Result<u64, i32> {
    let s = bytes_at(b, off, 8)?;
    let a: [u8; 8] = s.try_into().map_err(|_| EIO)?;
    Ok(u64::from_le_bytes(a))
}

/* ------------------------------------------------------------------ */
/* 卷私有数据                                                          */
/* ------------------------------------------------------------------ */

struct SqData {
    blk: u32,
    block_size: u32,
    compression: u16,
    inode_table_start: u64,
    dir_table_start: u64,
    fragment_table_start: u64,
    fragment_entry_count: u32,
    id_table_start: u64,
    id_count: u16,
    bytes_used: u64,
    root_inode_ref: u64,
}

fn blk_read_exact(blk: u32, off: u64, buf: &mut [u8]) -> Result<(), i32> {
    let mut done: usize = 0;
    while done < buf.len() {
        let want = buf.len() - done;
        let at = off.checked_add(done as u64).ok_or(EIO)?;
        let dst = buf.get_mut(done..).ok_or(EIO)?;
        let got = unsafe { wenkernel_blk_read(blk, at, dst.as_mut_ptr(), want as u64) };
        if got <= 0 {
            return Err(EIO);
        }
        let got = got as usize;
        if got > want {
            return Err(EIO);
        }
        done += got;
    }
    Ok(())
}

/* ------------------------------------------------------------------ */
/* 元数据块与游标                                                      */
/* ------------------------------------------------------------------ */

/// 读一个元数据块。返回 (解压后内容, 盘上消耗字节数)。
fn read_meta_block(d: &SqData, abs: u64) -> Result<(Vec<u8>, u64), i32> {
    let hdr_end = abs.checked_add(2).ok_or(EIO)?;
    if hdr_end > d.bytes_used {
        return Err(EIO);
    }
    let mut hdr = [0u8; 2];
    blk_read_exact(d.blk, abs, &mut hdr)?;
    let word = u16::from_le_bytes(hdr);
    let stored = (word & 0x7FFF) as usize;
    let uncompressed = word & 0x8000 != 0;
    if stored == 0 || stored > METADATA_MAX {
        return Err(EIO);
    }
    let body_end = hdr_end.checked_add(stored as u64).ok_or(EIO)?;
    if body_end > d.bytes_used {
        return Err(EIO);
    }
    let mut raw = vec![0u8; stored];
    blk_read_exact(d.blk, hdr_end, &mut raw)?;
    let used = 2 + stored as u64;
    if uncompressed {
        return Ok((raw, used));
    }
    let out = decompress_block(d, &raw, METADATA_MAX)?;
    if out.is_empty() || out.len() > METADATA_MAX {
        return Err(EIO);
    }
    Ok((out, used))
}

/// 顺序读元数据流的游标：块间自动跨块，块内按解压后偏移。
struct MetaCursor {
    abs: u64,
    buf: Vec<u8>,
    pos: usize,
    blocks: u32,
}

impl MetaCursor {
    fn new(abs: u64) -> MetaCursor {
        MetaCursor {
            abs,
            buf: Vec::new(),
            pos: 0,
            blocks: 0,
        }
    }

    fn load(&mut self, d: &SqData) -> Result<(), i32> {
        if self.blocks >= MAX_CURSOR_BLOCKS {
            return Err(EIO);
        }
        let (data, used) = read_meta_block(d, self.abs)?;
        self.abs = self.abs.checked_add(used).ok_or(EIO)?;
        self.blocks += 1;
        if data.is_empty() {
            return Err(EIO);
        }
        self.buf = data;
        self.pos = 0;
        Ok(())
    }

    fn skip(&mut self, d: &SqData, mut n: usize) -> Result<(), i32> {
        while n > 0 {
            if self.pos >= self.buf.len() {
                self.load(d)?;
            }
            let avail = self.buf.len() - self.pos;
            let step = if n < avail { n } else { avail };
            self.pos += step;
            n -= step;
        }
        Ok(())
    }

    fn take(&mut self, d: &SqData, n: usize) -> Result<Vec<u8>, i32> {
        let mut out: Vec<u8> = Vec::with_capacity(if n < 64 { n } else { 64 });
        while out.len() < n {
            if self.pos >= self.buf.len() {
                self.load(d)?;
            }
            let avail = self.buf.len() - self.pos;
            let want = (n - out.len()).min(avail);
            let end = self.pos.checked_add(want).ok_or(EIO)?;
            let chunk = self.buf.get(self.pos..end).ok_or(EIO)?;
            out.extend_from_slice(chunk);
            self.pos = end;
        }
        Ok(out)
    }
}

/* ------------------------------------------------------------------ */
/* deflate / zlib 解压（依据 RFC 1951 与 zlib 位序约定实现）             */
/* ------------------------------------------------------------------ */

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> BitReader<'a> {
        BitReader {
            data,
            pos: 0,
            bit: 0,
        }
    }

    fn bit1(&mut self) -> Result<u32, i32> {
        let byte = match self.data.get(self.pos) {
            Some(v) => *v,
            None => return Err(EIO),
        };
        let b = (byte >> self.bit) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.pos += 1;
        }
        Ok(b as u32)
    }

    /// 非 Huffman 数据元素：按「自身 LSB 先」当整数读。
    fn bits(&mut self, n: u32) -> Result<u32, i32> {
        let mut v: u32 = 0;
        let mut i: u32 = 0;
        while i < n {
            if self.bit1()? != 0 {
                v |= 1 << i;
            }
            i += 1;
        }
        Ok(v)
    }

    /// stored 块前对齐到字节边界。
    fn align(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }
}

/// canonical Huffman 解码表（count + 按码长排序的符号表，puff 式逐位解码）。
struct Huffman {
    count: [u16; MAX_BITS + 1],
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, i32> {
        let mut count = [0u16; MAX_BITS + 1];
        for &l in lengths {
            let l = l as usize;
            if l > MAX_BITS {
                return Err(EIO);
            }
            count[l] = count[l].saturating_add(1);
        }
        /* 码长必须不过度订阅；允许「不完整」（单一距离码等特例）。 */
        let mut left: i32 = 1;
        let mut len = 1;
        while len <= MAX_BITS {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 {
                return Err(EIO);
            }
            len += 1;
        }
        let mut offs = [0u32; MAX_BITS + 2];
        let mut len = 1;
        while len <= MAX_BITS {
            offs[len + 1] = offs[len] + count[len] as u32;
            len += 1;
        }
        let total = *offs.get(MAX_BITS + 1).ok_or(EIO)? as usize;
        let mut symbol = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let slot = *offs.get(l as usize).ok_or(EIO)? as usize;
            let dst = symbol.get_mut(slot).ok_or(EIO)?;
            *dst = sym as u16;
            let bump = offs.get_mut(l as usize).ok_or(EIO)?;
            *bump = bump.checked_add(1).ok_or(EIO)?;
        }
        Ok(Huffman { count, symbol })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16, i32> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        let mut len = 1;
        while len <= MAX_BITS {
            code |= br.bit1()? as i32;
            let cnt = *self.count.get(len).ok_or(EIO)? as i32;
            if cnt > 0 && code - first < cnt {
                let idx = index + (code - first);
                if idx < 0 {
                    return Err(EIO);
                }
                return match self.symbol.get(idx as usize) {
                    Some(s) => Ok(*s),
                    None => Err(EIO),
                };
            }
            index += cnt;
            first = (first + cnt) << 1;
            code <<= 1;
            len += 1;
        }
        Err(EIO)
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
    3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn fixed_huffman() -> Result<(Huffman, Huffman), i32> {
    let mut lit = [0u8; 288];
    let mut i = 0usize;
    while i < 288 {
        let l: u8 = if i < 144 {
            8
        } else if i < 256 {
            9
        } else if i < 280 {
            7
        } else {
            8
        };
        let slot = lit.get_mut(i).ok_or(EIO)?;
        *slot = l;
        i += 1;
    }
    let dist = [5u8; 32];
    Ok((Huffman::new(&lit)?, Huffman::new(&dist)?))
}

const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn dynamic_huffman(br: &mut BitReader) -> Result<(Huffman, Huffman), i32> {
    let hlit = br.bits(5)? as usize + 257;
    let hdist = br.bits(5)? as usize + 1;
    let hclen = br.bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 || hclen > 19 {
        return Err(EIO);
    }
    let mut cl = [0u8; 19];
    let mut i = 0usize;
    while i < hclen {
        let v = br.bits(3)? as u8;
        let at = *CODE_LENGTH_ORDER.get(i).ok_or(EIO)?;
        let slot = cl.get_mut(at).ok_or(EIO)?;
        *slot = v;
        i += 1;
    }
    let clh = Huffman::new(&cl)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut n = 0usize;
    while n < total {
        let sym = clh.decode(br)?;
        match sym {
            0..=15 => {
                let slot = lengths.get_mut(n).ok_or(EIO)?;
                *slot = sym as u8;
                n += 1;
            }
            16 => {
                if n == 0 {
                    return Err(EIO);
                }
                let prev = *lengths.get(n - 1).ok_or(EIO)?;
                let rep = 3 + br.bits(2)? as usize;
                if n.checked_add(rep).ok_or(EIO)? > total {
                    return Err(EIO);
                }
                let mut k = 0;
                while k < rep {
                    let slot = lengths.get_mut(n).ok_or(EIO)?;
                    *slot = prev;
                    n += 1;
                    k += 1;
                }
            }
            17 | 18 => {
                let rep = if sym == 17 {
                    3 + br.bits(3)? as usize
                } else {
                    11 + br.bits(7)? as usize
                };
                if n.checked_add(rep).ok_or(EIO)? > total {
                    return Err(EIO);
                }
                n += rep; /* 长度 0，vec 已清零 */
            }
            _ => return Err(EIO),
        }
    }
    let lit = Huffman::new(lengths.get(..hlit).ok_or(EIO)?)?;
    let dist = Huffman::new(lengths.get(hlit..total).ok_or(EIO)?)?;
    Ok((lit, dist))
}

fn inflate_codes(
    br: &mut BitReader,
    out: &mut Vec<u8>,
    max: usize,
    lit: &Huffman,
    dist: &Huffman,
) -> Result<(), i32> {
    loop {
        let sym = lit.decode(br)?;
        if sym < 256 {
            if out.len() >= max {
                return Err(EIO);
            }
            out.push(sym as u8);
            continue;
        }
        if sym == 256 {
            return Ok(());
        }
        let li = (sym as usize).wrapping_sub(257);
        let lbase = *LENGTH_BASE.get(li).ok_or(EIO)? as usize;
        let lextra = *LENGTH_EXTRA.get(li).ok_or(EIO)?;
        let len = lbase + br.bits(lextra as u32)? as usize;
        let dsym = dist.decode(br)? as usize;
        let dbase = *DIST_BASE.get(dsym).ok_or(EIO)? as usize;
        let dextra = *DIST_EXTRA.get(dsym).ok_or(EIO)?;
        let d = dbase + br.bits(dextra as u32)? as usize;
        if d == 0 || d > out.len() {
            return Err(EIO);
        }
        if out.len().checked_add(len).ok_or(EIO)? > max {
            return Err(EIO);
        }
        let start = out.len() - d;
        let mut k = 0usize;
        while k < len {
            /* 允许重叠复制：源区间随输出增长而延长（distance=1 的 RLE 即此形态）。 */
            let b = match out.get(start + k) {
                Some(v) => *v,
                None => return Err(EIO),
            };
            out.push(b);
            k += 1;
        }
    }
}

fn inflate_stored(br: &mut BitReader, out: &mut Vec<u8>, max: usize) -> Result<(), i32> {
    br.align();
    let len = br.bits(16)? as usize;
    let nlen = br.bits(16)? as usize;
    if len != (!nlen & 0xFFFF) {
        return Err(EIO);
    }
    if out.len().checked_add(len).ok_or(EIO)? > max {
        return Err(EIO);
    }
    let mut i = 0usize;
    while i < len {
        let b = br.bits(8)? as u8;
        out.push(b);
        i += 1;
    }
    Ok(())
}

/// zlib 流解压。`max` 是解压输出上限（块大小或 8192），超出即 -EIO（防解压炸弹）。
pub(crate) fn inflate_zlib(raw: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    let cmf = match raw.first() {
        Some(v) => *v,
        None => return Err(EIO),
    };
    let flg = match raw.get(1) {
        Some(v) => *v,
        None => return Err(EIO),
    };
    if cmf & 0x0F != ZLIB_CM_DEFLATE {
        return Err(EIO);
    }
    if ((cmf as u32) << 8 | flg as u32) % 31 != 0 {
        return Err(EIO);
    }
    if flg & 0x20 != 0 {
        /* FDICT：需要预置字典，squashfs 不会生成。 */
        return Err(EOPNOTSUPP);
    }
    let body = raw.get(2..).ok_or(EIO)?;
    inflate_raw(body, max)
}

/// gzip 包装（RFC 1952）：跳过 10 字节固定头与可选字段，再解原始 DEFLATE。
///
/// 尾部 CRC32/ISIZE 不校验（与 Linux `decompress_inflate` 一致）；解压上限
/// 由调用方给出，压缩流截断/越界都会在 inflate_raw 里回 -EIO。
pub(crate) fn inflate_gzip(raw: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    if raw.len() < 18 || raw[0] != 0x1F || raw[1] != 0x8B || raw[2] != 8 {
        return Err(EIO);
    }
    let flg = raw[3];
    if flg & 0xE0 != 0 {
        return Err(EIO);
    }
    let mut off = 10usize;
    if flg & 0x04 != 0 {
        /* FEXTRA：2 字节小端 xlen + xlen 字节。 */
        let lo = *raw.get(off).ok_or(EIO)? as usize;
        let hi = *raw.get(off + 1).ok_or(EIO)? as usize;
        off = off.checked_add(2 + (lo | (hi << 8))).ok_or(EIO)?;
    }
    if flg & 0x08 != 0 {
        off = skip_cstr(raw, off)?;
    }
    if flg & 0x10 != 0 {
        off = skip_cstr(raw, off)?;
    }
    if flg & 0x02 != 0 {
        off = off.checked_add(2).ok_or(EIO)?;
    }
    let body = raw.get(off..).ok_or(EIO)?;
    inflate_raw(body, max)
}

fn skip_cstr(raw: &[u8], mut off: usize) -> Result<usize, i32> {
    loop {
        if *raw.get(off).ok_or(EIO)? == 0 {
            return Ok(off + 1);
        }
        off += 1;
    }
}

fn inflate_raw(body: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    let mut out: Vec<u8> = Vec::with_capacity(if max < 4096 { max } else { 4096 });
    let mut br = BitReader::new(body);
    let mut blocks: u32 = 0;
    loop {
        if blocks >= MAX_CURSOR_BLOCKS {
            return Err(EIO);
        }
        blocks += 1;
        let last = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => inflate_stored(&mut br, &mut out, max)?,
            1 => {
                let (lit, dist) = fixed_huffman()?;
                inflate_codes(&mut br, &mut out, max, &lit, &dist)?;
            }
            2 => {
                let (lit, dist) = dynamic_huffman(&mut br)?;
                inflate_codes(&mut br, &mut out, max, &lit, &dist)?;
            }
            _ => return Err(EIO),
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn decompress_block(d: &SqData, raw: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    match d.compression {
        1 => crate::codec::zlib_block(raw, max),
        4 => crate::codec::xz_block(raw, max),
        5 => crate::codec::lz4_block(raw, max),
        6 => crate::codec::zstd_block(raw, max),
        _ => {
            crate::klog!(
                "[squashfs] compressed block but compression id {} unsupported",
                d.compression
            );
            Err(EOPNOTSUPP)
        }
    }
}

/* ------------------------------------------------------------------ */
/* inode 解析                                                          */
/* ------------------------------------------------------------------ */

struct InodeInfo {
    itype: u16,
    perm: u16,
    uid_idx: u16,
    gid_idx: u16,
    mtime: u32,
    number: u32,
    /* 目录 */
    dir_start: u64,
    dir_offset: u16,
    dir_size: u64,
    /* 普通文件 */
    blocks_start: u64,
    frag_index: u32,
    frag_offset: u32,
    file_size: u64,
    sparse: u64,
    nlink: u32,
    /* 符号链接 */
    target_size: u32,
    target: Vec<u8>,
    /* 设备 */
    dev: u32,
}

fn empty_inode() -> InodeInfo {
    InodeInfo {
        itype: 0,
        perm: 0,
        uid_idx: 0,
        gid_idx: 0,
        mtime: 0,
        number: 0,
        dir_start: 0,
        dir_offset: 0,
        dir_size: 0,
        blocks_start: 0,
        frag_index: NO_FRAGMENT,
        frag_offset: 0,
        file_size: 0,
        sparse: 0,
        nlink: 1,
        target_size: 0,
        target: Vec::new(),
        dev: 0,
    }
}

fn read_inode(d: &SqData, ino: u64) -> Result<InodeInfo, i32> {
    /* ino = (block << 16) | offset，block 相对 inode_table_start。 */
    let block_off = (ino >> 16) & 0xFFFF_FFFF;
    let in_block = (ino & 0xFFFF) as usize;
    let start = d.inode_table_start.checked_add(block_off).ok_or(EIO)?;
    if start >= d.bytes_used {
        return Err(EIO);
    }
    let mut cur = MetaCursor::new(start);
    cur.skip(d, in_block)?;
    let head = cur.take(d, 16)?;
    let mut info = empty_inode();
    info.itype = rd16(&head, 0)?;
    info.perm = rd16(&head, 2)? & 0o7777;
    info.uid_idx = rd16(&head, 4)?;
    info.gid_idx = rd16(&head, 6)?;
    info.mtime = rd32(&head, 8)?;
    info.number = rd32(&head, 12)?;
    if info.number == 0 {
        return Err(EIO);
    }
    match info.itype {
        /* 基础目录 */
        1 => {
            let b = cur.take(d, 16)?;
            info.dir_start = rd32(&b, 0)? as u64;
            info.nlink = rd32(&b, 4)?;
            info.dir_size = rd16(&b, 8)? as u64;
            info.dir_offset = rd16(&b, 10)?;
        }
        /* 扩展目录 */
        8 => {
            let b = cur.take(d, 24)?;
            info.nlink = rd32(&b, 0)?;
            info.dir_size = rd32(&b, 4)? as u64;
            info.dir_start = rd32(&b, 8)? as u64;
            info.dir_offset = rd16(&b, 18)?;
        }
        /* 基础普通文件 */
        2 => {
            let b = cur.take(d, 16)?;
            info.blocks_start = rd32(&b, 0)? as u64;
            info.frag_index = rd32(&b, 4)?;
            info.frag_offset = rd32(&b, 8)?;
            info.file_size = rd32(&b, 12)? as u64;
            info.nlink = 1;
        }
        /* 扩展普通文件 */
        9 => {
            let b = cur.take(d, 40)?;
            info.blocks_start = rd64(&b, 0)?;
            info.file_size = rd64(&b, 8)?;
            info.sparse = rd64(&b, 16)?;
            info.nlink = rd32(&b, 24)?;
            info.frag_index = rd32(&b, 28)?;
            info.frag_offset = rd32(&b, 32)?;
        }
        /* 符号链接（3 基础 / 10 扩展） */
        3 | 10 => {
            let b = cur.take(d, 8)?;
            info.nlink = rd32(&b, 0)?;
            info.target_size = rd32(&b, 4)?;
            if info.target_size > MAX_SYMLINK {
                return Err(EIO);
            }
            let t = cur.take(d, info.target_size as usize)?;
            info.file_size = info.target_size as u64;
            info.target = t;
        }
        /* 块/字符设备（4/5 基础、11/12 扩展） */
        4 | 5 | 11 | 12 => {
            let b = cur.take(d, 8)?;
            info.nlink = rd32(&b, 0)?;
            info.dev = rd32(&b, 4)?;
        }
        /* FIFO / socket（6/7 基础、13/14 扩展） */
        6 | 7 | 13 | 14 => {
            let b = cur.take(d, 4)?;
            info.nlink = rd32(&b, 0)?;
        }
        other => {
            crate::klog!("[squashfs] inode {:#x}: unknown type {}", ino, other);
            return Err(EOPNOTSUPP);
        }
    }
    Ok(info)
}

/* ------------------------------------------------------------------ */
/* 每调用一次的 inode 元数据流起点（供块大小顺序扫描用）               */
/* ------------------------------------------------------------------ */

/// inode 固定部分之后的位置（用于顺序读 block_sizes）。
fn inode_tail_cursor(d: &SqData, ino: u64, fixed: usize) -> Result<MetaCursor, i32> {
    let block_off = (ino >> 16) & 0xFFFF_FFFF;
    let in_block = (ino & 0xFFFF) as usize;
    let start = d.inode_table_start.checked_add(block_off).ok_or(EIO)?;
    let mut cur = MetaCursor::new(start);
    cur.skip(d, in_block.checked_add(fixed).ok_or(EIO)?)?;
    Ok(cur)
}

/* ------------------------------------------------------------------ */
/* fragment 表与 id 表                                                 */
/* ------------------------------------------------------------------ */

/// 查一个 fragment 条目：返回 (卷内绝对偏移, 带标志的盘上长度)。
fn fragment_entry(d: &SqData, index: u32) -> Result<(u64, u32), i32> {
    if index >= d.fragment_entry_count {
        return Err(EIO);
    }
    if d.fragment_table_start == INVALID_U64 || d.fragment_table_start == 0 {
        return Err(EIO);
    }
    let block = (index as usize) / FRAGMENTS_PER_BLOCK;
    let within = (index as usize) % FRAGMENTS_PER_BLOCK;
    let list_pos = d
        .fragment_table_start
        .checked_add((block as u64).checked_mul(8).ok_or(EIO)?)
        .ok_or(EIO)?;
    let mut raw = [0u8; 8];
    blk_read_exact(d.blk, list_pos, &mut raw)?;
    let meta_abs = u64::from_le_bytes(raw);
    /* 索引表里存的是**卷内绝对偏移**（与 Linux squashfs_read_metadata 一致）。 */
    if meta_abs >= d.bytes_used {
        return Err(EIO);
    }
    let mut cur = MetaCursor::new(meta_abs);
    cur.skip(d, within.checked_mul(16).ok_or(EIO)?)?;
    let e = cur.take(d, 16)?;
    Ok((rd64(&e, 0)?, rd32(&e, 8)?))
}

/// 解析一个 uid/gid 索引；无 id 表时回 0。
fn lookup_id(d: &SqData, index: u16) -> Result<u32, i32> {
    if d.id_table_start == INVALID_U64 || d.id_table_start == 0 || d.id_count == 0 {
        return Ok(0);
    }
    if index >= d.id_count {
        return Ok(0);
    }
    let block = (index as usize) / IDS_PER_BLOCK;
    let within = (index as usize) % IDS_PER_BLOCK;
    let list_pos = d
        .id_table_start
        .checked_add((block as u64).checked_mul(8).ok_or(EIO)?)
        .ok_or(EIO)?;
    let mut raw = [0u8; 8];
    blk_read_exact(d.blk, list_pos, &mut raw)?;
    let meta_abs = u64::from_le_bytes(raw);
    if meta_abs >= d.bytes_used {
        return Err(EIO);
    }
    let mut cur = MetaCursor::new(meta_abs);
    cur.skip(d, within.checked_mul(4).ok_or(EIO)?)?;
    let v = cur.take(d, 4)?;
    rd32(&v, 0)
}

/* ------------------------------------------------------------------ */
/* 目录遍历                                                            */
/* ------------------------------------------------------------------ */

struct DirEntry {
    name: Vec<u8>,
    ino: u64,
    etype: u16,
}

struct DirWalker {
    cur: MetaCursor,
    left: u64,
    pending: u32,
    batch_start: u64,
}

impl DirWalker {
    fn new(d: &SqData, di: &InodeInfo) -> Result<DirWalker, i32> {
        if di.itype != 1 && di.itype != 8 {
            return Err(ENOTDIR);
        }
        let bytes = di.dir_size.checked_sub(3).unwrap_or(0);
        if bytes > MAX_DIR_BYTES {
            return Err(EIO);
        }
        let abs = d
            .dir_table_start
            .checked_add(di.dir_start)
            .ok_or(EIO)?;
        if abs >= d.bytes_used {
            return Err(EIO);
        }
        let mut cur = MetaCursor::new(abs);
        cur.skip(d, di.dir_offset as usize)?;
        Ok(DirWalker {
            cur,
            left: bytes,
            pending: 0,
            batch_start: 0,
        })
    }

    fn next(&mut self, d: &SqData) -> Result<Option<DirEntry>, i32> {
        if self.left == 0 {
            return Ok(None);
        }
        if self.pending == 0 {
            if self.left < 12 {
                return Ok(None);
            }
            let h = self.cur.take(d, 12)?;
            let count = rd32(&h, 0)?;
            let start = rd32(&h, 4)? as u64;
            if count > 255 {
                return Err(EIO);
            }
            if start >= d.bytes_used.saturating_sub(d.inode_table_start) {
                return Err(EIO);
            }
            self.batch_start = start;
            self.pending = count + 1;
            self.left -= 12;
        }
        if self.left < 8 {
            return Ok(None);
        }
        let e = self.cur.take(d, 8)?;
        let offset = rd16(&e, 0)? as u64;
        let etype = rd16(&e, 4)?;
        let nsize = rd16(&e, 6)? as usize + 1;
        if nsize > 256 {
            return Err(EIO);
        }
        self.left -= 8;
        if (nsize as u64) > self.left {
            return Err(EIO);
        }
        let name = self.cur.take(d, nsize)?;
        self.left -= nsize as u64;
        self.pending -= 1;
        let ino = (self.batch_start << 16) | offset;
        Ok(Some(DirEntry { name, ino, etype }))
    }
}

fn node_type_of(itype: u16) -> u32 {
    match itype {
        1 | 8 => NODE_DIR,
        2 | 9 => NODE_FILE,
        3 | 10 => NODE_SYMLINK,
        4 | 11 => NODE_BLOCKDEV,
        5 | 12 => NODE_CHARDEV,
        7 | 14 => NODE_SOCKET,
        /* 6/13 FIFO 及未知值按普通文件处理（VFS 无 FIFO 节点类型）。 */
        _ => NODE_FILE,
    }
}

fn copy_name(dst: *mut u8, name: &[u8]) -> Result<(), i32> {
    if dst.is_null() {
        return Err(EINVAL);
    }
    let n = name.len();
    if n + 1 > VFS_NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    unsafe {
        for (i, &b) in name.iter().enumerate() {
            dst.add(i).write(b);
        }
        dst.add(n).write(0);
    }
    Ok(())
}

fn name_of(p: *const u8) -> Result<Vec<u8>, i32> {
    if p.is_null() {
        return Err(EINVAL);
    }
    let mut out: Vec<u8> = Vec::with_capacity(16);
    let mut i = 0usize;
    while i < VFS_NAME_MAX {
        let b = unsafe { p.add(i).read() };
        if b == 0 {
            if out.is_empty() {
                return Err(ENOENT);
            }
            return Ok(out);
        }
        out.push(b);
        i += 1;
    }
    Err(ENAMETOOLONG)
}

/* ------------------------------------------------------------------ */
/* VFS 回调                                                            */
/* ------------------------------------------------------------------ */

fn data_of(sb: *mut Superblock) -> Result<&'static SqData, i32> {
    if sb.is_null() {
        return Err(EINVAL);
    }
    let magic = unsafe { (*sb).magic };
    if magic != SQ_FS_MAGIC {
        return Err(EINVAL);
    }
    let p = unsafe { (*sb).fs_data } as *const SqData;
    if p.is_null() {
        return Err(EINVAL);
    }
    Ok(unsafe { &*p })
}

unsafe extern "C" fn op_lookup(
    sb: *mut Superblock,
    parent: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let d = match data_of(sb) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let want = match name_of(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let di = match read_inode(d, parent) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut walker = match DirWalker::new(d, &di) {
        Ok(v) => v,
        Err(e) => return e,
    };
    loop {
        let ent = match walker.next(d) {
            Ok(Some(v)) => v,
            Ok(None) => return ENOENT,
            Err(e) => return e,
        };
        if ent.name.as_slice() == want.as_slice() {
            if !out_ino.is_null() {
                unsafe { *out_ino = ent.ino };
            }
            if !out_type.is_null() {
                unsafe { *out_type = node_type_of(ent.etype) };
            }
            return 0;
        }
    }
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    let d = match data_of(sb) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if out.is_null() {
        return EINVAL;
    }
    let info = match read_inode(d, ino) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let uid = match lookup_id(d, info.uid_idx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let gid = match lookup_id(d, info.gid_idx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut attr = Attr {
        ino,
        typ: node_type_of(info.itype),
        mode: info.perm as u32,
        size: 0,
        nlink: if info.nlink == 0 { 1 } else { info.nlink as u64 },
        uid,
        gid,
        rdev: 0,
        atime_sec: info.mtime as i64,
        atime_nsec: 0,
        mtime_sec: info.mtime as i64,
        mtime_nsec: 0,
        ctime_sec: info.mtime as i64,
        ctime_nsec: 0,
    };
    match info.itype {
        1 | 8 => attr.size = info.dir_size,
        2 | 9 => attr.size = info.file_size,
        3 | 10 => attr.size = info.target_size as u64,
        4 | 5 | 11 | 12 => {
            /* 老式 dev 编码 (major << 8) | minor。 */
            let major = (info.dev & 0x000F_FF00) >> 8;
            let minor = (info.dev & 0x0000_00FF) | ((info.dev >> 12) & 0x000F_FF00);
            attr.rdev = (((major & 0xFF) as u64) << 8) | ((minor & 0xFF) as u64);
        }
        _ => attr.size = 0,
    }
    unsafe { *out = attr };
    0
}

unsafe extern "C" fn op_read(
    sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    offset: u64,
    len: u64,
) -> i64 {
    let d = match data_of(sb) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    let info = match read_inode(d, ino) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    match info.itype {
        2 | 9 => read_file(d, ino, &info, buf, offset, len),
        3 | 10 => read_mem(buf, &info.target, offset, len),
        1 | 8 => EISDIR as i64,
        _ => 0,
    }
}

fn read_mem(buf: *mut u8, src: &[u8], offset: u64, len: u64) -> i64 {
    if offset >= src.len() as u64 {
        return 0;
    }
    let avail = src.len() as u64 - offset;
    let n = if len < avail { len } else { avail };
    if n == 0 {
        return 0;
    }
    if buf.is_null() {
        return EINVAL as i64;
    }
    /* offset/n 都已和 src.len() 比较过，切片必然成功。 */
    let s = match src.get(offset as usize..offset.wrapping_add(n) as usize) {
        Some(v) => v,
        None => return EIO as i64,
    };
    unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), buf, n as usize) };
    n as i64
}

fn read_file(
    d: &SqData,
    ino: u64,
    info: &InodeInfo,
    buf: *mut u8,
    offset: u64,
    len: u64,
) -> i64 {
    let size = info.file_size;
    if offset >= size || len == 0 {
        return 0;
    }
    if buf.is_null() {
        return EINVAL as i64;
    }
    let want = if len < size - offset { len } else { size - offset };
    let end = match offset.checked_add(want) {
        Some(v) => v,
        None => return EIO as i64,
    };
    let bs = d.block_size as u64;
    if bs == 0 {
        return EIO as i64;
    }
    let has_frag = info.frag_index != NO_FRAGMENT;
    let total_blocks = if has_frag {
        size / bs
    } else {
        size.checked_add(bs - 1).map(|v| v / bs).unwrap_or(0)
    };
    if total_blocks > MAX_FILE_BLOCKS {
        crate::klog!("[squashfs] {}: too many blocks {}", ino, total_blocks);
        return EIO as i64;
    }
    let fixed = if info.itype == 9 { 56 } else { 32 };
    let mut cur = match inode_tail_cursor(d, ino, fixed) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    let mut data_off = info.blocks_start;
    let mut produced: u64 = 0;
    let mut bi: u64 = 0;
    while bi < total_blocks {
        let block_out_start = match bi.checked_mul(bs) {
            Some(v) => v,
            None => return EIO as i64,
        };
        if block_out_start >= end {
            break;
        }
        let block_out_len = if size - block_out_start < bs {
            size - block_out_start
        } else {
            bs
        };
        /* 稀疏块（仅扩展文件，sparse 位图覆盖前 64 块）不占 block_sizes 条目。 */
        let sparse = bi < 64 && ((info.sparse >> bi) & 1) != 0;
        if sparse {
            let copy_start = if offset > block_out_start {
                offset
            } else {
                block_out_start
            };
            let copy_end = if end < block_out_start + block_out_len {
                end
            } else {
                block_out_start + block_out_len
            };
            if copy_end > copy_start {
                let n = (copy_end - copy_start) as usize;
                unsafe { core::ptr::write_bytes(buf.add(produced as usize), 0, n) };
                produced += n as u64;
            }
            bi += 1;
            continue;
        }
        let raw_entry = match cur.take(d, 4) {
            Ok(v) => v,
            Err(e) => return e as i64,
        };
        let entry = match rd32(&raw_entry, 0) {
            Ok(v) => v,
            Err(e) => return e as i64,
        };
        let dsz = (entry & 0x00FF_FFFF) as u64;
        let uncompressed = entry & 0x0100_0000 != 0;
        /* 落到请求区间的部分。 */
        let copy_start = if offset > block_out_start {
            offset
        } else {
            block_out_start
        };
        let copy_end = if end < block_out_start + block_out_len {
            end
        } else {
            block_out_start + block_out_len
        };
        let copy_n = copy_end.saturating_sub(copy_start);
        let src_off = copy_start.saturating_sub(block_out_start);
        if entry == 0 {
            /* 空块：按空洞补 0。 */
            if copy_n > 0 {
                let n = copy_n as usize;
                unsafe { core::ptr::write_bytes(buf.add(produced as usize), 0, n) };
                produced += copy_n;
            }
            bi += 1;
            continue;
        }
        if dsz > bs {
            return EIO as i64;
        }
        let mut raw = vec![0u8; dsz as usize];
        if let Err(e) = blk_read_exact(d.blk, data_off, &mut raw) {
            return e as i64;
        }
        data_off = match data_off.checked_add(dsz) {
            Some(v) => v,
            None => return EIO as i64,
        };
        if copy_n > 0 {
            let block = if uncompressed {
                raw
            } else {
                match decompress_block(d, &raw, bs as usize) {
                    Ok(v) => v,
                    Err(e) => return e as i64,
                }
            };
            let need = match src_off.checked_add(copy_n) {
                Some(v) => v,
                None => return EIO as i64,
            };
            if (block.len() as u64) < need {
                return EIO as i64;
            }
            let s = match block.get(src_off as usize..need as usize) {
                Some(v) => v,
                None => return EIO as i64,
            };
            unsafe {
                core::ptr::copy_nonoverlapping(s.as_ptr(), buf.add(produced as usize), copy_n as usize)
            };
            produced += copy_n;
        }
        bi += 1;
    }
    /* fragment 尾块覆盖 [total_blocks * bs, size)。 */
    if produced < want {
        if !has_frag {
            return EIO as i64;
        }
        let frag_base = total_blocks.checked_mul(bs).unwrap_or(u64::MAX);
        let pos = offset + produced;
        if pos < frag_base {
            return EIO as i64;
        }
        let (frag_start, frag_size) = match fragment_entry(d, info.frag_index) {
            Ok(v) => v,
            Err(e) => return e as i64,
        };
        let fsz = (frag_size & 0x00FF_FFFF) as u64;
        let funcompressed = frag_size & 0x0100_0000 != 0;
        if fsz == 0 || fsz > bs {
            return EIO as i64;
        }
        let mut raw = vec![0u8; fsz as usize];
        if let Err(e) = blk_read_exact(d.blk, frag_start, &mut raw) {
            return e as i64;
        }
        let frag = if funcompressed {
            raw
        } else {
            match decompress_block(d, &raw, bs as usize) {
                Ok(v) => v,
                Err(e) => return e as i64,
            }
        };
        let n = want - produced;
        let src_off = match (info.frag_offset as u64).checked_add(pos - frag_base) {
            Some(v) => v,
            None => return EIO as i64,
        };
        let need = match src_off.checked_add(n) {
            Some(v) => v,
            None => return EIO as i64,
        };
        if (frag.len() as u64) < need {
            return EIO as i64;
        }
        let s = match frag.get(src_off as usize..need as usize) {
            Some(v) => v,
            None => return EIO as i64,
        };
        unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), buf.add(produced as usize), n as usize) };
        produced += n;
    }
    produced as i64
}

unsafe extern "C" fn op_readdir(
    sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let d = match data_of(sb) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let info = match read_inode(d, ino) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut walker = match DirWalker::new(d, &info) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut nth: u64 = 0;
    loop {
        let ent = match walker.next(d) {
            Ok(Some(v)) => v,
            Ok(None) => return 1,
            Err(e) => return e,
        };
        /* VFS 自己合成 . 与 ..，后端不得上送；超长名字按 NAME_MAX 跳过。 */
        if ent.name.as_slice() == b"." || ent.name.as_slice() == b".." {
            continue;
        }
        if ent.name.len() + 1 > VFS_NAME_MAX {
            continue;
        }
        if nth == index {
            if let Err(e) = copy_name(name_out, &ent.name) {
                return e;
            }
            if !out_ino.is_null() {
                unsafe { *out_ino = ent.ino };
            }
            if !out_type.is_null() {
                unsafe { *out_type = node_type_of(ent.etype) };
            }
            return 0;
        }
        nth += 1;
    }
}

unsafe extern "C" fn op_write(
    _sb: *mut Superblock,
    _ino: u64,
    _buf: *const u8,
    _offset: u64,
    _len: u64,
) -> i64 {
    EROFS as i64
}

unsafe extern "C" fn op_create(
    _sb: *mut Superblock,
    _parent: u64,
    _name: *const u8,
    _mode: u32,
    _out_ino: *mut u64,
) -> i32 {
    EROFS
}

unsafe extern "C" fn op_unlink(_sb: *mut Superblock, _parent: u64, _name: *const u8) -> i32 {
    EROFS
}

unsafe extern "C" fn op_link(
    _sb: *mut Superblock,
    _parent: u64,
    _name: *const u8,
    _ino: u64,
) -> i32 {
    EROFS
}

unsafe extern "C" fn op_rename(
    _sb: *mut Superblock,
    _old_parent: u64,
    _old_name: *const u8,
    _new_parent: u64,
    _new_name: *const u8,
    _flags: u32,
) -> i32 {
    EROFS
}

static OPS: InodeOps = InodeOps {
    lookup: op_lookup,
    getattr: op_getattr,
    read: op_read,
    write: op_write,
    readdir: op_readdir,
    create: op_create,
    unlink: op_unlink,
    /* 任务书要求 link 回调回 -EROFS：置 Some 而非 NULL（NULL 会被 VFS 映射成
     * -EOPNOTSUPP）。 */
    link: Some(op_link),
    rename: op_rename,
    /* 只读卷：setattr 与四个 xattr 回调一律 None。 */
    setattr: None,
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ------------------------------------------------------------------ */
/* 探测与挂载                                                          */
/* ------------------------------------------------------------------ */

fn probe(blk: u32) -> Result<Box<SqData>, i32> {
    let mut sb = [0u8; 96];
    blk_read_exact(blk, 0, &mut sb)?;
    if rd32(&sb, 0)? != SQ_MAGIC {
        crate::klog!(
            "[squashfs] probe: bad magic {:#010x} (blk {})",
            rd32(&sb, 0)?,
            blk
        );
        return Err(ENODEV);
    }
    let major = rd16(&sb, 28)?;
    let minor = rd16(&sb, 30)?;
    if major != 4 || minor != 0 {
        crate::klog!("[squashfs] probe: version {}.{} unsupported", major, minor);
        return Err(EOPNOTSUPP);
    }
    let block_size = rd32(&sb, 12)?;
    let block_log = rd16(&sb, 22)? as u32;
    if block_size < 4096 || block_size > (1 << 20) || !block_size.is_power_of_two() {
        crate::klog!("[squashfs] probe: bad block size {}", block_size);
        return Err(EOPNOTSUPP);
    }
    if (1u32 << block_log) != block_size {
        crate::klog!(
            "[squashfs] probe: block_log {} != log2(block_size {})",
            block_log,
            block_size
        );
        return Err(EINVAL);
    }
    let compression = rd16(&sb, 20)?;
    match compression {
        1 => {}
        /* xz / lz4 / zstd：块格式由 third_party 解码器处理（docs/codecs.md）。 */
        4..=6 => crate::klog!(
            "[squashfs] compression id {} enabled (xz/lz4/zstd)",
            compression
        ),
        /* id 2 = legacy LZMA：无解码器，挂载期即拒绝。 */
        2 => {
            crate::klog!("[squashfs] probe: compression id 2 (legacy LZMA) unsupported");
            return Err(EOPNOTSUPP);
        }
        other => {
            crate::klog!("[squashfs] probe: compression id {} unsupported", other);
            return Err(EOPNOTSUPP);
        }
    }
    let flags = rd16(&sb, 24)?;
    if flags & 0x0001 != 0 {
        crate::klog!("[squashfs] probe: uncompressed inode table unsupported");
        return Err(EOPNOTSUPP);
    }
    if flags & 0x0020 != 0 {
        crate::klog!("[squashfs] probe: always-fragments layout unsupported");
        return Err(EOPNOTSUPP);
    }
    if flags & 0x0004 != 0 {
        crate::klog!("[squashfs] probe: legacy check-data flag unsupported");
        return Err(EOPNOTSUPP);
    }
    let inode_table_start = rd64(&sb, 64)?;
    let dir_table_start = rd64(&sb, 72)?;
    let bytes_used = rd64(&sb, 40)?;
    let root_ref = rd64(&sb, 32)?;
    if inode_table_start == INVALID_U64 || dir_table_start == INVALID_U64 {
        crate::klog!("[squashfs] probe: missing inode/directory table");
        return Err(EIO);
    }
    if bytes_used < 96 || bytes_used > (1u64 << 40) {
        crate::klog!("[squashfs] probe: bad bytes_used {}", bytes_used);
        return Err(EIO);
    }
    if inode_table_start >= bytes_used || dir_table_start > bytes_used {
        crate::klog!(
            "[squashfs] probe: table past end (inode {} dir {} used {})",
            inode_table_start,
            dir_table_start,
            bytes_used
        );
        return Err(EIO);
    }
    if root_ref >> 48 != 0 {
        crate::klog!("[squashfs] probe: bad root inode ref {:#x}", root_ref);
        return Err(EIO);
    }
    let fragment_table_start = rd64(&sb, 80)?;
    let fragment_entry_count = rd32(&sb, 16)?;
    let id_table_start = rd64(&sb, 48)?;
    let id_count = rd16(&sb, 26)?;
    Ok(Box::new(SqData {
        blk,
        block_size,
        compression,
        inode_table_start,
        dir_table_start,
        fragment_table_start,
        fragment_entry_count,
        id_table_start,
        id_count,
        bytes_used,
        root_inode_ref: root_ref,
    }))
}

fn make_sb(d: Box<SqData>) -> *mut Superblock {
    let root_ino = d.root_inode_ref;
    let data = Box::leak(d);
    Box::leak(Box::new(Superblock {
        magic: SQ_FS_MAGIC,
        fs_data: data as *mut SqData as *mut c_void,
        ops: &OPS,
        root_ino,
    })) as *mut Superblock
}

/// C ABI：只造超级块，不挂载。失败把负 errno 写进 `*out_err` 并返回 null。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_squashfs_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut c_void {
    if !out_err.is_null() {
        unsafe { *out_err = 0 };
    }
    if rw != 0 {
        /* squashfs 恒只读。 */
        if !out_err.is_null() {
            unsafe { *out_err = EROFS };
        }
        crate::klog!("[squashfs] build_sb: read-write mount rejected (-EROFS)");
        return core::ptr::null_mut();
    }
    match probe(blk) {
        Ok(d) => make_sb(d) as *mut c_void,
        Err(e) => {
            if !out_err.is_null() {
                unsafe { *out_err = e };
            }
            core::ptr::null_mut()
        }
    }
}

/// C ABI：build + 挂到 path，mount 返回值原样返回。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_squashfs_mount_at(blk: u32, path: *const u8) -> i32 {
    if path.is_null() {
        return EINVAL;
    }
    let mut err: i32 = 0;
    let sb = wenkernel_squashfs_build_sb(blk, 0, &mut err);
    if sb.is_null() {
        return if err == 0 { EINVAL } else { err };
    }
    unsafe { wenkernel_vfs_mount(path, sb) }
}

/// C ABI：识别探测。0 = 是 squashfs，负 errno = 不是 / 不支持 / 损坏。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_squashfs_probe(blk: u32) -> i32 {
    match probe(blk) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

/* ------------------------------------------------------------------ */
/* 自测：独立编码路径构造最小合法镜像                                  */
/* ------------------------------------------------------------------ */

/// 自测用的位写入器：非 Huffman 数据 LSB 先，Huffman 码 MSB 先。
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
}

impl BitWriter {
    fn new() -> BitWriter {
        BitWriter {
            out: Vec::new(),
            acc: 0,
            nbits: 0,
        }
    }

    fn push(&mut self, bit: u32) {
        if bit & 1 != 0 {
            self.acc |= 1 << (self.nbits & 7);
        }
        self.nbits += 1;
        if self.nbits == 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc = 0;
            self.nbits = 0;
        }
    }

    fn put_lsb(&mut self, value: u32, n: u32) {
        let mut i = 0;
        while i < n {
            self.push((value >> i) & 1);
            i += 1;
        }
    }

    fn put_code(&mut self, code: u32, n: u32) {
        let mut i = n;
        while i > 0 {
            i -= 1;
            self.push((code >> i) & 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
        }
        self.out
    }
}

/// 只用固定 Huffman 字面量编码的 deflate 流（BFINAL=1，BTYPE=01）。
fn deflate_fixed_literal(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.put_lsb(1, 1); /* BFINAL */
    w.put_lsb(1, 2); /* BTYPE = 01（固定 Huffman） */
    for &b in data {
        let s = b as u32;
        if s < 144 {
            w.put_code(0x30 + s, 8);
        } else {
            w.put_code(0x190 + (s - 144), 9);
        }
    }
    w.put_code(0, 7); /* 256 = 块结束 */
    w.finish()
}

/// 包成 zlib 流：CMF/FLG + deflate + adler32。
fn zlib_wrap(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.push(0x78);
    out.push(0x9C);
    out.extend_from_slice(&deflate_fixed_literal(data));
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    let adler = (b << 16) | a;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn put16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn put64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// 镜像里的五个文件内容（hello 走未压缩数据块，gz 走压缩数据块，frag 走
/// fragment，link 是符号链接，sub 是空目录）。
const HELLO: &[u8] = b"hello squashfs\n";
const GZ_PAYLOAD: &[u8] = b"compressed payload\n";
const FRAG_PAYLOAD: &[u8] = b"fragment tail payload\n";
const LINK_TARGET: &[u8] = b"hello";

/// 自测镜像里各 inode 在 inode 表首块内的偏移：
/// 基础文件 = 16 公共头 + 16 固定 + 4×块大小条目；基础符号链接 = 16 + 8 + 目标长；
/// 基础目录 = 16 + 16。
const ST_OFF_HELLO: u16 = 0;
const ST_OFF_GZ: u16 = 36;
const ST_OFF_FRAG: u16 = 72; /* 有 fragment、无块大小条目 → 32 字节 */
const ST_OFF_LINK: u16 = 104; /* 24 + 5 = 29 */
const ST_OFF_SUB: u16 = 133; /* 32 */
const ST_OFF_ROOT: u16 = 165; /* 32 */
const ST_INODE_PAYLOAD: usize = 197;
/// 自测镜像目录表载荷：1 个 dir header + 5 条目录项（frag/gz/hello/link/sub）。
const ST_DIR_PAYLOAD: usize = 12 + (8 + 4) + (8 + 2) + (8 + 5) + (8 + 4) + (8 + 3);

/// 按格式规范逐字段构造最小合法 squashfs 4.0 镜像（≤ 64 KiB）。
fn build_test_image() -> Option<Vec<u8>> {
    let gz = zlib_wrap(GZ_PAYLOAD);
    let frag = zlib_wrap(FRAG_PAYLOAD);

    /* 布局常量见模块级 ST_* 定义。 */

    let inode_block_len = 2 + ST_INODE_PAYLOAD;
    let dir_block_len = 2 + ST_DIR_PAYLOAD;
    let sb_len = 96usize;
    let inode_table_start = sb_len;
    let dir_table_start = inode_table_start + inode_block_len;
    let hello_start = dir_table_start + dir_block_len;
    let gz_start = hello_start + HELLO.len();
    let frag_start = gz_start + gz.len();
    let frag_table_start = frag_start + frag.len();
    let frag_meta_abs = frag_table_start + 8; /* 索引数组 1 个 u64 */
    let id_table_start = frag_meta_abs + 2 + 16;
    let id_meta_abs = id_table_start + 8;
    let bytes_used = id_meta_abs + 2 + 8;

    /* ---- inode 表载荷 ---- */
    let mut ino: Vec<u8> = Vec::with_capacity(ST_INODE_PAYLOAD);
    /* hello：基础普通文件，1 个未压缩数据块。 */
    put16(&mut ino, 2); /* inode_type */
    put16(&mut ino, 0o644); /* permissions */
    put16(&mut ino, 1); /* uid_idx → 1000 */
    put16(&mut ino, 0); /* gid_idx → 0 */
    put32(&mut ino, 1_700_000_000);
    put32(&mut ino, 2); /* inode_number */
    put32(&mut ino, hello_start as u32);
    put32(&mut ino, NO_FRAGMENT);
    put32(&mut ino, 0);
    put32(&mut ino, HELLO.len() as u32);
    put32(&mut ino, 0x0100_0000 | HELLO.len() as u32); /* 未压缩块 */
    /* gz：基础普通文件，1 个压缩数据块。 */
    put16(&mut ino, 2);
    put16(&mut ino, 0o644);
    put16(&mut ino, 0);
    put16(&mut ino, 0);
    put32(&mut ino, 1_700_000_001);
    put32(&mut ino, 3);
    put32(&mut ino, gz_start as u32);
    put32(&mut ino, NO_FRAGMENT);
    put32(&mut ino, 0);
    put32(&mut ino, GZ_PAYLOAD.len() as u32);
    put32(&mut ino, gz.len() as u32); /* 压缩块：bit24 不置 */
    /* frag：基础普通文件，无数据块，内容全在 fragment 0。 */
    put16(&mut ino, 2);
    put16(&mut ino, 0o644);
    put16(&mut ino, 0);
    put16(&mut ino, 0);
    put32(&mut ino, 1_700_000_002);
    put32(&mut ino, 4);
    put32(&mut ino, 0);
    put32(&mut ino, 0); /* fragment 索引 */
    put32(&mut ino, 0); /* fragment 内偏移 */
    put32(&mut ino, FRAG_PAYLOAD.len() as u32);
    /* 有 fragment 时 block_sizes 条目数 = file_size / block_size = 0。 */
    /* link：基础符号链接 → "hello"。 */
    put16(&mut ino, 3);
    put16(&mut ino, 0o777);
    put16(&mut ino, 0);
    put16(&mut ino, 0);
    put32(&mut ino, 1_700_000_003);
    put32(&mut ino, 5);
    put32(&mut ino, 1); /* hard_link_count */
    put32(&mut ino, LINK_TARGET.len() as u32);
    ino.extend_from_slice(LINK_TARGET);
    /* sub：基础目录，空。 */
    put16(&mut ino, 1);
    put16(&mut ino, 0o755);
    put16(&mut ino, 0);
    put16(&mut ino, 0);
    put32(&mut ino, 1_700_000_004);
    put32(&mut ino, 6);
    put32(&mut ino, 0); /* dir_block_start（相对目录表） */
    put32(&mut ino, 2); /* nlink */
    put16(&mut ino, 3); /* file_size：空目录 = 0 字节条目 + 3 */
    put16(&mut ino, 0); /* block_offset（空目录无条目） */
    put32(&mut ino, 1); /* parent */
    /* root：基础目录，5 个条目。 */
    put16(&mut ino, 1);
    put16(&mut ino, 0o755);
    put16(&mut ino, 0);
    put16(&mut ino, 0);
    put32(&mut ino, 1_700_000_005);
    put32(&mut ino, 1);
    put32(&mut ino, 0); /* dir_block_start */
    put32(&mut ino, 2); /* nlink */
    put16(&mut ino, (ST_DIR_PAYLOAD + 3) as u16);
    put16(&mut ino, 0); /* block_offset */
    put32(&mut ino, 1); /* parent */
    if ino.len() != ST_INODE_PAYLOAD {
        crate::klog!("[squashfs] selftest: inode payload {} != {}", ino.len(), ST_INODE_PAYLOAD);
        return None;
    }

    /* ---- 目录表载荷（名字按 ASCII 升序）---- */
    let mut dir: Vec<u8> = Vec::with_capacity(ST_DIR_PAYLOAD);
    put32(&mut dir, 4); /* count = 条目数 - 1 */
    put32(&mut dir, 0); /* start：本批 inode 所在 inode 表块 */
    put32(&mut dir, 2); /* inode_number 基准 */
    let entries: [(u16, i16, u16, &[u8]); 5] = [
        (ST_OFF_FRAG as u16, 2, 2, b"frag"),
        (ST_OFF_GZ as u16, 1, 2, b"gz"),
        (ST_OFF_HELLO as u16, 0, 2, b"hello"),
        (ST_OFF_LINK as u16, 3, 3, b"link"),
        (ST_OFF_SUB as u16, 4, 1, b"sub"),
    ];
    for (offset, delta, etype, name) in entries.iter() {
        put16(&mut dir, *offset);
        put16(&mut dir, *delta as u16);
        put16(&mut dir, *etype);
        put16(&mut dir, (name.len() - 1) as u16);
        dir.extend_from_slice(name);
    }
    if dir.len() != ST_DIR_PAYLOAD {
        crate::klog!("[squashfs] selftest: dir payload {} != {}", dir.len(), ST_DIR_PAYLOAD);
        return None;
    }

    /* ---- 拼装 ---- */
    let mut img: Vec<u8> = Vec::with_capacity(bytes_used);
    /* 超级块先用占位，全部布局算完后再回填。 */
    img.extend_from_slice(&[0u8; 96]);
    put16(&mut img, 0x8000 | ST_INODE_PAYLOAD as u16);
    img.extend_from_slice(&ino);
    put16(&mut img, 0x8000 | ST_DIR_PAYLOAD as u16);
    img.extend_from_slice(&dir);
    img.extend_from_slice(HELLO);
    img.extend_from_slice(&gz);
    img.extend_from_slice(&frag);
    put64(&mut img, frag_meta_abs as u64); /* fragment 表索引（卷内绝对偏移） */
    put16(&mut img, 0x8000 | 16);
    put64(&mut img, frag_start as u64);
    put32(&mut img, frag.len() as u32); /* 压缩 fragment 块：bit24 不置位 */
    put32(&mut img, 0);
    put64(&mut img, id_meta_abs as u64); /* id 表索引 */
    put16(&mut img, 0x8000 | 8);
    put32(&mut img, 0); /* id[0] = 0 */
    put32(&mut img, 1000); /* id[1] = 1000 */
    if img.len() != bytes_used {
        crate::klog!("[squashfs] selftest: image {} != {}", img.len(), bytes_used);
        return None;
    }

    /* ---- 回填超级块（96 字节）---- */
    let mut sb: Vec<u8> = Vec::with_capacity(96);
    put32(&mut sb, SQ_MAGIC);
    put32(&mut sb, 6); /* inode_count */
    put32(&mut sb, 1_700_000_000); /* modification_time */
    put32(&mut sb, 4096); /* block_size */
    put32(&mut sb, 1); /* fragment_entry_count */
    put16(&mut sb, 1); /* compression_id = gzip */
    put16(&mut sb, 12); /* block_log */
    put16(&mut sb, 0); /* flags */
    put16(&mut sb, 2); /* id_count */
    put16(&mut sb, 4); /* version_major */
    put16(&mut sb, 0); /* version_minor */
    put64(&mut sb, ST_OFF_ROOT as u64); /* root_inode_ref：块 0、块内偏移 ST_OFF_ROOT */
    put64(&mut sb, bytes_used as u64);
    put64(&mut sb, id_table_start as u64);
    put64(&mut sb, INVALID_U64); /* xattr_id_table_start：无 */
    put64(&mut sb, inode_table_start as u64);
    put64(&mut sb, dir_table_start as u64);
    put64(&mut sb, frag_table_start as u64);
    put64(&mut sb, INVALID_U64); /* export_table_start：无 */
    if sb.len() != 96 {
        crate::klog!("[squashfs] selftest: sb size {}", sb.len());
        return None;
    }
    /* 覆盖前 96 字节占位。 */
    unsafe {
        core::ptr::copy_nonoverlapping(sb.as_ptr(), img.as_mut_ptr(), 96);
    }
    Some(img)
}

fn st_log(msg: &str) -> i32 {
    crate::klog!("[squashfs] selftest FAIL: {}", msg);
    0
}

fn selftest_run(blk: u32) -> i32 {
    if wenkernel_squashfs_probe(blk) != 0 {
        return st_log("probe");
    }
    let mut err: i32 = 0;
    let sb = wenkernel_squashfs_build_sb(blk, 0, &mut err);
    if sb.is_null() {
        return st_log("build_sb returned null");
    }
    let sb = sb as *mut Superblock;
    /* rw != 0 必须 -EROFS + null。 */
    let mut err2: i32 = 0;
    let ro = wenkernel_squashfs_build_sb(blk, 1, &mut err2);
    if !ro.is_null() || err2 != EROFS {
        return st_log("rw mount not rejected");
    }
    let root = unsafe { (*sb).root_ino };
    if root != ST_OFF_ROOT as u64 {
        return st_log("root_ino");
    }
    /* getattr 根目录。 */
    let mut at = core::mem::MaybeUninit::<Attr>::uninit();
    let rc = unsafe { op_getattr(sb, root, at.as_mut_ptr()) };
    if rc != 0 {
        return st_log("getattr root");
    }
    let at = unsafe { at.assume_init() };
    if at.typ != NODE_DIR || at.nlink != 2 || at.mode != 0o755 || at.size != (ST_DIR_PAYLOAD + 3) as u64
    {
        return st_log("root attr");
    }
    /* lookup hello。 */
    let hello = b"hello\0";
    let mut ino: u64 = 0;
    let mut typ: u32 = 0;
    let rc = unsafe { op_lookup(sb, root, hello.as_ptr(), &mut ino, &mut typ) };
    if rc != 0 || typ != NODE_FILE {
        return st_log("lookup hello");
    }
    /* hello 是 inode 块内偏移 0 → 48 位引用为 0；这里不断言它非零（真实镜像的
     * 根 inode 也常在偏移 0），只要求它与 readdir 报上来的 ino 一致。 */
    /* 整读 hello。 */
    let mut buf = [0u8; 64];
    let n = unsafe { op_read(sb, ino, buf.as_mut_ptr(), 0, buf.len() as u64) };
    if n != HELLO.len() as i64 {
        return st_log("read hello length");
    }
    if buf.get(..HELLO.len()) != Some(HELLO) {
        return st_log("read hello content");
    }
    /* 越界读截断。 */
    let n = unsafe { op_read(sb, ino, buf.as_mut_ptr(), 0, 4096) };
    if n != HELLO.len() as i64 {
        return st_log("read hello eof clamp");
    }
    /* 偏移读。 */
    let mut part = [0u8; 16];
    let n = unsafe { op_read(sb, ino, part.as_mut_ptr(), 6, 8) };
    if n != 8 {
        return st_log("read hello partial length");
    }
    if part.get(..8) != Some(b"squashfs".as_slice()) {
        return st_log("read hello partial content");
    }
    /* getattr hello：uid 走 id 表索引 1 → 1000。 */
    let mut at2 = core::mem::MaybeUninit::<Attr>::uninit();
    let rc = unsafe { op_getattr(sb, ino, at2.as_mut_ptr()) };
    if rc != 0 {
        return st_log("getattr hello");
    }
    let at2 = unsafe { at2.assume_init() };
    if at2.typ != NODE_FILE || at2.mode != 0o644 || at2.size != HELLO.len() as u64 || at2.uid != 1000
    {
        return st_log("hello attr");
    }
    if at2.mtime_sec != 1_700_000_000 {
        return st_log("hello mtime");
    }
    /* 压缩数据块（inflate 路径）。 */
    let gz = b"gz\0";
    let mut gz_ino: u64 = 0;
    let mut gz_typ: u32 = 0;
    let rc = unsafe { op_lookup(sb, root, gz.as_ptr(), &mut gz_ino, &mut gz_typ) };
    if rc != 0 || gz_typ != NODE_FILE {
        return st_log("lookup gz");
    }
    let mut gzbuf = [0u8; 64];
    let n = unsafe { op_read(sb, gz_ino, gzbuf.as_mut_ptr(), 0, gzbuf.len() as u64) };
    if n != GZ_PAYLOAD.len() as i64 || gzbuf.get(..GZ_PAYLOAD.len()) != Some(GZ_PAYLOAD) {
        return st_log("read gz (inflate)");
    }
    /* fragment 尾块（未压缩标志 + 压缩流）。 */
    let frag = b"frag\0";
    let mut fr_ino: u64 = 0;
    let mut fr_typ: u32 = 0;
    let rc = unsafe { op_lookup(sb, root, frag.as_ptr(), &mut fr_ino, &mut fr_typ) };
    if rc != 0 {
        return st_log("lookup frag");
    }
    let mut frbuf = [0u8; 64];
    let n = unsafe { op_read(sb, fr_ino, frbuf.as_mut_ptr(), 0, frbuf.len() as u64) };
    if n != FRAG_PAYLOAD.len() as i64 || frbuf.get(..FRAG_PAYLOAD.len()) != Some(FRAG_PAYLOAD) {
        return st_log("read frag (fragment block)");
    }
    /* 符号链接。 */
    let link = b"link\0";
    let mut l_ino: u64 = 0;
    let mut l_typ: u32 = 0;
    let rc = unsafe { op_lookup(sb, root, link.as_ptr(), &mut l_ino, &mut l_typ) };
    if rc != 0 || l_typ != NODE_SYMLINK {
        return st_log("lookup link");
    }
    let mut lbuf = [0u8; 32];
    let n = unsafe { op_read(sb, l_ino, lbuf.as_mut_ptr(), 0, lbuf.len() as u64) };
    if n != LINK_TARGET.len() as i64 || lbuf.get(..LINK_TARGET.len()) != Some(LINK_TARGET) {
        return st_log("readlink");
    }
    /* readdir：5 个条目后返回 1。 */
    let mut seen: u32 = 0;
    let mut found_hello = false;
    let mut name = [0u8; 64];
    loop {
        let mut cino: u64 = 0;
        let mut ctyp: u32 = 0;
        let rc = unsafe {
            op_readdir(
                sb,
                root,
                seen as u64,
                name.as_mut_ptr(),
                &mut cino,
                &mut ctyp,
            )
        };
        if rc == 1 {
            break;
        }
        if rc != 0 {
            return st_log("readdir");
        }
        let len = match name.iter().position(|&b| b == 0) {
            Some(v) => v,
            None => return st_log("readdir name not terminated"),
        };
        if name.get(..len) == Some(b"hello".as_slice()) {
            found_hello = true;
            if cino != ino || ctyp != NODE_FILE {
                return st_log("readdir hello mismatch");
            }
        }
        seen += 1;
        if seen > 16 {
            return st_log("readdir did not terminate");
        }
    }
    if seen != 5 || !found_hello {
        return st_log("readdir entries");
    }
    /* 空目录。 */
    let sub = b"sub\0";
    let mut s_ino: u64 = 0;
    let mut s_typ: u32 = 0;
    let rc = unsafe { op_lookup(sb, root, sub.as_ptr(), &mut s_ino, &mut s_typ) };
    if rc != 0 || s_typ != NODE_DIR {
        return st_log("lookup sub");
    }
    let rc = unsafe { op_readdir(sb, s_ino, 0, name.as_mut_ptr(), core::ptr::null_mut(), core::ptr::null_mut()) };
    if rc != 1 {
        return st_log("readdir empty dir");
    }
    /* 不存在的名字。 */
    let nope = b"nope\0";
    let rc = unsafe { op_lookup(sb, root, nope.as_ptr(), &mut ino, &mut typ) };
    if rc != ENOENT {
        return st_log("lookup missing");
    }
    /* 写族回调必须 -EROFS。 */
    let wbuf = [0u8; 4];
    if unsafe { op_write(sb, ino, wbuf.as_ptr(), 0, 4) } != EROFS as i64 {
        return st_log("write not EROFS");
    }
    if unsafe { op_create(sb, root, hello.as_ptr(), 0o644, &mut ino) } != EROFS {
        return st_log("create not EROFS");
    }
    if unsafe { op_unlink(sb, root, hello.as_ptr()) } != EROFS {
        return st_log("unlink not EROFS");
    }
    if unsafe { op_link(sb, root, hello.as_ptr(), ino) } != EROFS {
        return st_log("link not EROFS");
    }
    if unsafe { op_rename(sb, root, hello.as_ptr(), root, gz.as_ptr(), 0) } != EROFS {
        return st_log("rename not EROFS");
    }
    /* 目录当普通文件读 → EISDIR。 */
    if unsafe { op_read(sb, root, buf.as_mut_ptr(), 0, 4) } != EISDIR as i64 {
        return st_log("read dir not EISDIR");
    }
    crate::klog!(
        "[squashfs] selftest: PASS (blk {}, root ino {}, {} entries)",
        blk,
        root,
        seen
    );
    1
}

/// C ABI：自测。1 = PASS，0 = FAIL，-1 = 构造不出镜像/没有内存盘槽位（SKIP）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_squashfs_selftest() -> i32 {
    let img = match build_test_image() {
        Some(v) => v,
        None => {
            crate::klog!("[squashfs] selftest SKIP: cannot build image");
            return -1;
        }
    };
    let slot = unsafe { wenkernel_blk_testimage_register(img.as_ptr(), img.len() as u64) };
    if slot < 0 {
        crate::klog!("[squashfs] selftest SKIP: no test image slot");
        return -1;
    }
    let rc = selftest_run(slot as u32);
    unsafe { wenkernel_blk_testimage_release(slot as u32) };
    rc
}
