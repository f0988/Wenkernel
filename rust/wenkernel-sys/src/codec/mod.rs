// SPDX-License-Identifier: GPL-3.0-or-later
//! 宽松许可压缩解码器（zstd / xz / LZ4 / gzip）的统一入口。
//!
//! 解码实现分两类：
//! - **vendored C**：zstd 1.5.7（BSD-3-Clause）、xz-embedded（0BSD）、
//!   LZ4 1.10.0（BSD-2-Clause）。源码在 `third_party/`，由 `wbuild.toml`
//!   的 `codec_libs` 目标编译成 object 后链接进内核；本模块只做 FFI 与
//!   缓冲区管理。
//! - **自研 Rust**：gzip/zlib 的 DEFLATE 解码仍复用 `squashfs.rs` 里的
//!   inflate（stored / 固定 Huffman / 动态 Huffman），这里只补
//!   gzip 包装头解析。替换成上游 zlib 的可行性见 `docs/codecs.md`。
//!
//! 所有解码器都把输出上限交给调用方（`max`），失败统一返回负 errno，
//! 输入长度/输出长度都不信任镜像自报值。

use alloc::vec;
use alloc::vec::Vec;

use core::ffi::c_void;

const EIO: i32 = -5;
const EINVAL: i32 = -22;

/// 外部 initrd 解压后的上限，与 kmain 的 512 MiB 输入 sanity 对齐。
pub(crate) const MAX_INITRD_OUT: usize = 512 * 1024 * 1024;

/// XZ 字典上限：xz -9 用 64 MiB，超过就拒绝（防不可信镜像吃光内存）。
const XZ_DICT_MAX: u32 = 64 * 1024 * 1024;

/// 流式解压每次扩大的输出块大小。
const STREAM_CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Gzip,
    Xz,
    Zstd,
    Lz4Legacy,
}

/// 按魔数识别压缩格式（只覆盖 Linux initramfs 实际会用的四种）。
pub(crate) fn detect(src: &[u8]) -> Option<Format> {
    if src.len() >= 2 && src[0] == 0x1F && src[1] == 0x8B {
        return Some(Format::Gzip);
    }
    if src.len() >= 6 && src[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return Some(Format::Xz);
    }
    if src.len() >= 4 && src[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return Some(Format::Zstd);
    }
    if src.len() >= 4 && src[..4] == [0x02, 0x21, 0x4C, 0x18] {
        return Some(Format::Lz4Legacy);
    }
    None
}

/// 解压外部 initrd：识别魔数 -> 解压 -> 返回解压后的 cpio 字节。
///
/// 未识别格式返回 `None`（调用方按「非 initrd」处理，保持原行为）。
pub(crate) fn decompress_initrd(src: &[u8], max: usize) -> Option<Vec<u8>> {
    let fmt = detect(src)?;
    let out = match fmt {
        Format::Gzip => crate::squashfs::inflate_gzip(src, max),
        Format::Xz => xz_stream(src, max),
        Format::Zstd => zstd_stream(src, max),
        Format::Lz4Legacy => lz4_legacy(src, max),
    };
    match out {
        Ok(v) => Some(v),
        Err(e) => {
            crate::klog!("[codec] initrd decompression failed: {}", e);
            None
        }
    }
}

/* ------------------------------------------------------------------ */
/* gzip / zlib（Rust inflate 实现）                                    */
/* ------------------------------------------------------------------ */

/// squashfs 的 gzip 块（zlib 包装）。
pub(crate) fn zlib_block(src: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    crate::squashfs::inflate_zlib(src, max)
}

/* ------------------------------------------------------------------ */
/* LZ4（vendored C，raw block + Linux legacy frame）                   */
/* ------------------------------------------------------------------ */

unsafe extern "C" {
    fn LZ4_decompress_safe(
        src: *const u8,
        dst: *mut u8,
        compressed_size: i32,
        dst_capacity: i32,
    ) -> i32;
}

/// squashfs 的 LZ4 块：裸 block 格式，无帧头。
pub(crate) fn lz4_block(src: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    if max == 0 || src.is_empty() || src.len() > i32::MAX as usize || max > i32::MAX as usize {
        return Err(EINVAL);
    }
    let mut out = vec![0u8; max];
    let n = unsafe {
        LZ4_decompress_safe(
            src.as_ptr(),
            out.as_mut_ptr(),
            src.len() as i32,
            max as i32,
        )
    };
    if n < 0 {
        return Err(EIO);
    }
    out.truncate(n as usize);
    Ok(out)
}

/// Linux `lz4` 兼容格式（legacy frame，魔数 0x184C2102）。
///
/// 格式：magic:u32le，随后重复 `u32le 块头 + 块数据`；块头最高位表示
/// 「未压缩」，其余位是块长度（Linux 侧上限 8 MiB）。没有结尾标记，
/// 读到输入末尾即结束。
pub(crate) fn lz4_legacy(src: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    if src.len() < 4 || src[..4] != [0x02, 0x21, 0x4C, 0x18] {
        return Err(EINVAL);
    }
    let mut pos = 4usize;
    let mut out: Vec<u8> = Vec::new();
    while pos < src.len() {
        if pos + 4 > src.len() {
            return Err(EIO);
        }
        let word = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
        pos += 4;
        let raw = word & 0x8000_0000 != 0;
        let block_len = (word & 0x7FFF_FFFF) as usize;
        if block_len == 0 || block_len > 8 * 1024 * 1024 || pos + block_len > src.len() {
            return Err(EIO);
        }
        let block = &src[pos..pos + block_len];
        pos += block_len;
        if raw {
            if out.len() + block_len > max {
                return Err(EIO);
            }
            out.extend_from_slice(block);
        } else {
            let room = max.checked_sub(out.len()).ok_or(EIO)?;
            /* LZ4 最大膨胀率 255:1；先按这个上限给缓冲，避免每块都把
             * 剩余 max 全部清零。极端情况下再回退到 room 重试一次。 */
            let want = core::cmp::min(room, block_len.saturating_mul(255));
            if want == 0 || block_len > i32::MAX as usize || room > i32::MAX as usize {
                return Err(EIO);
            }
            let old = out.len();
            out.resize(old + want, 0);
            let mut n = unsafe {
                LZ4_decompress_safe(
                    block.as_ptr(),
                    out.as_mut_ptr().add(old),
                    block_len as i32,
                    want as i32,
                )
            };
            if n < 0 && want < room {
                out.resize(old + room, 0);
                n = unsafe {
                    LZ4_decompress_safe(
                        block.as_ptr(),
                        out.as_mut_ptr().add(old),
                        block_len as i32,
                        room as i32,
                    )
                };
            }
            if n < 0 {
                return Err(EIO);
            }
            out.truncate(old + n as usize);
        }
    }
    Ok(out)
}

/* ------------------------------------------------------------------ */
/* zstd（vendored C）                                                  */
/* ------------------------------------------------------------------ */

#[repr(C)]
struct ZstdInBuffer {
    src: *const u8,
    size: usize,
    pos: usize,
}

#[repr(C)]
struct ZstdOutBuffer {
    dst: *mut u8,
    size: usize,
    pos: usize,
}

unsafe extern "C" {
    fn ZSTD_decompress(dst: *mut c_void, dst_capacity: usize, src: *const c_void, src_size: usize)
        -> usize;
    fn ZSTD_isError(code: usize) -> u32;
    fn ZSTD_createDCtx() -> *mut c_void;
    fn ZSTD_freeDCtx(dctx: *mut c_void) -> usize;
    fn ZSTD_decompressStream(
        dctx: *mut c_void,
        output: *mut ZstdOutBuffer,
        input: *mut ZstdInBuffer,
    ) -> usize;
}

/// squashfs 的 zstd 块：单帧、输出上限已知。
pub(crate) fn zstd_block(src: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    if max == 0 {
        return Err(EINVAL);
    }
    let mut out = vec![0u8; max];
    let n = unsafe {
        ZSTD_decompress(
            out.as_mut_ptr() as *mut c_void,
            max,
            src.as_ptr() as *const c_void,
            src.len(),
        )
    };
    if unsafe { ZSTD_isError(n) } != 0 {
        return Err(EIO);
    }
    out.truncate(n);
    Ok(out)
}

/// initrd 用的流式 zstd：帧头可能不带 content size，所以不能一次性解。
pub(crate) fn zstd_stream(src: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    let dctx = unsafe { ZSTD_createDCtx() };
    if dctx.is_null() {
        return Err(EINVAL);
    }
    let mut input = ZstdInBuffer {
        src: src.as_ptr(),
        size: src.len(),
        pos: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    let result = loop {
        /* 输出已满时仍允许一次 out_size = 0 的调用，用于消费帧尾；
         * 真正的数据溢出会因后续“无进展”被判 EIO。 */
        let chunk = core::cmp::min(STREAM_CHUNK, max - out.len());
        let old = out.len();
        out.resize(old + chunk, 0);
        let mut output = ZstdOutBuffer {
            dst: unsafe { out.as_mut_ptr().add(old) },
            size: chunk,
            pos: 0,
        };
        let before_in = input.pos;
        let ret = unsafe { ZSTD_decompressStream(dctx, &mut output, &mut input) };
        if unsafe { ZSTD_isError(ret) } != 0 {
            break Err(EIO);
        }
        out.truncate(old + output.pos);
        if ret == 0 {
            break Ok(());
        }
        if input.pos == before_in && output.pos == 0 {
            /* 既没吃输入也没吐输出：截断或损坏。 */
            break Err(EIO);
        }
    };
    unsafe { ZSTD_freeDCtx(dctx) };
    result.map(|_| out)
}

/* ------------------------------------------------------------------ */
/* xz（vendored xz-embedded）                                         */
/* ------------------------------------------------------------------ */

#[repr(C)]
struct XzBuf {
    input: *const u8,
    in_pos: usize,
    in_size: usize,
    output: *mut u8,
    out_pos: usize,
    out_size: usize,
}

/* enum xz_mode / enum xz_ret 的数值来自 third_party/xz/xz.h。 */
const XZ_DYNALLOC: i32 = 2;
const XZ_OK: i32 = 0;
const XZ_STREAM_END: i32 = 1;

unsafe extern "C" {
    fn xz_dec_init(mode: i32, dict_max: u32) -> *mut c_void;
    fn xz_dec_run(dec: *mut c_void, buf: *mut XzBuf) -> i32;
    fn xz_dec_end(dec: *mut c_void);
}

/// squashfs 的 xz 块：整块在内存里，输出上限已知。
///
/// 不能用 `XZ_SINGLE`：该模式要求 `xz_dec_run` 只调用一次，且输出缓冲恰好填满时
/// 会把未读完的流尾判成 `XZ_BUF_ERROR`。这里改用动态字典模式，字典上限取块大小
/// （SquashFS 每块独立压缩，字典不可能大于块），并复用流式循环消费 xz 尾部。
pub(crate) fn xz_block(src: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    if max == 0 || max > XZ_DICT_MAX as usize {
        return Err(EINVAL);
    }
    xz_stream_with_dict(src, max, max as u32)
}

/// initrd 用的多调用模式：输出大小未知，字典按流内声明动态分配（上限 64 MiB）。
pub(crate) fn xz_stream(src: &[u8], max: usize) -> Result<Vec<u8>, i32> {
    xz_stream_with_dict(src, max, XZ_DICT_MAX)
}

/// 多调用 xz 解码。`dict_max` 限制 LZMA2 声明字典的大小，防不可信镜像吃内存。
fn xz_stream_with_dict(src: &[u8], max: usize, dict_max: u32) -> Result<Vec<u8>, i32> {
    let dec = unsafe { xz_dec_init(XZ_DYNALLOC, dict_max) };
    if dec.is_null() {
        return Err(EINVAL);
    }
    let mut out: Vec<u8> = Vec::new();
    /* 多调用模式下 in_pos 必须跨调用保持：解码器内部只记住状态，
     * 下一次从 in[in_pos] 继续读。 */
    let mut in_pos = 0usize;
    let result = loop {
        /* 输出已满时仍允许一次 out_size = 0 的调用，用于消费 xz 索引/尾部；
         * 真正的数据溢出会在下一轮因“无进展”被判 EIO。 */
        let chunk = core::cmp::min(STREAM_CHUNK, max - out.len());
        let old = out.len();
        out.resize(old + chunk, 0);
        let mut buf = XzBuf {
            input: src.as_ptr(),
            in_pos,
            in_size: src.len(),
            output: unsafe { out.as_mut_ptr().add(old) },
            out_pos: 0,
            out_size: chunk,
        };
        let prev_in = in_pos;
        let ret = unsafe { xz_dec_run(dec, &mut buf) };
        out.truncate(old + buf.out_pos);
        in_pos = buf.in_pos;
        if ret == XZ_STREAM_END {
            break Ok(());
        }
        if ret != XZ_OK {
            break Err(EIO);
        }
        /* XZ_OK 但既没吃输入也没吐输出：截断或损坏。 */
        if buf.in_pos == prev_in && buf.out_pos == 0 {
            break Err(EIO);
        }
    };
    unsafe { xz_dec_end(dec) };
    result.map(|_| out)
}
