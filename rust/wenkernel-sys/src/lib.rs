// SPDX-License-Identifier: GPL-3.0-or-later
//! WenKernel 原生 ABI 裸 FFI 绑定（`wenkernel-sys`）。
//!
//! 本 crate 以 `staticlib` 形式链接进内核，同时也是 cbindgen 生成
//! `include/native/wenkernel.h` 的来源。跨语言只经 `extern "C"`，只传 POD。

#![no_std]
// Rust 2024 makes `unsafe_op_in_unsafe_fn` warn by default. This crate is a
// bare FFI boundary: every `unsafe fn`/`unsafe extern "C" fn` takes raw
// kernel pointers, and its whole body is therefore an unsafe context by
// contract (the pre-2024 semantics). Keep that contract explicit here instead
// of wrapping hundreds of pointer operations in redundant nested blocks.
#![allow(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod btrfs;
mod ceph;
mod cifs;
mod codec;
mod crypto;
mod devfs;
mod erofs;
mod ext2;
mod f2fs;
mod fat;
mod fsabi;
mod fuse;
mod heap;
mod initramfs;
mod module;
mod native;
mod nfs;
mod ninep;
mod procfs;
mod rand;
mod squashfs;
mod syscall;
mod sysfs;
mod time;
mod tmpfs;
mod xfs;

use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

/// 自测期间静默 `klog!`：自测会故意喂坏数据走失败分支，这些预期内的
/// 诊断不应出现在正常启动日志里（失败时由调用方的 `-> FAIL` 汇总行报告）。
static KLOG_QUIET: AtomicBool = AtomicBool::new(false);

/// 由 C 侧在自测区间前后切换（`wenkernel_klog_set_quiet(1/0)`）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_klog_set_quiet(on: u32) {
    KLOG_QUIET.store(on != 0, Ordering::Relaxed);
}

unsafe extern "C" {
    /// 内核串口输出（由 C 侧 `kernel/lib/serial.c` 提供）。
    fn serial_puts_line(s: *const u8);
    /// 内核致命错误现场 dump（由 C++ 侧 `kernel/lib/panic.cpp` 提供）。
    /// 调用方已经打印过 panic 消息，这里只负责寄存器/栈/日志回放并停机。
    fn kernel_panic_after_msg() -> !;
}

/// 把一行格式化文本攒进固定缓冲区，再以 NUL 结尾交给 `serial_puts_line`
/// （C 侧只接受 C 字符串）。panic 路径上不能再分配内存，所以用定长数组。
struct LineBuf {
    buf: [u8; 256],
    len: usize,
}

impl LineBuf {
    fn new() -> LineBuf {
        LineBuf { buf: [0u8; 256], len: 0 }
    }

    fn as_cstr(&mut self) -> *const u8 {
        self.buf[self.len] = 0;
        self.buf.as_ptr()
    }
}

impl Write for LineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            /* 留 1 字节给结尾 0；超长直接截断，panic 里不能再 panic。 */
            if self.len + 1 >= self.buf.len() {
                break;
            }
            self.buf[self.len] = b;
            self.len += 1;
        }
        Ok(())
    }
}

/// 诊断输出：把一行格式化文本（不分配内存）直接送串口。
///
/// 只给内核自测的失败路径使用：正常启动不应有多余输出，失败时则必须
/// 指出是哪一条断言炸的，否则自测只会吐一个 FAIL，现场无从定位。
pub(crate) fn klog_args(args: fmt::Arguments) {
    if KLOG_QUIET.load(Ordering::Relaxed) {
        return;
    }
    let mut line = LineBuf::new();
    let _ = line.write_fmt(args);
    unsafe { serial_puts_line(line.as_cstr()) };
}

/// `klog!("x={}", v)`：一行诊断日志，等价于 `klog_args(format_args!(...))`。
#[macro_export]
macro_rules! klog {
    ($($arg:tt)*) => { $crate::klog_args(format_args!($($arg)*)) };
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    /* 之前这里把 PanicInfo 整个丢掉，串口只剩一句 PANIC，现场无从定位；
     * 现在至少带上源文件:行:列与 panic 消息。 */
    let mut line = LineBuf::new();
    let _ = write!(line, "[kernel] rust panic: ");
    if let Some(loc) = info.location() {
        let _ = write!(line, "{}:{}:{}: ", loc.file(), loc.line(), loc.column());
    }
    let _ = write!(line, "{}", info.message());
    unsafe { serial_puts_line(line.as_cstr()) };
    unsafe { kernel_panic_after_msg() }
}

/// 全局分配失败（OOM）处理：直接落入内核 panic。
///
/// 说明：`#[alloc_error_handler]` 目前仍是 nightly 特性；在 stable 上
/// 以同名（`extern "Rust"`）符号满足 `alloc` crate 的链接需求。
#[unsafe(no_mangle)]
pub unsafe extern "Rust" fn __rust_alloc_error_handler(size: usize, align: usize) -> ! {
    let mut line = LineBuf::new();
    let _ = write!(line, "[kernel] rust OOM: alloc size={} align={}", size, align);
    unsafe { serial_puts_line(line.as_cstr()) };
    unsafe { kernel_panic_after_msg() }
}

/// 原生 ABI 版本号（v0）。
pub const WN_ABI_VERSION: u32 = 0x0000_0001;

/// 原生 ABI 版本结构体（带 size 字段，供演进使用）。
#[repr(C)]
pub struct WnVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub reserved: u16,
}

/// 返回当前原生 ABI 版本号。
#[unsafe(no_mangle)]
pub extern "C" fn wn_abi_version() -> u32 {
    WN_ABI_VERSION
}

/// M0-b 冒烟入口：证明 Rust 静态库已正确链接进内核。
#[unsafe(no_mangle)]
pub extern "C" fn rust_hello() {
    let msg = b"[rust] wenkernel-sys staticlib linked and running OK\0";
    unsafe { serial_puts_line(msg.as_ptr()) }
}

/// 初始化 Rust 内核堆（由 C++ 在 PMM/页表就绪后调用）。
#[unsafe(no_mangle)]
pub extern "C" fn rust_heap_init() -> bool {
    heap::init()
}

/// 内核堆自测：`Box` + `Vec`。返回是否通过。
#[unsafe(no_mangle)]
pub extern "C" fn rust_heap_test() -> bool {
    heap::test()
}

/// 原生 ABI v0 内核自测（对象-句柄模型 + channel）。返回是否通过。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_native_selftest() -> bool {
    native::native_selftest()
}

/// M20：密码学原语自测（MD4/MD5/SHA-256/HMAC/AES-128/CBC/CRC32C/CRC32）。
/// C++ 侧启动链统一按 1=PASS / 0=FAIL / -1=SKIP 打印。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_crypto_selftest() -> i32 {
    crypto::selftest()
}


