// SPDX-License-Identifier: GPL-3.0-or-later
//! 原生 ABI v0：对象-句柄模型。
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::WN_ABI_VERSION;

unsafe extern "C" {
    fn serial_write(data: *const u8, len: usize);
    fn wenkernel_current_pid() -> u64;
    fn wenkernel_current_tgid() -> u64;
    fn wenkernel_uptime_ticks() -> u64;
    fn wenkernel_timer_frequency() -> u64;
}

/// 原生系统调用号段基址。
pub const WN_SYSCALL_BASE: u64 = 0x4000_0000;

/// 原生操作码（v0）。
pub const WN_OP_ABI_VERSION: u64 = WN_SYSCALL_BASE + 0;
pub const WN_OP_GETPID: u64 = WN_SYSCALL_BASE + 1;
pub const WN_OP_UPTIME_NS: u64 = WN_SYSCALL_BASE + 2;
pub const WN_OP_LOG: u64 = WN_SYSCALL_BASE + 3;
pub const WN_OP_HANDLE_CLOSE: u64 = WN_SYSCALL_BASE + 4;
pub const WN_OP_CHANNEL_CREATE: u64 = WN_SYSCALL_BASE + 5;
pub const WN_OP_CHANNEL_SEND: u64 = WN_SYSCALL_BASE + 6;
pub const WN_OP_CHANNEL_RECV: u64 = WN_SYSCALL_BASE + 7;
pub const WN_OP_CONSOLE_OPEN: u64 = WN_SYSCALL_BASE + 8;
pub const WN_OP_CONSOLE_WRITE: u64 = WN_SYSCALL_BASE + 9;

/// 原生错误码。
pub const WN_EOK: i64 = 0;
pub const WN_EINVAL: i64 = 1;
pub const WN_ENOSYS: i64 = 2;
pub const WN_EFAULT: i64 = 3;
pub const WN_EBADF: i64 = 4;
pub const WN_ENOSPC: i64 = 5;
/// 阻塞操作被可递送信号打断。
#[allow(dead_code)] // 供 cbindgen 导出到 SDK 头，内核侧当前未引用。
pub const WN_EINTR: i64 = 11;

/// 句柄类型（不透明 64 位）。
pub type WnHandle = u64;

const MAX_HANDLES: usize = 64;
const CHANNEL_CAP: usize = 4096;
const USER_COPY_MAX: usize = 256;

/// 内核对象。
enum Object {
    /// console 能力：仅支持写。
    Console,
    /// 双向 channel（字节 FIFO）。
    Channel(Box<Channel>),
}

struct Channel {
    buf: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Slot {
    used: bool,
    /// Changes whenever a slot is closed, so stale handles cannot target a reused slot.
    generation: u64,
    owner_tgid: u64,
    obj: *mut Object,
}

struct Table {
    slots: [Slot; MAX_HANDLES],
}

struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T> Sync for SpinLock<T> {}

struct SpinGuard<'a, T>(&'a SpinLock<T>);

impl<T> SpinLock<T> {
    const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> SpinGuard<'_, T> {
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        SpinGuard(self)
    }
}

impl<'a, T> core::ops::Deref for SpinGuard<'a, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.0.data.get() }
    }
}

impl<'a, T> core::ops::DerefMut for SpinGuard<'a, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.data.get() }
    }
}

impl<'a, T> Drop for SpinGuard<'a, T> {
    fn drop(&mut self) {
        self.0.locked.store(false, Ordering::Release);
    }
}

static TABLE: SpinLock<Table> = SpinLock::new(Table {
    slots: [Slot {
        used: false,
        generation: 1,
        owner_tgid: 0,
        obj: ptr::null_mut(),
    }; MAX_HANDLES],
});

/// Release every native handle owned by an exiting thread group.
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_native_task_exit(owner_tgid: u64) {
    if owner_tgid == 0 {
        return;
    }
    let mut dead: [*mut Object; MAX_HANDLES] = [ptr::null_mut(); MAX_HANDLES];
    let mut dead_count = 0;
    {
        let mut t = TABLE.lock();
        for i in 0..MAX_HANDLES {
            if t.slots[i].used && t.slots[i].owner_tgid == owner_tgid {
                let generation = t.slots[i].generation;
                let max_generation = (i64::MAX as u64) >> 8;
                dead[dead_count] = t.slots[i].obj;
                dead_count += 1;
                t.slots[i].used = false;
                t.slots[i].obj = ptr::null_mut();
                t.slots[i].owner_tgid = 0;
                t.slots[i].generation = if generation >= max_generation {
                    1
                } else {
                    generation + 1
                };
            }
        }
    }
    for i in 0..dead_count {
        unsafe { drop(Box::from_raw(dead[i])) };
    }
}

/// 在当前 x86_64 四级分页布局中，验证地址范围位于低半区用户地址空间。
/// 注意：这不能证明页面已映射；缺页异常恢复仍需独立实现。
const USER_ADDRESS_LIMIT: u64 = 0x0000_8000_0000_0000;

fn valid_user_range(ptr: u64, len: usize) -> bool {
    if ptr == 0 || ptr >= USER_ADDRESS_LIMIT { return false; }
    let end = match ptr.checked_add(len as u64) { Some(end) => end, None => return false };
    end <= USER_ADDRESS_LIMIT
}

/// 原生 ABI 预检缓冲区上限：超出部分由各 op 的拷贝助手自行校验/容错。
const USER_BUF_MAX: u64 = 256;

/// 原生 ABI 带缓冲区 syscall 的单一缓冲区表：(用户地址, 长度, 是否写向用户)。
/// syscall 入口的页表预检（`user_range_ok`）以本表为准；新增带缓冲区的
/// 原生 syscall 时只需扩展此处与 `native_handle`，无需改动 syscall 分发。
pub fn user_buf_args(number: u64, a1: u64, a2: u64, a3: u64) -> (u64, u64, bool) {
    match number {
        WN_OP_LOG => (a1, a2.min(USER_BUF_MAX), false),
        WN_OP_CHANNEL_SEND => (a2, a3.min(USER_BUF_MAX), false),
        WN_OP_CHANNEL_RECV => (a2, a3.min(USER_BUF_MAX), true),
        WN_OP_CONSOLE_WRITE => (a2, a3.min(USER_BUF_MAX), false),
        _ => (0, 0, false),
    }
}

/// 验证由真正的 syscall 入口传入的原生 ABI 用户指针。
/// native_handle 也供内核自测直接调用，因此范围验证在 syscall 边界执行。
pub fn validate_user_args(number: u64, a1: u64, a2: u64, a3: u64) -> bool {
    let range = |ptr: u64, len: u64, null_allowed: bool| {
        if ptr == 0 { return null_allowed && len == 0; }
        let n = core::cmp::min(len, USER_COPY_MAX as u64) as usize;
        valid_user_range(ptr, n)
    };
    match number {
        // Zero-length operations do not dereference their pointer; permit null then.
        WN_OP_LOG => range(a1, a2, true),
        WN_OP_CHANNEL_SEND => range(a2, a3, true),
        WN_OP_CHANNEL_RECV => range(a2, a3, true),
        WN_OP_CONSOLE_WRITE => range(a2, a3, true),
        _ => true,
    }
}

unsafe extern "C" {
    fn wenkernel_copy_from_user_asm(dst: *mut u8, src: *const u8, len: usize) -> u64;
    fn wenkernel_copy_to_user_asm(dst: *mut u8, src: *const u8, len: usize) -> u64;
    fn wenkernel_user_range_valid(addr: u64, len: u64, write: bool) -> bool;
}

/// Copy from user memory with architecture page-fault fixup.
fn copy_from_user(dst: *mut u8, src: *const u8, len: usize) -> bool {
    if len == 0 { return true; }
    if dst.is_null() || src.is_null() || len > USER_COPY_MAX { return false; }
    /* 内核自测窗口内跳过用户指针预检（见 syscall::KERNEL_SELFTEST）。 */
    if !crate::syscall::kernel_selftest_active()
        && !unsafe { wenkernel_user_range_valid(src as u64, len as u64, false) }
    {
        return false;
    }
    unsafe { wenkernel_copy_from_user_asm(dst, src, len) == 0 }
}

/// Copy to user memory with architecture page-fault fixup.
fn copy_to_user(dst: *mut u8, src: *const u8, len: usize) -> bool {
    if len == 0 { return true; }
    if dst.is_null() || src.is_null() || len > USER_COPY_MAX { return false; }
    /* 内核自测窗口内跳过用户指针预检（见 syscall::KERNEL_SELFTEST）。 */
    if !crate::syscall::kernel_selftest_active()
        && !unsafe { wenkernel_user_range_valid(dst as u64, len as u64, true) }
    {
        return false;
    }
    unsafe { wenkernel_copy_to_user_asm(dst, src, len) == 0 }
}

/// Handles encode a slot in the low byte and a generation in the upper bits.
/// Zero is never a valid slot or generation.
fn decode_handle(handle: WnHandle) -> Option<(usize, u64)> {
    let slot = (handle & 0xff).checked_sub(1)? as usize;
    let generation = handle >> 8;
    if slot >= MAX_HANDLES || generation == 0 {
        return None;
    }
    Some((slot, generation))
}

fn encode_handle(slot: usize, generation: u64) -> WnHandle {
    (generation << 8) | (slot as u64 + 1)
}

fn alloc_object(obj: Object) -> Option<WnHandle> {
    let ptr = Box::into_raw(Box::new(obj));
    let owner_tgid = if crate::syscall::kernel_selftest_active() {
        0
    } else {
        unsafe { wenkernel_current_tgid() }
    };
    let mut t = TABLE.lock();
    for i in 0..MAX_HANDLES {
        if !t.slots[i].used {
            let generation = t.slots[i].generation;
            t.slots[i] = Slot {
                used: true,
                generation,
                owner_tgid,
                obj: ptr,
            };
            return Some(encode_handle(i, generation));
        }
    }
    drop(t);
    unsafe { drop(Box::from_raw(ptr)) };
    None
}

fn close_handle(handle: WnHandle) -> bool {
    let (idx, generation) = match decode_handle(handle) {
        Some(v) => v,
        None => return false,
    };
    let owner_tgid = if crate::syscall::kernel_selftest_active() {
        0
    } else {
        unsafe { wenkernel_current_tgid() }
    };
    let mut t = TABLE.lock();
    let slot = &mut t.slots[idx];
    if !slot.used || slot.generation != generation || slot.owner_tgid != owner_tgid {
        return false;
    }
    let ptr = slot.obj;
    slot.used = false;
    slot.obj = ptr::null_mut();
    slot.owner_tgid = 0;
    // Keep handles within positive i64 so the syscall return value stays nonnegative.
    let max_generation = (i64::MAX as u64) >> 8;
    slot.generation = if generation >= max_generation {
        1
    } else {
        generation + 1
    };
    drop(t);
    unsafe { drop(Box::from_raw(ptr)) };
    true
}

fn op_log(buf: u64, len: u64) -> i64 {
    if len > USER_COPY_MAX as u64 {
        return -WN_EINVAL;
    }
    let n = len as usize;
    let mut tmp = [0u8; USER_COPY_MAX];
    if !copy_from_user(tmp.as_mut_ptr(), buf as *const u8, n) {
        return -WN_EFAULT;
    }
    unsafe { serial_write(tmp.as_ptr(), n) };
    n as i64
}

fn op_console_open() -> i64 {
    match alloc_object(Object::Console) {
        Some(h) => h as i64,
        None => -WN_ENOSPC,
    }
}

fn op_console_write(handle: WnHandle, buf: u64, len: u64) -> i64 {
    let (idx, generation) = match decode_handle(handle) {
        Some(v) => v,
        None => return -WN_EBADF,
    };
    let owner_tgid = if crate::syscall::kernel_selftest_active() {
        0
    } else {
        unsafe { wenkernel_current_tgid() }
    };
    {
        let t = TABLE.lock();
        if !t.slots[idx].used
            || t.slots[idx].generation != generation
            || t.slots[idx].owner_tgid != owner_tgid
        {
            return -WN_EBADF;
        }
        match unsafe { &*t.slots[idx].obj } {
            Object::Console => {}
            _ => return -WN_EINVAL,
        }
    }
    op_log(buf, len)
}

fn op_channel_create() -> i64 {
    match alloc_object(Object::Channel(Box::new(Channel { buf: Vec::new() }))) {
        Some(h) => h as i64,
        None => -WN_ENOSPC,
    }
}

fn op_channel_send(handle: u64, buf: u64, len: u64) -> i64 {
    if len > USER_COPY_MAX as u64 {
        return -WN_EINVAL;
    }
    let n = len as usize;
    let mut tmp = [0u8; USER_COPY_MAX];
    if !copy_from_user(tmp.as_mut_ptr(), buf as *const u8, n) {
        return -WN_EFAULT;
    }
    let (idx, generation) = match decode_handle(handle) {
        Some(v) => v,
        None => return -WN_EBADF,
    };
    let owner_tgid = if crate::syscall::kernel_selftest_active() {
        0
    } else {
        unsafe { wenkernel_current_tgid() }
    };
    let mut t = TABLE.lock();
    if !t.slots[idx].used
        || t.slots[idx].generation != generation
        || t.slots[idx].owner_tgid != owner_tgid
    {
        return -WN_EBADF;
    }
    let obj = unsafe { &mut *t.slots[idx].obj };
    match obj {
        Object::Channel(c) => {
            if c.buf.len() + n > CHANNEL_CAP {
                -WN_ENOSPC
            } else {
                c.buf.extend_from_slice(&tmp[..n]);
                n as i64
            }
        }
        _ => -WN_EBADF,
    }
}

fn op_channel_recv(handle: u64, buf: u64, cap: u64) -> i64 {
    let mut tmp = [0u8; USER_COPY_MAX];
    let (idx, generation) = match decode_handle(handle) {
        Some(v) => v,
        None => return -WN_EBADF,
    };
    let owner_tgid = if crate::syscall::kernel_selftest_active() {
        0
    } else {
        unsafe { wenkernel_current_tgid() }
    };

    /* 当前 v0 使用全局锁串行化 channel 操作。只有用户拷贝成功后才提交出队，
     * 避免可检测的拷贝失败永久丢失消息。未映射用户页仍可能触发不可恢复的 #PF。 */
    let mut t = TABLE.lock();
    if !t.slots[idx].used
        || t.slots[idx].generation != generation
        || t.slots[idx].owner_tgid != owner_tgid
    {
        return -WN_EBADF;
    }
    let obj = unsafe { &mut *t.slots[idx].obj };
    match obj {
        Object::Channel(c) => {
            let want = core::cmp::min(core::cmp::min(cap.min(usize::MAX as u64) as usize, c.buf.len()), USER_COPY_MAX);
            if want == 0 { return 0; }
            tmp[..want].copy_from_slice(&c.buf[..want]);
            if !copy_to_user(buf as *mut u8, tmp.as_ptr(), want) { return -WN_EFAULT; }
            c.buf.drain(..want);
            want as i64
        }
        _ => -WN_EBADF,
    }
}

fn op_uptime_ns() -> i64 {
    let ticks = unsafe { wenkernel_uptime_ticks() };
    let freq = unsafe { wenkernel_timer_frequency() };
    if freq == 0 {
        return 0;
    }
    ((ticks as u128 * 1_000_000_000u128) / freq as u128) as i64
}

/// 原生号段分发器（由 `syscall::handle` 调用）。
pub fn native_handle(
    number: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    _a4: u64,
    _a5: u64,
    _a6: u64,
) -> i64 {
    match number {
        WN_OP_ABI_VERSION => WN_ABI_VERSION as i64,
        WN_OP_GETPID => unsafe { wenkernel_current_pid() as i64 },
        WN_OP_UPTIME_NS => op_uptime_ns(),
        WN_OP_LOG => op_log(a1, a2),
        WN_OP_HANDLE_CLOSE => {
            if close_handle(a1) {
                WN_EOK
            } else {
                -WN_EBADF
            }
        }
        WN_OP_CHANNEL_CREATE => op_channel_create(),
        WN_OP_CHANNEL_SEND => op_channel_send(a1, a2, a3),
        WN_OP_CHANNEL_RECV => op_channel_recv(a1, a2, a3),
        WN_OP_CONSOLE_OPEN => op_console_open(),
        WN_OP_CONSOLE_WRITE => op_console_write(a1, a2, a3),
        _ => -WN_ENOSYS,
    }
}

/// 内核自测：版本/日志/句柄报错/channel 往返/未知号。
pub fn native_selftest() -> bool {
    /* 内核自测窗口：本函数传入的指针是内核地址，需放行拷贝预检。 */
    let _guard = crate::syscall::KernelSelftestGuard::enter();
    let ver = native_handle(WN_OP_ABI_VERSION, 0, 0, 0, 0, 0, 0);

    let con = native_handle(WN_OP_CONSOLE_OPEN, 0, 0, 0, 0, 0, 0);
    let log_msg = b"[native] WN_CONSOLE_WRITE via console handle -> serial ok\r\n";
    let logged = native_handle(
        WN_OP_CONSOLE_WRITE,
        con as u64,
        log_msg.as_ptr() as u64,
        log_msg.len() as u64,
        0,
        0,
        0,
    );

    let bad_close = native_handle(WN_OP_HANDLE_CLOSE, 999, 0, 0, 0, 0, 0);
    let ch = native_handle(WN_OP_CHANNEL_CREATE, 0, 0, 0, 0, 0, 0);
    let wrong_type = native_handle(
        WN_OP_CONSOLE_WRITE,
        ch as u64,
        log_msg.as_ptr() as u64,
        1,
        0,
        0,
        0,
    );

    let mut ok = ver == WN_ABI_VERSION as i64
        && con > 0
        && logged == log_msg.len() as i64
        && bad_close == -WN_EBADF
        && wrong_type == -WN_EINVAL
        && ch > 0
        && validate_user_args(WN_OP_LOG, 0, 0, 0)
        && validate_user_args(WN_OP_CHANNEL_SEND, 0, 0, 0)
        && validate_user_args(WN_OP_CONSOLE_WRITE, 0, 0, 0)
        && !validate_user_args(WN_OP_LOG, 0, 1, 0);

    if ok {
        let payload = b"ping";
        let sent = native_handle(
            WN_OP_CHANNEL_SEND,
            ch as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0,
        );
        let oversized = [0u8; USER_COPY_MAX + 1];
        let too_long_log = native_handle(
            WN_OP_LOG,
            oversized.as_ptr() as u64,
            oversized.len() as u64,
            0,
            0,
            0,
            0,
        );
        let too_long_send = native_handle(
            WN_OP_CHANNEL_SEND,
            ch as u64,
            oversized.as_ptr() as u64,
            oversized.len() as u64,
            0,
            0,
            0,
        );
        /* 失败的用户缓冲复制不得消费 channel 数据。 */
        let failed_recv = native_handle(
            WN_OP_CHANNEL_RECV,
            ch as u64,
            0,
            payload.len() as u64,
            0,
            0,
            0,
        );
        let mut rbuf = [0u8; 16];
        let recvd = native_handle(
            WN_OP_CHANNEL_RECV,
            ch as u64,
            rbuf.as_mut_ptr() as u64,
            rbuf.len() as u64,
            0,
            0,
            0,
        );
        let closed = native_handle(WN_OP_HANDLE_CLOSE, ch as u64, 0, 0, 0, 0, 0);
        let reused = native_handle(WN_OP_CHANNEL_CREATE, 0, 0, 0, 0, 0, 0);
        let stale_send = native_handle(
            WN_OP_CHANNEL_SEND,
            ch as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0,
        );
        let reused_closed = native_handle(
            WN_OP_HANDLE_CLOSE, reused as u64, 0, 0, 0, 0, 0
        );
        ok = sent == payload.len() as i64
            && too_long_log == -WN_EINVAL
            && too_long_send == -WN_EINVAL
            && failed_recv == -WN_EFAULT
            && recvd == payload.len() as i64
            && &rbuf[..4] == &payload[..]
            && closed == WN_EOK
            && reused > 0
            && stale_send == -WN_EBADF
            && reused_closed == WN_EOK;
    }

    let con_closed = native_handle(WN_OP_HANDLE_CLOSE, con as u64, 0, 0, 0, 0, 0);
    let unknown = native_handle(WN_SYSCALL_BASE + 0x9999, 0, 0, 0, 0, 0, 0);
    ok && con_closed == WN_EOK && unknown == -WN_ENOSYS
}
