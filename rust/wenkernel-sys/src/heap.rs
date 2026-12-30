// SPDX-License-Identifier: GPL-3.0-or-later
//! 内核堆分配器（Rust）。


use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const PAGE_SIZE: usize = 4096;
const DIRECT_MAP_BASE: usize = 0xFFFF_8000_0000_0000;

unsafe extern "C" {
    /// 由 C++ `wenkernel::mm::pmm_alloc_pages` 提供；失败返回 0。
    fn wenkernel_pmm_alloc_pages(order: u32) -> u64;
}

/// 空闲链表节点，就地存放在空闲块首部。
#[repr(C, align(16))]
struct FreeListNode {
    size: usize,
    next: *mut FreeListNode,
}

/// 一个空闲块至少要能放下一个链表节点。
const NODE_SIZE: usize = core::mem::size_of::<FreeListNode>();

const fn align_up(addr: usize, align: usize) -> usize {
    (addr + align - 1) & !(align - 1)
}

struct Heap {
    head: *mut FreeListNode,
}

// 堆由自旋锁保护后跨核共享；裸指针本身无 `Send`，此处显式承诺。
unsafe impl Send for Heap {}

impl Heap {
    const fn new() -> Self {
        Heap {
            head: ptr::null_mut(),
        }
    }

    /// 将一段空闲内存按地址有序插入链表，并尝试与相邻块合并。
    fn insert_region(&mut self, addr: usize, size: usize) {
        if size < NODE_SIZE {
            return;
        }
        let node = addr as *mut FreeListNode;
        unsafe {
            (*node).size = size;
            (*node).next = ptr::null_mut();
        }

        if self.head.is_null() || addr < self.head as usize {
            unsafe {
                (*node).next = self.head;
            }
            self.head = node;
        } else {
            let mut prev = self.head;
            while !unsafe { (*prev).next }.is_null()
                && (unsafe { (*prev).next } as usize) < addr
            {
                prev = unsafe { (*prev).next };
            }
            unsafe {
                (*node).next = (*prev).next;
                (*prev).next = node;
            }
        }
        self.coalesce();
    }

    /// 合并地址相邻的空闲块。
    fn coalesce(&mut self) {
        let mut cur = self.head;
        while !cur.is_null() {
            let next = unsafe { (*cur).next };
            if !next.is_null() && (cur as usize + unsafe { (*cur).size }) == next as usize {
                unsafe {
                    (*cur).size += (*next).size;
                    (*cur).next = (*next).next;
                }
            } else {
                cur = next;
            }
        }
    }

    fn alloc(&mut self, req_size: usize, align: usize) -> *mut u8 {
        let size = if req_size < NODE_SIZE { NODE_SIZE } else { req_size };
        let mut prev: *mut FreeListNode = ptr::null_mut();
        let mut cur = self.head;

        while !cur.is_null() {
            let caddr = cur as usize;
            let csize = unsafe { (*cur).size };
            let aligned = align_up(caddr, align);
            let pad = aligned - caddr;

            if csize >= pad + size {
                let leftover = csize - pad - size;
                let next = unsafe { (*cur).next };

                if leftover >= NODE_SIZE {
                    let rem = (aligned + size) as *mut FreeListNode;
                    unsafe {
                        (*rem).size = leftover;
                        (*rem).next = next;
                    }
                    if pad >= NODE_SIZE {
                        // 保留头部 padding 作为独立空闲块
                        unsafe {
                            (*cur).size = pad;
                            (*cur).next = rem;
                        }
                    } else if prev.is_null() {
                        self.head = rem;
                    } else {
                        unsafe {
                            (*prev).next = rem;
                        }
                    }
                } else if prev.is_null() {
                    self.head = next;
                } else {
                    unsafe {
                        (*prev).next = next;
                    }
                }
                return aligned as *mut u8;
            }

            prev = cur;
            cur = unsafe { (*cur).next };
        }
        ptr::null_mut()
    }

    fn dealloc(&mut self, addr: usize, req_size: usize) {
        let size = if req_size < NODE_SIZE { NODE_SIZE } else { req_size };
        let node = addr as *mut FreeListNode;
        unsafe {
            (*node).size = size;
            (*node).next = ptr::null_mut();
        }

        if self.head.is_null() || addr < self.head as usize {
            unsafe {
                (*node).next = self.head;
            }
            self.head = node;
        } else {
            let mut prev = self.head;
            while !unsafe { (*prev).next }.is_null()
                && (unsafe { (*prev).next } as usize) < addr
            {
                prev = unsafe { (*prev).next };
            }
            unsafe {
                (*node).next = (*prev).next;
                (*prev).next = node;
            }
        }
        self.coalesce();
    }

    /// 需要更多空间时，从 PMM 申请 2^order 个连续页并加入堆。
    /// 上限与 `WENKERNEL_PMM_MAX_ORDER` 保持一致：单次分配超过 4 MiB（例如
    /// Alpine rootfs 里 4.8 MiB 的 libcrypto.so.3）以前会一直推进到 10 阶，
    /// 然后申请失败、返回 null，最终走 OOM 的静默内核 panic。
    fn grow(&mut self, size: usize, align: usize) {
        const MAX_GROW_ORDER: u32 = 12;
        let need = size + align + NODE_SIZE;
        let mut order: u32 = 0;
        while order < MAX_GROW_ORDER && ((PAGE_SIZE) << order) < need {
            order += 1;
        }
        if ((PAGE_SIZE) << order) < need {
            return;
        }
        let phys = unsafe { wenkernel_pmm_alloc_pages(order) };
        if phys == 0 {
            return;
        }
        let virt = DIRECT_MAP_BASE + phys as usize;
        self.insert_region(virt, PAGE_SIZE << order);
    }
}

/// 极简自旋锁（关中断保护）。
///
/// M36：**获取锁时必须关本 CPU 中断**。堆锁不只被用户 syscall（入口 cli，
/// 不会被定时器抢占）持有，也被内核线程持有——例如 kflushd 回写脏页时
/// ext2 的 journal commit 会分配 `Vec`，而内核线程运行在 IF=1。若持锁期间
/// 被定时器 tick 抢占，CPU 切给另一个在 syscall（IF=0）里分配内存的任务，
/// 后者会在这把锁上**关中断**死等：时钟中断进不来、看门狗不打印、整机静默
/// 挂死（M36 实测停在 libpcre2 的整文件 mmap 里）。所以按 Linux
/// `spin_lock_irqsave` 语义：lock 保存 RFLAGS 并 cli，unlock 释放后按保存
/// 值恢复 IF。
struct SpinLock<T> {
    locked: AtomicBool,
    saved_flags: AtomicU64,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(value: T) -> Self {
        SpinLock {
            locked: AtomicBool::new(false),
            saved_flags: AtomicU64::new(0),
            data: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> &mut T {
        let flags: u64;
        unsafe {
            core::arch::asm!(
                "pushfq",
                "pop {0}",
                "cli",
                out(reg) flags,
                options(preserves_flags)
            );
        }
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        self.saved_flags.store(flags, Ordering::Relaxed);
        unsafe { &mut *self.data.get() }
    }

    fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
        let flags = self.saved_flags.load(Ordering::Relaxed);
        if (flags & (1u64 << 9)) != 0 {
            unsafe {
                core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
            }
        }
    }
}

static HEAP: SpinLock<Heap> = SpinLock::new(Heap::new());

struct KernelAllocator;

#[global_allocator]
static KERNEL_ALLOCATOR: KernelAllocator = KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let heap = HEAP.lock();
        let mut p = heap.alloc(layout.size(), layout.align());
        if p.is_null() {
            heap.grow(layout.size(), layout.align());
            p = heap.alloc(layout.size(), layout.align());
        }
        HEAP.unlock();
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let heap = HEAP.lock();
        heap.dealloc(ptr as usize, layout.size());
        HEAP.unlock();
    }
}

/// 初始化内核堆：从 PMM 取 16 页（64 KiB）作为初始区域。
pub fn init() -> bool {
    let phys = unsafe { wenkernel_pmm_alloc_pages(4) };
    if phys == 0 {
        return false;
    }
    let heap = HEAP.lock();
    heap.insert_region(DIRECT_MAP_BASE + phys as usize, PAGE_SIZE << 4);
    HEAP.unlock();
    true
}

/// M2.4 自测：`Box` 往返 + `Vec` 动态增长（触发堆扩展与重分配）。
pub fn test() -> bool {    use alloc::boxed::Box;
    use alloc::vec::Vec;

    let b = Box::new(0x1234_5678_9abc_def0_u64);
    if *b != 0x1234_5678_9abc_def0_u64 {
        return false;
    }
    drop(b);

    let mut v: Vec<u32> = Vec::new();
    for i in 0..4096u32 {
        v.push(i);
    }
    let ok = v.len() == 4096 && v.iter().enumerate().all(|(i, &x)| x == i as u32);
    v.clear();
    ok
}

// ---- M15：C++ 侧内核堆桥 ----
//
// kernel/ipc（SysV IPC）是 C++ 子系统，但它需要按需增长的数组（信号量
// 集合、消息队列结点、共享段页表），而内核堆只由本文件的全局分配器持有。
// 这里导出 malloc/free 对，避免每个 C++ 子系统各自造一个分配器。
//
// 分配块前置 16 字节头部记录本次 layout 的总尺寸，于是 free 只需指针即可
// 还原 layout（跨语言边界不传尺寸，调用方不会记错）。16 字节头部同时保证
// 返回指针满足 16 字节对齐。

const KMALLOC_HDR: usize = 16;

/// 分配 `size` 字节（未清零）；失败返回空指针。对应 `wenkernel_kfree`。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_kmalloc(size: usize) -> *mut u8 {
    if size == 0 {
        return core::ptr::null_mut();
    }
    let total = match size.checked_add(KMALLOC_HDR) {
        Some(v) => v,
        None => return core::ptr::null_mut(),
    };
    let layout = match Layout::from_size_align(total, 16) {
        Ok(l) => l,
        Err(_) => return core::ptr::null_mut(),
    };
    unsafe {
        let base = alloc::alloc::alloc(layout);
        if base.is_null() {
            return core::ptr::null_mut();
        }
        (base as *mut usize).write(total);
        base.add(KMALLOC_HDR)
    }
}

/// 分配并清零 `count * size` 字节；溢出或失败返回空指针。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_kcalloc(count: usize, size: usize) -> *mut u8 {
    let total = match count.checked_mul(size) {
        Some(v) => v,
        None => return core::ptr::null_mut(),
    };
    let p = wenkernel_kmalloc(total);
    if !p.is_null() {
        unsafe { core::ptr::write_bytes(p, 0, total) };
    }
    p
}

/// 释放 `wenkernel_kmalloc`/`wenkernel_kcalloc` 返回的块；空指针是空操作。
///
/// # Safety
/// `ptr` 必须是本模块分配且尚未释放的指针。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wenkernel_kfree(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    unsafe {
        let base = ptr.sub(KMALLOC_HDR);
        let total = (base as *const usize).read();
        if total < KMALLOC_HDR {
            return;
        }
        let layout = Layout::from_size_align_unchecked(total, 16);
        alloc::alloc::dealloc(base, layout);
    }
}

