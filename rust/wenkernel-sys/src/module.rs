// SPDX-License-Identifier: GPL-3.0-or-later
//! 内核模块系统（Rust，M6.5 / M29）。

use alloc::alloc::{alloc as raw_alloc, dealloc as raw_dealloc};
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

unsafe extern "C" {
    fn serial_puts_line(s: *const u8);
    fn serial_write_str(s: *const u8);
    fn serial_write_dec(v: u64);
    fn serial_write_hex(v: u64);
    /// M29：只分配落在 [0, limit) 的连续物理页（恒等映射内）。
    fn wenkernel_mod_pmm_alloc_pages_below(limit: u64, order: u32) -> u64;
    fn wenkernel_mod_pmm_release_pages(phys: u64, order: u32);
    /// kernel/linux/params.cpp：把 `.modinfo` 里的 `parm=` 列表应用到模块
    /// `__param` 段里的 kernel_param 记录上。
    fn wenkernel_linux_param_apply(
        param_sec: *const u8,
        sec_len: u64,
        params: *const u8,
        params_len: u64,
        modname: *const u8,
        modname_len: u64,
    ) -> i32;
    /// 构建期嵌入的示例模块镜像（objcopy -I binary 生成）。
    static _binary_hello_ko_start: u8;
    static _binary_hello_ko_end: u8;
    /// M29：Linux ABI 验收模块 wenko_hello.ko。
    static _binary_linux_hello_ko_start: u8;
    static _binary_linux_hello_ko_end: u8;
}

/* 必须与 `modules/wenkernel_module.h` 的 WENKERNEL_MODULE_MAGIC 逐字节一致：
 * 那边是 0x57454E4B（'W','E','N','K'）。曾经这里写成 0x5745_4E4D（"WENM"），
 * 结果 guardian/accel/wrc 三个模块全在元数据校验处失败、统一退化成静默
 * -ENOEXEC，下游 guardian/accel/wrc 自测各自再报一次 FAIL。 */
const MODULE_MAGIC: u32 = 0x5745_4E4B; /* "WENK" */
const MODULE_ABI_VERSION: u32 = 1;

const ENOENT: i64 = 2;
const EIO: i64 = 5;
const ENOEXEC: i64 = 8;
const ENOMEM: i64 = 12;
const EEXIST: i64 = 17;
const EINVAL: i64 = 22;
const ENOTSUP: i64 = 95;

/* ELF64 常量 */
const ET_REL: u16 = 1;
const EM_X86_64: u16 = 62;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHF_ALLOC: u64 = 0x2;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xFFF1;
const SHN_COMMON: u16 = 0xFFF2;
const SHN_XINDEX: u16 = 0xFFFF;
const STB_WEAK: u8 = 2;
const SYM_ENTSIZE: usize = 24;
const RELA_ENTSIZE: usize = 24;

/* x86_64 重定位类型 */
const R_X86_64_NONE: u32 = 0;
const R_X86_64_64: u32 = 1;
const R_X86_64_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;
const R_X86_64_GOTPCREL: u32 = 9;
const R_X86_64_32: u32 = 10;
const R_X86_64_32S: u32 = 11;
const R_X86_64_PC64: u32 = 24;
const R_X86_64_GOTPCRELX: u32 = 41;
const R_X86_64_REX_GOTPCRELX: u32 = 42;

/* Linux .ko 的载入上限：恒等映射 [0, 1 GiB)。QEMU 默认 256 MiB，
 * PMM 分配出来的页一定低于 phys_limit，因此恒等映射可访问。 */
const LOW_MEM_LIMIT: u64 = 0x4000_0000;
const PAGE_SIZE: usize = 4096;
const PMM_MAX_ORDER: u32 = 12;

/* 与 modules/wenkernel_module.h 布局一致 */
#[repr(C)]
struct ModuleMeta {
    magic: u32,
    abi_version: u32,
    name: *const u8,
    version: *const u8,
    init: Option<unsafe extern "C" fn() -> i32>,
    exit: Option<unsafe extern "C" fn()>,
}

struct Export {
    name: Vec<u8>,
    addr: u64,
}

#[derive(Clone, Copy)]
enum Backing {
    Heap { size: usize, align: usize },
    Pages { order: u32 },
}

#[derive(Clone, Copy)]
enum Kind {
    Native { meta: *const ModuleMeta },
    Linux { init: u64, exit: u64 },
}

struct Loaded {
    name: String,
    /// NUL 结尾副本，供 C ABI `wenkernel_module_name` 返回（String 本身
    /// 不保证尾部有 NUL，旧实现让调用方读 6 字节会越过分配）。
    name_c: Vec<u8>,
    base: *mut u8,
    size: usize,
    backing: Backing,
    kind: Kind,
    refcount: u32,
}

// 模块记录内含裸指针；内核单核阶段由自旋锁保护后共享，显式承诺 Send。
unsafe impl Send for Loaded {}

/// 加载期间持有映射；提前返回时 Drop 自动释放，成功时 `mem::forget` 交给
/// `Loaded` 管理。
struct Mapping {
    base: *mut u8,
    backing: Backing,
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            match self.backing {
                Backing::Heap { size, align } => raw_dealloc(
                    self.base,
                    Layout::from_size_align_unchecked(size, align),
                ),
                Backing::Pages { order } => {
                    wenkernel_mod_pmm_release_pages(self.base as u64, order)
                }
            }
        }
    }
}

struct State {
    exports: Vec<Export>,
    mods: Vec<Loaded>,
}

/// 极简自旋锁（单核阶段仅防重入）。
struct Lock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    const fn new(value: T) -> Self {
        Lock {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> &mut T {
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        unsafe { &mut *self.data.get() }
    }

    fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

static STATE: Lock<State> = Lock::new(State {
    exports: Vec::new(),
    mods: Vec::new(),
});

/* ---------- 基础工具 ---------- */

fn align_up(v: usize, a: usize) -> usize {
    let a = if a == 0 { 1 } else { a };
    (v + a - 1) & !(a - 1)
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    if o + 2 > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[o], b[o + 1]]))
}

fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    if o + 4 > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]))
}

fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    if o + 8 > b.len() {
        return None;
    }
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    Some(u64::from_le_bytes(a))
}

/// 从 NUL 结尾字符串表偏移处取名字字节（不含 NUL）。
fn str_at(b: &[u8], off: usize) -> &[u8] {
    if off >= b.len() {
        return &[];
    }
    let mut end = off;
    while end < b.len() && b[end] != 0 {
        end += 1;
    }
    &b[off..end]
}

unsafe fn cstr_to_string(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0usize;
    while *p.add(n) != 0 {
        n += 1;
    }
    let s = core::slice::from_raw_parts(p, n);
    String::from_utf8_lossy(s).into_owned()
}

/* ---------- 加载期诊断 ---------- */

/// 把 "前缀 + 符号名" 拼成 NUL 结尾的一行打出去。
///
/// 符号名来自 .strtab，不是 NUL 结尾且可能很长，这里截断到 156 字节。
/// 存在的意义：加载器原先失败时一个字节都不打印，三个模块全 down 时
/// 串口上只有 `[mod] load results: -2`，无法判断缺的是哪个符号。
fn diag(prefix: &[u8], name: &[u8]) {
    let mut buf = [0u8; 160];
    let mut n = 0usize;
    for src in [prefix, name] {
        for &c in src {
            if n + 1 >= buf.len() {
                break;
            }
            buf[n] = c;
            n += 1;
        }
    }
    buf[n] = 0;
    unsafe { serial_puts_line(buf.as_ptr()) };
}

/* ---------- kallsyms ---------- */

fn add_export(name: &[u8], addr: u64) {
    let st = STATE.lock();
    if st.exports.iter().any(|e| e.name == name) {
        STATE.unlock();
        return;
    }
    st.exports.push(Export {
        name: name.to_vec(),
        addr,
    });
    STATE.unlock();
}

fn ksym_lookup(name: &[u8]) -> u64 {
    let st = STATE.lock();
    let v = st
        .exports
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.addr)
        .unwrap_or(0);
    STATE.unlock();
    v
}

/* ---------- 模块注册表 ---------- */

fn take_module(name: &[u8]) -> Option<Loaded> {
    let st = STATE.lock();
    let pos = st.mods.iter().position(|m| m.name.as_bytes() == name);
    let r = pos.map(|p| st.mods.remove(p));
    STATE.unlock();
    r
}

fn free_module(rec: Loaded, call_exit: bool) {
    if call_exit {
        match rec.kind {
            Kind::Native { meta } => {
                if let Some(exit) = unsafe { (*meta).exit } {
                    unsafe { exit() };
                }
            }
            Kind::Linux { exit, .. } => {
                if exit != 0 {
                    diag(b"[mod] linux: unloading ", rec.name.as_bytes());
                    let f: unsafe extern "C" fn() =
                        unsafe { core::mem::transmute(exit as usize) };
                    unsafe { f() };
                }
            }
        }
    }
    unsafe {
        match rec.backing {
            Backing::Heap { size, align } => raw_dealloc(
                rec.base,
                Layout::from_size_align_unchecked(size, align),
            ),
            Backing::Pages { order } => {
                wenkernel_mod_pmm_release_pages(rec.base as u64, order)
            }
        }
    }
}

/* ---------- ELF64 ET_REL 解析辅助 ---------- */

#[derive(Clone, Copy)]
struct Section {
    name: u32,
    typ: u32,
    flags: u64,
    off: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
}

fn sec_bytes<'a>(b: &'a [u8], s: &Section) -> Option<&'a [u8]> {
    if s.typ == SHT_NOBITS {
        return None;
    }
    let off = s.off as usize;
    let size = s.size as usize;
    if off.checked_add(size)? <= b.len() {
        Some(&b[off..off + size])
    } else {
        None
    }
}

fn find_section(secs: &[Section], shstr: &[u8], name: &[u8]) -> Option<usize> {
    (1..secs.len()).find(|&i| str_at(shstr, secs[i].name as usize) == name)
}

/// `.modinfo` 是连续的 NUL 结尾 "tag=value" 串。
fn modinfo_get<'a>(bytes: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0usize;
    while i < bytes.len() {
        let end = match bytes[i..].iter().position(|&c| c == 0) {
            Some(p) => i + p,
            None => bytes.len(),
        };
        let entry = &bytes[i..end];
        if let Some(eq) = entry.iter().position(|&c| c == b'=') {
            if &entry[..eq] == key {
                return Some(&entry[eq + 1..]);
            }
        }
        i = if end < bytes.len() { end + 1 } else { bytes.len() };
    }
    None
}

/// 老内核的 `.modinfo` 可能没有 `name=`；退化为在 `__this_module` 开头
/// 扫第一个可打印 C 串（`struct module` 的 `state`/`list` 之后紧跟 name）。
fn scan_module_name(bytes: &[u8]) -> Option<String> {
    let limit = bytes.len().min(128);
    let mut start: Option<usize> = None;
    for i in 0..limit {
        let c = bytes[i];
        if c.is_ascii_graphic() {
            if start.is_none() {
                start = Some(i);
            }
        } else if c == 0 {
            if let Some(s) = start {
                let len = i - s;
                if len >= 1 && len <= 55 {
                    return Some(String::from_utf8_lossy(&bytes[s..i]).into_owned());
                }
            }
            start = None;
        } else {
            start = None;
        }
    }
    None
}

fn defined_symbol(
    b: &[u8],
    sym_off: usize,
    sym_cnt: usize,
    strtab_off: usize,
    symval: &[u64],
    want: &[u8],
) -> Option<u64> {
    for j in 1..sym_cnt {
        let o = sym_off + j * SYM_ENTSIZE;
        let st_name = rd_u32(b, o)? as usize;
        let st_shndx = rd_u16(b, o + 6)?;
        if st_shndx != SHN_UNDEF && str_at(b, strtab_off + st_name) == want {
            return Some(symval[j]);
        }
    }
    None
}

fn reloc_symbol_name<'a>(
    b: &'a [u8],
    sym_off: usize,
    strtab_off: usize,
    sym: usize,
) -> &'a [u8] {
    if sym == 0 {
        return &[];
    }
    let o = sym_off + sym * SYM_ENTSIZE;
    let st_name = rd_u32(b, o).unwrap_or(0) as usize;
    str_at(b, strtab_off + st_name)
}

/* ---------- ELF64 ET_REL 加载器 ---------- */

unsafe fn load(image: *const u8, size: usize, params: &[u8]) -> i64 {
    if image.is_null() || size < 64 {
        return -EINVAL;
    }
    let b = core::slice::from_raw_parts(image, size);
    if &b[0..4] != &b"\x7fELF"[..] || b[4] != 2 || b[5] != 1 {
        return -ENOEXEC;
    }
    if rd_u16(b, 16).unwrap() != ET_REL || rd_u16(b, 18).unwrap() != EM_X86_64 {
        return -ENOEXEC;
    }

    let e_shoff = rd_u64(b, 40).unwrap() as usize;
    let e_shentsize = rd_u16(b, 58).unwrap() as usize;
    let e_shnum = rd_u16(b, 60).unwrap() as usize;
    let e_shstrndx = rd_u16(b, 62).unwrap_or(0) as usize;
    if e_shnum == 0
        || e_shentsize < 64
        || e_shoff
            .checked_add(e_shnum.saturating_mul(e_shentsize))
            .map_or(true, |end| end > size)
    {
        return -ENOEXEC;
    }

    /* 0) 解析节表与节名表 */
    let mut secs = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        secs.push(Section {
            name: rd_u32(b, base).unwrap_or(0),
            typ: rd_u32(b, base + 4).unwrap_or(0),
            flags: rd_u64(b, base + 8).unwrap_or(0),
            off: rd_u64(b, base + 24).unwrap_or(0),
            size: rd_u64(b, base + 32).unwrap_or(0),
            link: rd_u32(b, base + 40).unwrap_or(0),
            info: rd_u32(b, base + 44).unwrap_or(0),
            align: rd_u64(b, base + 48).unwrap_or(0),
            entsize: rd_u64(b, base + 56).unwrap_or(0),
        });
    }
    let shstr: &[u8] = if e_shstrndx > 0 && e_shstrndx < e_shnum {
        sec_bytes(b, &secs[e_shstrndx]).unwrap_or(&[])
    } else {
        &[]
    };

    /* 1) 判定格式：Linux .ko 一定有 .gnu.linkonce.this_module，
     *    .modinfo 里的 vermagic= 是第二判据。原生模块两者都没有。 */
    let this_mod_idx = find_section(&secs, shstr, b".gnu.linkonce.this_module");
    let modinfo_idx = find_section(&secs, shstr, b".modinfo");
    let linux = this_mod_idx.is_some()
        || modinfo_idx
            .and_then(|i| sec_bytes(b, &secs[i]))
            .map(|m| modinfo_get(m, b"vermagic").is_some())
            .unwrap_or(false);

    /* 2) 计算 SHF_ALLOC 段布局 */
    let mut alloc_sec = alloc::vec![false; e_shnum];
    let mut sec_addr = alloc::vec![0usize; e_shnum];
    let mut cursor = 0usize;
    let mut max_align = 16usize;
    for i in 1..e_shnum {
        if secs[i].flags & SHF_ALLOC == 0 {
            continue;
        }
        let mut al = secs[i].align as usize;
        if al == 0 {
            al = 1;
        }
        if al > PAGE_SIZE || !al.is_power_of_two() {
            return -ENOEXEC;
        }
        if al > max_align {
            max_align = al;
        }
        cursor = align_up(cursor, al);
        sec_addr[i] = cursor;
        cursor = match cursor.checked_add(secs[i].size as usize) {
            Some(v) => v,
            None => return -ENOEXEC,
        };
        alloc_sec[i] = true;
    }
    if cursor == 0 {
        return -ENOEXEC;
    }

    /* 3) 分配：Linux 走低地址恒等映射页（PC32 可达内核），原生走 Rust 堆 */
    let map = if linux {
        let pages = (cursor + PAGE_SIZE - 1) / PAGE_SIZE;
        let order = pages.next_power_of_two().trailing_zeros();
        if order > PMM_MAX_ORDER {
            return -ENOMEM;
        }
        let phys = wenkernel_mod_pmm_alloc_pages_below(LOW_MEM_LIMIT, order);
        if phys == 0 {
            return -ENOMEM;
        }
        let base = phys as *mut u8;
        core::ptr::write_bytes(base, 0, (1usize << order) * PAGE_SIZE);
        Mapping {
            base,
            backing: Backing::Pages { order },
        }
    } else {
        let layout = match Layout::from_size_align(cursor, max_align) {
            Ok(l) => l,
            Err(_) => return -EINVAL,
        };
        let base = raw_alloc(layout);
        if base.is_null() {
            return -ENOMEM;
        }
        core::ptr::write_bytes(base, 0, cursor);
        Mapping {
            base,
            backing: Backing::Heap {
                size: cursor,
                align: max_align,
            },
        }
    };
    let base_addr = map.base as usize;

    /* 4) 拷贝段内容（整块已清零，NOBITS 无需再处理） */
    for i in 1..e_shnum {
        if !alloc_sec[i] || secs[i].typ == SHT_NOBITS {
            continue;
        }
        let sz = secs[i].size as usize;
        let src = secs[i].off as usize;
        if src.checked_add(sz).map_or(true, |end| end > size) {
            return -ENOEXEC;
        }
        let dst = (sec_addr[i] + base_addr) as *mut u8;
        core::ptr::copy_nonoverlapping(b.as_ptr().add(src), dst, sz);
    }

    /* 5) 定位符号表 */
    let mut symtab = 0usize;
    for i in 1..e_shnum {
        if secs[i].typ == SHT_SYMTAB {
            symtab = i;
            break;
        }
    }
    if symtab == 0 {
        return -ENOEXEC;
    }
    let strtab_idx = secs[symtab].link as usize;
    if strtab_idx == 0 || strtab_idx >= e_shnum {
        return -ENOEXEC;
    }
    let strtab_off = secs[strtab_idx].off as usize;
    let sym_off = secs[symtab].off as usize;
    let sym_cnt = secs[symtab].size as usize / SYM_ENTSIZE;
    if sym_off
        .checked_add(sym_cnt.saturating_mul(SYM_ENTSIZE))
        .map_or(true, |end| end > size)
        || strtab_off > size
    {
        return -ENOEXEC;
    }

    /* 6) 先标记“被重定位真正引用”的符号。Linux .ko 的 .symtab 里可能有
     *    只用于 modversions 校验、没有任何重定位指向的 UND 符号
     *    （典型是 module_layout）；对它们不要求 kallsyms 命中。 */
    let mut referenced = alloc::vec![false; sym_cnt];
    for i in 1..e_shnum {
        if secs[i].typ != SHT_RELA {
            continue;
        }
        /* 只有会被真正应用的重定位（目标为 SHF_ALLOC 节）才要求符号可解析；
         * .rela.debug_* 之类不参与装载。 */
        let target = secs[i].info as usize;
        if target == 0 || target >= e_shnum || !alloc_sec[target] {
            continue;
        }
        let entsize = secs[i].entsize as usize;
        if entsize < RELA_ENTSIZE {
            continue;
        }
        let cnt = secs[i].size as usize / entsize;
        let ro = secs[i].off as usize;
        if ro
            .checked_add(cnt.saturating_mul(entsize))
            .map_or(true, |end| end > size)
        {
            return -ENOEXEC;
        }
        for k in 0..cnt {
            let o = ro + k * entsize;
            let r_info = rd_u64(b, o + 8).unwrap();
            let sym = (r_info >> 32) as usize;
            if sym < sym_cnt {
                referenced[sym] = true;
            }
        }
    }

    /* 7) 解析符号值（定义→段址+偏移；未定义→kallsyms） */
    let mut symval = alloc::vec![0u64; sym_cnt];
    for j in 1..sym_cnt {
        let o = sym_off + j * SYM_ENTSIZE;
        let st_name = rd_u32(b, o).unwrap() as usize;
        let st_info = b[o + 4];
        let st_shndx = rd_u16(b, o + 6).unwrap();
        let st_value = rd_u64(b, o + 8).unwrap();
        if st_shndx == SHN_XINDEX || st_shndx == SHN_COMMON {
            diag(
                b"[mod] load: unsupported symbol section (XINDEX/COMMON): ",
                str_at(b, strtab_off + st_name),
            );
            return -ENOEXEC;
        }
        let name = str_at(b, strtab_off + st_name);
        let val = if st_shndx == SHN_UNDEF {
            let v = ksym_lookup(name);
            if v == 0 {
                if st_info >> 4 == STB_WEAK || !referenced[j] {
                    0
                } else {
                    /* 名字借自镜像 b，必须打印在映射释放之前。 */
                    diag(b"[mod] load: unresolved symbol: ", name);
                    return -ENOENT;
                }
            } else {
                v
            }
        } else if st_shndx == SHN_ABS {
            st_value
        } else if (st_shndx as usize) < e_shnum && alloc_sec[st_shndx as usize] {
            /* sec_addr[] 是相对映射基址的段内偏移；定义符号的最终地址
             * 必须再加 base_addr，否则 init_module 会解析成裸偏移
             * （.text 偏移 0x60 就跳到 0x60 处执行，触发 #UD）。 */
            base_addr as u64 + sec_addr[st_shndx as usize] as u64 + st_value
        } else {
            st_value
        };
        symval[j] = val;
    }

    /* 8) 应用重定位 */
    for i in 1..e_shnum {
        if secs[i].typ != SHT_RELA {
            continue;
        }
        let target = secs[i].info as usize;
        if target == 0 || target >= e_shnum || !alloc_sec[target] {
            continue;
        }
        let entsize = secs[i].entsize as usize;
        if entsize < RELA_ENTSIZE {
            continue;
        }
        let cnt = secs[i].size as usize / entsize;
        let ro = secs[i].off as usize;
        if ro
            .checked_add(cnt.saturating_mul(entsize))
            .map_or(true, |end| end > size)
        {
            return -ENOEXEC;
        }
        let target_size = secs[target].size as usize;
        for k in 0..cnt {
            let o = ro + k * entsize;
            let r_offset = rd_u64(b, o).unwrap() as usize;
            let r_info = rd_u64(b, o + 8).unwrap();
            let r_addend = rd_u64(b, o + 16).unwrap() as i64;
            let sym = (r_info >> 32) as usize;
            let rtype = (r_info & 0xFFFF_FFFF) as u32;
            let s = if sym < sym_cnt { symval[sym] } else { 0 };
            /* 重定位写入目标同样要加映射基址：只写 sec_addr+r_offset
             * 会把补丁打到低端物理内存，映射区里的指令保持未重定位状态。 */
            let p = base_addr as u64 + sec_addr[target] as u64 + r_offset as u64;

            let need = match rtype {
                R_X86_64_64 | R_X86_64_PC64 => 8usize,
                R_X86_64_PC32 | R_X86_64_PLT32 | R_X86_64_32 | R_X86_64_32S => 4,
                R_X86_64_NONE => 0,
                _ => 0,
            };
            if need != 0 && r_offset.checked_add(need).map_or(true, |e| e > target_size) {
                return -ENOEXEC;
            }

            match rtype {
                R_X86_64_NONE => {}
                R_X86_64_64 => {
                    let v = (s as i64).wrapping_add(r_addend) as u64;
                    (p as *mut u64).write_unaligned(v);
                }
                R_X86_64_PC64 => {
                    let v = (s as i64)
                        .wrapping_add(r_addend)
                        .wrapping_sub(p as i64) as u64;
                    (p as *mut u64).write_unaligned(v);
                }
                R_X86_64_PC32 | R_X86_64_PLT32 => {
                    let v = (s as i64)
                        .wrapping_add(r_addend)
                        .wrapping_sub(p as i64);
                    if v < i32::MIN as i64 || v > i32::MAX as i64 {
                        diag(
                            b"[mod] load: PC32 relocation out of range for ",
                            reloc_symbol_name(b, sym_off, strtab_off, sym),
                        );
                        return -ENOTSUP;
                    }
                    (p as *mut u32).write_unaligned(v as u32);
                }
                R_X86_64_32 => {
                    let v = (s as i64).wrapping_add(r_addend);
                    if v < 0 || v > u32::MAX as i64 {
                        diag(
                            b"[mod] load: R_X86_64_32 out of range for ",
                            reloc_symbol_name(b, sym_off, strtab_off, sym),
                        );
                        return -ENOTSUP;
                    }
                    (p as *mut u32).write_unaligned(v as u32);
                }
                R_X86_64_32S => {
                    let v = (s as i64).wrapping_add(r_addend);
                    if v < i32::MIN as i64 || v > i32::MAX as i64 {
                        diag(
                            b"[mod] load: R_X86_64_32S out of range for ",
                            reloc_symbol_name(b, sym_off, strtab_off, sym),
                        );
                        return -ENOTSUP;
                    }
                    (p as *mut u32).write_unaligned(v as u32);
                }
                R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
                    diag(
                        b"[mod] load: GOT-relative relocation unsupported for ",
                        reloc_symbol_name(b, sym_off, strtab_off, sym),
                    );
                    return -ENOTSUP;
                }
                _ => {
                    serial_write_str(b"[mod] load: unsupported relocation type \0".as_ptr());
                    serial_write_dec(rtype as u64);
                    serial_puts_line(b"\0".as_ptr());
                    diag(
                        b"[mod] load: relocation symbol: ",
                        reloc_symbol_name(b, sym_off, strtab_off, sym),
                    );
                    return -ENOTSUP;
                }
            }
        }
    }

    /* 9) 取元数据 / init / exit */
    let kind: Kind;
    let name: String;

    if let Some(meta_addr) =
        defined_symbol(b, sym_off, sym_cnt, strtab_off, &symval, b"wenkernel_module_meta")
    {
        /* 原生 WenKernel 模块 */
        let meta = meta_addr as *const ModuleMeta;
        if (*meta).magic != MODULE_MAGIC || (*meta).abi_version != MODULE_ABI_VERSION {
            /* 元数据不符也必须留痕：裸 -ENOEXEC 会让"魔数/ABI 版本不匹配"和
             * "镜像根本不是 ELF"看起来一模一样（三个模块一起静默失败过一次）。 */
            serial_write_str(b"[mod] load: meta mismatch magic=\0".as_ptr());
            serial_write_hex((*meta).magic as u64);
            serial_write_str(b" want=\0".as_ptr());
            serial_write_hex(MODULE_MAGIC as u64);
            serial_write_str(b" abi=\0".as_ptr());
            serial_write_dec((*meta).abi_version as u64);
            serial_write_str(b" want=\0".as_ptr());
            serial_write_dec(MODULE_ABI_VERSION as u64);
            serial_puts_line(b"\0".as_ptr());
            return -ENOEXEC;
        }
        name = cstr_to_string((*meta).name);
        if name.is_empty() {
            return -ENOEXEC;
        }
        kind = Kind::Native { meta };
    } else if linux {
        /* Linux .ko */
        let modinfo = modinfo_idx.and_then(|i| sec_bytes(b, &secs[i]));
        let mut name_opt: Option<String> = modinfo
            .and_then(|m| modinfo_get(m, b"name"))
            .map(|raw| {
                let cut = raw.len().min(63);
                String::from_utf8_lossy(&raw[..cut]).into_owned()
            })
            .filter(|s| !s.is_empty());
        if name_opt.is_none() {
            name_opt = this_mod_idx
                .and_then(|i| sec_bytes(b, &secs[i]))
                .and_then(scan_module_name);
        }
        name = match name_opt {
            Some(v) => v,
            None => {
                diag(
                    b"[mod] linux: no name= in .modinfo and no __this_module name",
                    b"",
                );
                return -ENOENT;
            }
        };

        let vermagic = modinfo.and_then(|m| modinfo_get(m, b"vermagic")).unwrap_or(&[]);
        let license = modinfo.and_then(|m| modinfo_get(m, b"license")).unwrap_or(&[]);
        diag(b"[mod] linux: name=", name.as_bytes());
        if !vermagic.is_empty() {
            diag(b"[mod] linux: vermagic=", vermagic);
        }
        if !license.is_empty() {
            diag(b"[mod] linux: license=", license);
        }

        let init = match defined_symbol(
            b,
            sym_off,
            sym_cnt,
            strtab_off,
            &symval,
            b"init_module",
        ) {
            Some(v) if v != 0 => v,
            _ => {
                diag(
                    b"[mod] linux: no defined init_module (module_init() required)",
                    b"",
                );
                return -ENOENT;
            }
        };
        let exit = defined_symbol(
            b,
            sym_off,
            sym_cnt,
            strtab_off,
            &symval,
            b"cleanup_module",
        )
        .unwrap_or(0);
        kind = Kind::Linux { init, exit };
    } else {
        /* 常见成因：C++ 模块把元数据写成命名空间作用域的 const 变量——
         * 内部链接 + 翻译单元内无引用，-O2 直接把它从符号表里删掉。
         * modules/wenkernel_module.h 的 WENKERNEL_MODULE_DEFINE 已强制外部链接 +
         * used，这里把失败原因显式打出来，免得再退化成裸 -ENOENT。 */
        diag(
            b"[mod] load: no defined symbol 'wenkernel_module_meta' (WENKERNEL_MODULE_DEFINE must yield an external symbol)",
            b"",
        );
        return -ENOENT;
    }

    let name_bytes = name.as_bytes().to_vec();
    let mut name_c = name.as_bytes().to_vec();
    name_c.push(0);
    let size_bytes = match map.backing {
        Backing::Heap { size, .. } => size,
        Backing::Pages { order } => (1usize << order) * PAGE_SIZE,
    };

    /* 10) 注册（引用计数 = 1） */
    {
        let st = STATE.lock();
        if st.mods.iter().any(|m| m.name == name) {
            STATE.unlock();
            return -EEXIST;
        }
        st.mods.push(Loaded {
            /* name 后面还要用于参数应用与诊断输出（`name.as_bytes()` /
             * `name.as_ptr()`），这里必须克隆——直接移动会让后续借用报
             * E0382（此前就是这一处让整个 crate 无法编译）。 */
            name: name.clone(),
            name_c,
            base: map.base,
            size: size_bytes,
            backing: map.backing,
            kind,
            refcount: 1,
        });
        STATE.unlock();
    }

    let base = map.base;
    core::mem::forget(map);

    /* 9.5) 模块参数（M29）：把 insmod/init_module 传来的 "name=value" 串应用
     * 到模块 `__param` 段里的 kernel_param 记录。与 Linux 一致，在
     * init_module 之前应用；未知参数名让加载失败（-ENOENT）。
     * 段内容取自已重定位的映射区（base_addr + sec_addr），不是源文件字节。 */
    if let Kind::Linux { .. } = kind {
        if !params.is_empty() {
            let Some(pi) = find_section(&secs, shstr, b"__param") else {
                diag(b"[mod] linux: parameters given but module has no __param -> ", name.as_bytes());
                if let Some(rec) = take_module(&name_bytes) {
                    free_module(rec, false);
                }
                return -2;
            };
            let sec_ptr = (base_addr + sec_addr[pi]) as *const u8;
            let rc = unsafe {
                wenkernel_linux_param_apply(
                    sec_ptr,
                    secs[pi].size,
                    params.as_ptr(),
                    params.len() as u64,
                    name.as_ptr(),
                    name.len() as u64,
                )
            };
            if rc != 0 {
                diag(b"[mod] linux: module parameter rejected -> ", name.as_bytes());
                if let Some(rec) = take_module(&name_bytes) {
                    free_module(rec, false);
                }
                return -(rc as i64);
            }
        }
    }

    if let Kind::Linux { init, .. } = kind {
        unsafe {
            serial_write_str(b"[mod] linux: base=\0".as_ptr());
            serial_write_hex(base as u64);
            serial_write_str(b" size=\0".as_ptr());
            serial_write_dec(size_bytes as u64);
            serial_puts_line(b"\0".as_ptr());
        }
        if init != 0 {
            let f: unsafe extern "C" fn() -> i32 =
                core::mem::transmute(init as usize);
            if unsafe { f() } != 0 {
                /* Linux 语义：init 返回非 0 时不调用 cleanup，直接回收。 */
                if let Some(rec) = take_module(&name_bytes) {
                    free_module(rec, false);
                }
                return -EIO;
            }
        }
        return 0;
    }

    /* 11) 原生模块 init（失败时沿用原行为：调用 exit 回滚） */
    if let Kind::Native { meta } = kind {
        if let Some(init) = unsafe { (*meta).init } {
            if unsafe { init() } != 0 {
                if let Some(rec) = take_module(&name_bytes) {
                    free_module(rec, true);
                }
                return -EIO;
            }
        }
    }
    0
}

/* ---------- C ABI ---------- */

/// 注册内核导出符号（kallsyms）。重复注册忽略。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_kallsyms_add(name: *const u8, addr: u64) -> i32 {
    unsafe {
        if name.is_null() {
            return -EINVAL as i32;
        }
        let mut n = 0usize;
        while *name.add(n) != 0 {
            n += 1;
        }
        add_export(core::slice::from_raw_parts(name, n), addr);
    }
    0
}

/// 按名查找导出符号地址；未找到返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_kallsyms_lookup(name: *const u8) -> u64 {
    unsafe {
        if name.is_null() {
            return 0;
        }
        let mut n = 0usize;
        while *name.add(n) != 0 {
            n += 1;
        }
        ksym_lookup(core::slice::from_raw_parts(name, n))
    }
}

/// 内置导出符号初始化（串口打印 + 模块 API 版本）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_kallsyms_init() {
    let p: unsafe extern "C" fn(*const u8) = serial_puts_line;
    add_export(b"serial_puts_line", p as usize as u64);
    let w: unsafe extern "C" fn(*const u8) = serial_write_str;
    add_export(b"serial_write_str", w as usize as u64);
    let v: extern "C" fn() -> u32 = wenkernel_module_api_version;
    add_export(b"wenkernel_module_api_version", v as usize as u64);
}

/// 模块 ABI 版本（可被模块经 kallsyms 调用）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_api_version() -> u32 {
    MODULE_ABI_VERSION
}

/// 从内存镜像加载模块；成功返回 0，失败返回负 errno。
/// 自动识别原生 `wenkernel_module_meta` 与 Linux .ko 两种格式。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_load(image: *const u8, size: u64) -> i64 {
    unsafe { load(image, size as usize, &[]) }
}

/// 带 insmod 风格参数（"a=1 b=two"）的加载入口，与 Linux `init_module` 的
/// `uargs` 对应：只有 Linux .ko 会解释它们（`__param` + module_param 族）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_load_params(
    image: *const u8,
    size: u64,
    params: *const u8,
    params_len: u64,
) -> i64 {
    let args: &[u8] = if params.is_null() || params_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(params, params_len as usize) }
    };
    unsafe { load(image, size as usize, args) }
}

/// 卸载模块（按名）；成功返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_unload(name: *const u8) -> i32 {
    unsafe {
        if name.is_null() {
            return -EINVAL as i32;
        }
        let mut n = 0usize;
        while *name.add(n) != 0 {
            n += 1;
        }
        let name = core::slice::from_raw_parts(name, n);
        match take_module(name) {
            Some(rec) => {
                free_module(rec, true);
                0
            }
            None => -ENOENT as i32,
        }
    }
}

/// 已加载模块数量。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_count() -> i32 {
    let st = STATE.lock();
    let n = st.mods.len() as i32;
    STATE.unlock();
    n
}

/// 第 index 个模块名（C 字符串）；越界返回空指针。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_name(index: i32) -> *const u8 {
    let st = STATE.lock();
    let p = if index >= 0 && (index as usize) < st.mods.len() {
        st.mods[index as usize].name_c.as_ptr()
    } else {
        core::ptr::null()
    };
    STATE.unlock();
    p
}

/// 模块引用计数；不存在返回 -1。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_refcount(name: *const u8) -> i32 {
    unsafe {
        if name.is_null() {
            return -1;
        }
        let mut n = 0usize;
        while *name.add(n) != 0 {
            n += 1;
        }
        let nb = core::slice::from_raw_parts(name, n);
        let st = STATE.lock();
        let v = st
            .mods
            .iter()
            .find(|m| m.name.as_bytes() == nb)
            .map(|m| m.refcount as i32)
            .unwrap_or(-1);
        STATE.unlock();
        v
    }
}

/// 引用获取/释放（驱动热插拔的占用语义）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_get(name: *const u8) -> i32 {
    unsafe {
        if name.is_null() {
            return -EINVAL as i32;
        }
        let mut n = 0usize;
        while *name.add(n) != 0 {
            n += 1;
        }
        let nb = core::slice::from_raw_parts(name, n);
        let st = STATE.lock();
        let r = match st.mods.iter_mut().find(|m| m.name.as_bytes() == nb) {
            Some(m) => {
                m.refcount += 1;
                0
            }
            None => -ENOENT as i32,
        };
        STATE.unlock();
        r
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_put(name: *const u8) -> i32 {
    unsafe {
        if name.is_null() {
            return -EINVAL as i32;
        }
        let mut n = 0usize;
        while *name.add(n) != 0 {
            n += 1;
        }
        let nb = core::slice::from_raw_parts(name, n);
        let st = STATE.lock();
        let r = match st.mods.iter_mut().find(|m| m.name.as_bytes() == nb) {
            Some(m) => {
                if m.refcount > 0 {
                    m.refcount -= 1;
                }
                0
            }
            None => -ENOENT as i32,
        };
        STATE.unlock();
        r
    }
}

/// `/proc/modules` 快照：(name, size, refcount, base)。
pub(crate) fn module_snapshot() -> Vec<(String, usize, u32, u64)> {
    let st = STATE.lock();
    let v = st
        .mods
        .iter()
        .map(|m| (m.name.clone(), m.size, m.refcount, m.base as u64))
        .collect();
    STATE.unlock();
    v
}

/// M6.5 自测：加载嵌入的 hello.ko，校验 kallsyms/引用计数/卸载。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_module_selftest() -> bool {
    unsafe {
        let start = core::ptr::addr_of!(_binary_hello_ko_start) as *const u8;
        let end = core::ptr::addr_of!(_binary_hello_ko_end) as *const u8;
        let size = end as usize - start as usize;
        if size == 0 {
            return false;
        }

        if ksym_lookup(b"serial_puts_line") == 0 {
            return false;
        }
        /* M29：`load` 的第三个参数是模块参数串（insmod 的 "name=value"），
         * 自测不传参数——此前少传一个实参，整个 crate 编译不过。 */
        if load(start, size, &[]) != 0 {
            return false;
        }

        /* M9.13：启动链常驻 guardian/accel/wrc 三个子系统模块，
         * 不能再用 wenkernel_module_count()==1 断言，改为按名验证。 */
        let mut ok = wenkernel_module_refcount(b"hello\0".as_ptr()) >= 0;
        ok = ok && wenkernel_module_refcount(b"hello\0".as_ptr()) == 1;
        wenkernel_module_get(b"hello\0".as_ptr());
        ok = ok && wenkernel_module_refcount(b"hello\0".as_ptr()) == 2;
        wenkernel_module_put(b"hello\0".as_ptr());
        ok = ok && wenkernel_module_refcount(b"hello\0".as_ptr()) == 1;

        /* 名字表遍历验证（index 0 已不保证是 hello，M9.13 前移加载后
         * 启动链常驻 guardian/accel/wrc）。 */
        let mut name_ok = false;
        for i in 0..wenkernel_module_count() {
            let p = wenkernel_module_name(i);
            if !p.is_null() {
                let bytes = core::slice::from_raw_parts(p, 6);
                if str_at(bytes, 0) == &b"hello"[..] {
                    name_ok = true;
                }
            }
        }
        ok = ok && name_ok;

        ok = ok && wenkernel_module_unload(b"hello\0".as_ptr()) == 0;
        ok = ok && wenkernel_module_refcount(b"hello\0".as_ptr()) == -1;
        ok
    }
}

/// M29 自测：加载嵌入的 Linux ABI 模块 wenko_hello.ko（init/printk/
/// kmalloc/__this_module/cleanup），校验引用计数与卸载。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_linux_module_selftest() -> bool {
    unsafe {
        let start = core::ptr::addr_of!(_binary_linux_hello_ko_start) as *const u8;
        let end = core::ptr::addr_of!(_binary_linux_hello_ko_end) as *const u8;
        let size = end as usize - start as usize;
        if size == 0 {
            return false;
        }
        if ksym_lookup(b"printk") == 0 {
            return false;
        }
        if load(start, size, &[]) != 0 {
            return false;
        }
        let name = b"wenko_hello\0";
        let mut ok = wenkernel_module_refcount(name.as_ptr()) == 1;
        ok = ok && wenkernel_module_unload(name.as_ptr()) == 0;
        ok = ok && wenkernel_module_refcount(name.as_ptr()) == -1;
        ok
    }
}
