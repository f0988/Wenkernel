// SPDX-License-Identifier: GPL-3.0-or-later
//! VFS 后端 C ABI 类型（与 `kernel/fs/vfs.h` 布局一致，供各 Rust 后端共享）。

use core::ffi::c_void;

/// 节点类型（与 `kernel/fs/vfs.h` 的 `WENKERNEL_NODE_*` 一致）。
pub const NODE_FILE: u32 = 1;
pub const NODE_DIR: u32 = 2;
pub const NODE_CHARDEV: u32 = 3;
pub const NODE_BLOCKDEV: u32 = 4;
pub const NODE_SYMLINK: u32 = 5;
pub const NODE_SOCKET: u32 = 6;
pub const NODE_FIFO: u32 = 7;

/// 节点属性（`struct wenkernel_vfs_attr`，96 字节）。
/// M10.4 起尾部追加 uid/gid/rdev 与 atime/mtime/ctime；偏移与 C++ 侧严格一致。
#[repr(C)]
pub struct Attr {
    pub ino: u64,
    pub typ: u32,
    pub mode: u32,
    pub size: u64,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub atime_sec: i64,
    pub atime_nsec: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u64,
    pub ctime_sec: i64,
    pub ctime_nsec: u64,
}

/// setattr 有效位（`WENKERNEL_ATTR_*`）。ctime 不可显式设置，后端自动刷新。
pub const ATTR_MODE: u32 = 0x01;
pub const ATTR_UID: u32 = 0x02;
pub const ATTR_GID: u32 = 0x04;
pub const ATTR_SIZE: u32 = 0x08;
pub const ATTR_ATIME: u32 = 0x10;
pub const ATTR_MTIME: u32 = 0x20;
pub const ATTR_RDEV: u32 = 0x40;

/// setattr 请求（`struct wenkernel_vfs_setattr`，64 字节）。只有 valid 置位的字段有效。
#[repr(C)]
pub struct Setattr {
    pub valid: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime_sec: i64,
    pub atime_nsec: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u64,
    pub rdev: u64,
}

pub type LookupFn = unsafe extern "C" fn(*mut Superblock, u64, *const u8, *mut u64, *mut u32) -> i32;
pub type GetattrFn = unsafe extern "C" fn(*mut Superblock, u64, *mut Attr) -> i32;
pub type ReadFn = unsafe extern "C" fn(*mut Superblock, u64, *mut u8, u64, u64) -> i64;
pub type WriteFn = unsafe extern "C" fn(*mut Superblock, u64, *const u8, u64, u64) -> i64;
pub type ReaddirFn =
    unsafe extern "C" fn(*mut Superblock, u64, u64, *mut u8, *mut u64, *mut u32) -> i32;
pub type CreateFn = unsafe extern "C" fn(*mut Superblock, u64, *const u8, u32, *mut u64) -> i32;
/// M10.2：删除目录项（unlink/rmdir 共用）。只负责把名字从父目录摘掉，
/// 类型校验与非空校验由 C++ VFS 层统一完成。
pub type UnlinkFn = unsafe extern "C" fn(*mut Superblock, u64, *const u8) -> i32;
/// M10.3：硬链接。把已存在的 `src_ino` 以 `name` 挂进 `dir_ino`。同名冲突返回
/// -EEXIST、源是目录返回 -EPERM、名字过长返回 -ENAMETOOLONG；nlink 维护由后端负责。
/// Option 包装保证未实现的 C/C++ 侧读到 NULL。
pub type LinkFn =
    Option<unsafe extern "C" fn(*mut Superblock, u64, *const u8, u64) -> i32>;
/// M10.3：同一超级块内改名/移动（rename 系共用）。目标名已存在时在同一把锁下
/// 原子替换；`flags & 1`（RENAME_NOREPLACE）时目标存在必须返回 -17（EEXIST）。
/// 跨超级块的组合已由 C++ VFS 层拦掉（-EXDEV），后端不必判。
pub type RenameFn =
    unsafe extern "C" fn(*mut Superblock, u64, *const u8, u64, *const u8, u32) -> i32;
/// M10.4：修改节点属性（chmod/chown/truncate/utimens 共用）。只处理 `valid`
/// 置位的字段，成功时负责把 ctime 刷成当前时间；符号链接改 MODE 返回
/// -EOPNOTSUPP。只读文件系统置 NULL，C++ VFS 层统一返回 -EROFS。
pub type SetattrFn =
    Option<unsafe extern "C" fn(*mut Superblock, u64, *const Setattr) -> i32>;
/// M13：读扩展属性。`value == NULL` 或 `size` 不足时只返回所需字节数（不写）。
/// 属性不存在返回 -61（ENODATA）。
pub type GetxattrFn =
    Option<unsafe extern "C" fn(*mut Superblock, u64, *const u8, *mut u8, u64) -> i64>;
/// M13：写扩展属性。`flags` 用 XATTR_CREATE(1)/XATTR_REPLACE(2) 约束。
pub type SetxattrFn =
    Option<unsafe extern "C" fn(*mut Superblock, u64, *const u8, *const u8, u64, u32) -> i32>;
/// M13：列出全部扩展属性名，一次返回 "name\0" 串接；`out` 为 NULL 或 `size`
/// 不足时只返回所需字节数。
pub type ListxattrFn =
    Option<unsafe extern "C" fn(*mut Superblock, u64, *mut u8, u64) -> i64>;
/// M13：删除扩展属性。不存在返回 -61（ENODATA）。
pub type RemovexattrFn =
    Option<unsafe extern "C" fn(*mut Superblock, u64, *const u8) -> i32>;

/// 后端操作表（`struct wenkernel_vfs_inodeops`）。**新回调只能追加在末尾**：
/// C++ 侧按 `kernel/fs/vfs.h` 的字段顺序读取，任一侧少一个字段都会读到错位的
/// 函数指针（表现为随机跳转/崩溃）。
#[repr(C)]
pub struct InodeOps {
    pub lookup: LookupFn,
    pub getattr: GetattrFn,
    pub read: ReadFn,
    pub write: WriteFn,
    pub readdir: ReaddirFn,
    pub create: CreateFn,
    pub unlink: UnlinkFn,
    pub link: LinkFn,
    pub rename: RenameFn,
    pub setattr: SetattrFn,
    pub getxattr: GetxattrFn,
    pub setxattr: SetxattrFn,
    pub listxattr: ListxattrFn,
    pub removexattr: RemovexattrFn,
}

/// 超级块（`struct wenkernel_vfs_superblock`）。
#[repr(C)]
pub struct Superblock {
    pub magic: u64,
    pub fs_data: *mut c_void,
    pub ops: *const InodeOps,
    pub root_ino: u64,
}
