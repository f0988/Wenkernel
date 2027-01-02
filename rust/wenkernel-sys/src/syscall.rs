// SPDX-License-Identifier: GPL-3.0-or-later
// 系统调用分发（双 ABI）：Linux 号段 + 原生号段。


/*

                                } +
                                J  |
                           .   "!d:_?lI /1{{(jxnuvn)i.
                      nW8z~<//_i.-  !xvfr             lxi
                 ~#Q;.^:^.. 'qX.)f`:[. C.            .~}t
              ?U|:           ^)0/->.}|CCj)||tz0fj]lIll1U
             n+??I       ^/0X(}C+}c!;IfI  <mkr!l!i-1}[n
              0|>ll!}0mxvo&kYl    };-l   <000dW$ML1
               ~C/-]+ii<-(YmwJQh*ob-+Luf|/fuCpM@$WC<
                  `:`<jO8$&Y[l     ~<              )k$8x
                   "$$X^                                ]%$j
                'bh-                                        >hk;
              -dj.                                              fvl
            {$+                                                    tJ`
          -&+.                                       M$>               n*U:
         Qv"                                         O$$a|                 !xw,
       ,*}                                           O$$$hfQdc?!!:        ^<dm
      ]#~.                                          `$$$$$WvwB$$$Y    :IllY$U
     ;Bl.                                           k$$$$$$$$$$$<       ,M`
     Bl'                                          I$$$$$$$$$$$$U          U`
    zj'                                           |Qmp#$$$$$$$$}            Xj
   cu                                                    I?Z$$$v                 ^X
"zO-                       ,                 ?               |$h                "_dl
};'                        |                 _-           l                  ,;I>W-
""^^``l.                  }<                 , I'          ^               .'`>Z$
"""^:]:'           !     ?  ?                `   i.                        [UJt
`""`!j'            !    {l  ^<               `    '1I       >              l)
''''>t'..         ':  l<     {{              i   "   {)'     I              tv
mwJqM)'`^         _^ ]    .'   _i            { ;        ?-"  ~           "  `fc
   ;h?`':         1)   <Yh&%8Z-  ?"          ^`            ~[/}              >L]
   .d~"^l         :  %$$d{:^`<{I   }+         1              nhl          I. ^_$
   ,w,,^>         +u$&>(kpbb#Wp"      I[-I     il  -q*%*m]   )*n           +I`;{$
   /u^,"~         /$h j*bkwLo8B*>               }b%B$$Woqr   +bL:          `_",ldr
  (0l,:"+'        j$` C$%d   w&&k              &$b(^     :    dh|           _~:,>$`
  dt":,"ii        ?   _#&kw(Lb*&O                             p$r           <?",,Mn
 #vI:;:,:]'       :    >pX1[][|r                             /UaQ           ~},":$]
zW[:III:"1]        /      <?+'              ~}              |_ Iq   Upc     (X"lkY
$B@$$$$$@nj<        -               ^(-I`..':>"            ?$[ .w_)1  l     mp[@.
Q/I     `#aq-        ]               ;.     ':           c&Z$<  kCc  ]_    |aU
         X$Cprl       !!               `"""'         <O$$$$>  nn*%u|O[    >u
n1_      Jq   0v>       ,h$c:                  ]O$$$$$L!_Cl l}%t    ZBUli)C
cct_I    O)     0$*fi".  ^i|*$$$$$$$$$$$$$$$$$$$$$$$$$$pOM>   +Ji   {wzt*I
^>,|-<".Mi        Z$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$Mj.O0xq[   .t: _wbf  |Y
 { ,r?![@[          '$$%$#r(Q$$$$$$$$$$$$$$$$$$$$QI    pL_f18poaaWhxn`     0_
 ~  u>{!<_]]f$m      M$%@$$$$$$$$$$$$$$$$$oY-;`       {8*-+[}~<__;'         /U
 |  Yi)i!!!!!!f@x     v$$@$$$$$$$$$$n        Il,.  Iv8L/kj;;Ii>,     iJOL?   [/
:z 1p+1>!ii!!!!/h]     }j#$$$$$$$$u{!      `li~](ZBw"   Jklll!!`     /}  1d>lui
@Y8*1nl!!!i!i!lkk"  _q%}            )p$$$$$$$$#m        ]a}<h$q_      ]n   U
oZt(n<!llli]Jk$0]fLI m}                n>f<  z:)         zU>kldX:    IQ~  :w

*/

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::native;

unsafe extern "C" {
    fn serial_write(data: *const u8, len: usize);
    /// Assembly copy routines return 0 on success and 1 after a recoverable user-page fault.
    fn wenkernel_copy_from_user_asm(dst: *mut u8, src: *const u8, len: usize) -> u64;
    fn wenkernel_copy_to_user_asm(dst: *mut u8, src: *const u8, len: usize) -> u64;
    fn wenkernel_current_pid() -> u64;
    fn wenkernel_uptime_ticks() -> u64;
    fn wenkernel_timer_frequency() -> u64;
    fn wenkernel_rtc_boot_epoch() -> i64;
    /// M10.26：ITIMER_REAL 设置/读取（kernel/sched/task.cpp 实现）。
    /// value=0 的 deadline 表示取消；which 非 0 返回 -22。
    fn wenkernel_itimer_set(which: i64, deadline: u64, interval: u64) -> i64;
    fn wenkernel_itimer_get(which: i64, deadline: *mut u64, interval: *mut u64) -> i64;

    fn wenkernel_vfs_open(path: *const u8, flags: u64, mode: u64) -> i64;
    fn wenkernel_vfs_read(fd: i64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vfs_write(fd: i64, buf: *const u8, len: u64) -> i64;
    fn wenkernel_vfs_close(fd: i64) -> i64;
    fn wenkernel_vfs_lseek(fd: i64, off: i64, whence: i64) -> i64;
    fn wenkernel_vfs_file_getoff(fd: i64) -> u64;
    fn wenkernel_vfs_file_setoff(fd: i64, off: u64);
    fn wenkernel_vfs_fstat(fd: i64, out: *mut VfsAttr) -> i32;
    fn wenkernel_vfs_stat(path: *const u8, out: *mut VfsAttr) -> i32;
    /// M36：statfs(2) 的真实超级块 magic（proc/sysfs/cgroup2/tmpfs/ext2…）。
    fn wenkernel_vfs_fs_magic(path: *const u8, out: *mut u64) -> i32;
    fn wenkernel_vfs_fd_fs_magic(fd: i64, out: *mut u64) -> i32;
    fn wenkernel_vfs_path_mnt_id(path: *const u8, out: *mut u64) -> i32;
    fn wenkernel_vfs_fd_mnt_id(fd: i64, out: *mut u64) -> i32;
    /// M10.21：按 mode（R_OK=4/W_OK=2/X_OK=1/F_OK=0）做真实权限检查。
    fn wenkernel_vfs_access(path: *const u8, mode: i32) -> i32;
    fn wenkernel_vfs_access_nofollow(path: *const u8, mode: i32) -> i32;
    fn wenkernel_vfs_getdents(
        fd: i64,
        index: u64,
        name_out: *mut u8,
        out_ino: *mut u64,
        out_type: *mut u32,
    ) -> i64;

    /// M10.2：符号链接桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_lstat(path: *const u8, out: *mut VfsAttr) -> i32;
    fn wenkernel_vfs_readlink(path: *const u8, buf: *mut u8, bufsz: u64) -> i64;
    fn wenkernel_vfs_symlink(target: *const u8, linkpath: *const u8) -> i32;

    /// M10.2：目录项创建/删除桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    /// 旧 `wenkernel_vfs_mkdir`（不带 mode）只剩 devfs/procfs 内部建目录使用，
    /// 各自文件里有独立 extern 声明，这里不再重复。
    /// M10.13：带 mode 的 mkdir（normalize + 显式 EEXIST + 创建 + setattr 落
    /// 权限位）。mode 由调用方先应用 umask。
    fn wenkernel_vfs_mkdir_mode(path: *const u8, mode: u32) -> i32;
    fn wenkernel_vfs_unlink(path: *const u8) -> i32;
    fn wenkernel_vfs_rmdir(path: *const u8) -> i32;
    fn wenkernel_vfs_rename(oldpath: *const u8, newpath: *const u8, flags: u32) -> i32;

    /// M10.3：硬链接桥（C++ 实现，见 kernel/fs/vfs.cpp）。follow_last 为
    /// 1 时末段符号链接跟随（link(2) 语义），0 不跟随（linkat 默认）。
    fn wenkernel_vfs_linkat(oldpath: *const u8, newpath: *const u8, follow_last: u64) -> i32;

    /// M10.3：当前工作目录桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_chdir(path: *const u8) -> i32;
    fn wenkernel_vfs_getcwd(buf: *mut u8, bufsz: u64) -> i64;
    fn wenkernel_vfs_fchdir(fd: u32) -> i32;
    fn wenkernel_vfs_fd_path(fd: u32, buf: *mut u8, bufsz: u64) -> i64;
    fn wenkernel_vfs_fd_link(fd: i64, buf: *mut u8, bufsz: u64) -> i64;
    /// M28：chroot/pivot_root 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_chroot(path: *const u8) -> i32;
    fn wenkernel_vfs_pivot_root(new_root: *const u8, put_old: *const u8) -> i32;

    /// M10.4：元数据修改桥（C++ 实现，见 kernel/fs/vfs.cpp）。req 指向
    /// `fsabi::Setattr`，valid 位掩码说明本次改哪些字段；follow_last 为 1
    /// 时末段符号链接跟随（chmod/chown/utimes(2) 语义），0 不跟随
    /// （lchmod/lchown 与 utimensat(AT_SYMLINK_NOFOLLOW)）。
    fn wenkernel_vfs_setattr(
        path: *const u8,
        req: *const crate::fsabi::Setattr,
        follow_last: u64,
    ) -> i32;
    fn wenkernel_vfs_fsetattr(fd: i64, req: *const crate::fsabi::Setattr) -> i32;

    /// M10.4：物理内存容量（C++ 实现，见 kernel/mm/pmm.cpp）。
    fn wenkernel_pmm_total_bytes() -> u64;
    fn wenkernel_pmm_free_bytes() -> u64;

    /// M11.8：swap 桥（C++ 实现，见 kernel/mm/swap.cpp）。dev_name 为
    /// "/dev/<name>" 或裸块设备名；返回 0 或负 errno。
    fn wenkernel_swap_on(dev_name: *const u8) -> i32;
    fn wenkernel_swap_off(dev_name: *const u8) -> i32;
    fn wenkernel_swap_active() -> i32;

    /// M10.11：mount(2)/umount2(2) 桥。procfs 实例由 Rust 侧构造，
    /// ext2 由块设备号直接挂（rust/wenkernel-sys/src/ext2.rs）。
    fn wenkernel_vfs_umount(path: *const u8) -> i32;
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut core::ffi::c_void) -> i32;
    /// M30：惰性卸载（MNT_DETACH）。仍有打开文件/子挂载时把挂载从命名空间里
    /// 摘掉，等最后一个引用消失后由 VFS 的 gc 释放。
    fn wenkernel_vfs_umount_lazy(path: *const u8) -> i32;
    /// M30：mount --bind。src 可以是普通文件（--bind /etc/resolv.conf），
    /// 也可以本身就是挂载点（拷贝该挂载）。recursive 对应 MS_REC。
    fn wenkernel_vfs_bind_mount(src: *const u8, dst: *const u8, recursive: i32) -> i32;
    /// M30：mount --move（MS_MOVE）。
    fn wenkernel_vfs_move_mount_path(src: *const u8, dst: *const u8) -> i32;
    /// M30：传播属性（MS_PRIVATE=0 / MS_SHARED=1 / MS_SLAVE=2 / MS_UNBINDABLE=3）。
    fn wenkernel_vfs_set_propagation(path: *const u8, prop: u32, recursive: i32) -> i32;
    fn wenkernel_procfs_make_sb() -> *mut core::ffi::c_void;
    /// M11.5：sysfs 实例（rust/wenkernel-sys/src/sysfs.rs），支持 `mount -t sysfs`。
    fn wenkernel_sysfs_make_sb() -> *mut core::ffi::c_void;
    /// M22：新建独立 tmpfs 实例（rust/wenkernel-sys/src/tmpfs.rs）。`mode` 是
    /// 根目录权限，返回的 superblock 交给 `wenkernel_vfs_mount`。
    fn wenkernel_tmpfs_make_sb(mode: u32) -> *mut core::ffi::c_void;
    /// M36：devfs 超级块工厂（`mount -t devtmpfs` 用）。
    fn wenkernel_devfs_make_sb() -> *mut core::ffi::c_void;
    /// M11.14：带读写开关的挂载入口（`rw` 非 0 时装载/重放日志并开放写路径）。
    fn wenkernel_ext2_mount_at_rw(blk: u32, path: *const u8, rw: u32) -> i32;
    /// M14.2：vfat/FAT12/16/32 卷挂载（rust/wenkernel-sys/src/fat.rs）。
    fn wenkernel_fat_mount_at(blk: u32, path: *const u8, rw: u32) -> i32;
    /// M20.1：只读块设备后端挂载入口（契约见 docs/storage_backends.md）。
    /// 一律只读：内核没有这些文件系统的写路径，传 MS_RDONLY 与否都拒写。
    fn wenkernel_squashfs_mount_at(blk: u32, path: *const u8) -> i32;
    fn wenkernel_erofs_mount_at(blk: u32, path: *const u8) -> i32;
    fn wenkernel_xfs_mount_at(blk: u32, path: *const u8) -> i32;
    fn wenkernel_btrfs_mount_at(blk: u32, path: *const u8) -> i32;
    fn wenkernel_f2fs_mount_at(blk: u32, path: *const u8) -> i32;
    /* M20.2：9P2000.L over virtio-9p（tag 是设备 config 里的挂载标签）。 */
    fn wenkernel_ninep_mount_at(tag: *const u8, path: *const u8) -> i32;
    /* M20.7：NFSv3 over UDP（RPC/XDR 在 rust/wenkernel-sys/src/nfs.rs）。
     * release 在 umount 后调用，补发 UNSTABLE 写过的 COMMIT3。 */
    fn wenkernel_nfs_mount_at(server: *const u8, export: *const u8, path: *const u8) -> i32;
    fn wenkernel_nfs_release() -> i32;
    /* M20.7：SMB2 客户端（MS-SMB2 + 裸 NTLMSSP，实现在 cifs.rs）。 */
    fn wenkernel_cifs_mount_at(
        host: *const u8,
        share: *const u8,
        user: *const u8,
        pass: *const u8,
        path: *const u8,
    ) -> i32;
    fn wenkernel_cifs_release() -> i32;
    /* M20：每个网络/宿主后端只有一个会话槽，所以 umount 后必须**确认被卸载的
     * 就是这个后端的挂载点**再拆会话（否则卸载一个无关的 tmpfs 也会把仍在用的
     * NFS/CIFS 会话拆掉；cifs 的 release 还会释放 sb，误调会 use-after-free）。
     * 三个 `*_mount_path` 返回路径长度（>0 已挂载、-1 未挂载）。 */
    fn wenkernel_nfs_mount_path(out: *mut u8, cap: i32) -> i32;
    fn wenkernel_cifs_mount_path(out: *mut u8, cap: i32) -> i32;
    fn wenkernel_ninep_mount_path(out: *mut u8, cap: i32) -> i32;
    fn wenkernel_ninep_release() -> i32;
    /* M20.8：Ceph RBD —— 产出一台块设备（/dev/rbd0），不是文件系统。
     * 注册钩子由 C++ 侧 wenkernel_blk_install_rbd_hook() 在启动时装好。 */
    fn wenkernel_rbd_attach(
        mon: *const u8,
        pool: *const u8,
        image: *const u8,
        out_err: *mut i32,
    ) -> i32;
    /// M20.1：新 mount API（fsopen/fsconfig/fsmount）用的超级块构造入口。
    fn wenkernel_squashfs_build_sb(
        blk: u32,
        rw: u32,
        out_err: *mut i32,
    ) -> *mut core::ffi::c_void;
    fn wenkernel_erofs_build_sb(
        blk: u32,
        rw: u32,
        out_err: *mut i32,
    ) -> *mut core::ffi::c_void;
    fn wenkernel_xfs_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut core::ffi::c_void;
    fn wenkernel_btrfs_build_sb(blk: u32, rw: u32, out_err: *mut i32)
        -> *mut core::ffi::c_void;
    fn wenkernel_f2fs_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut core::ffi::c_void;
    /// M20.1：overlayfs（kernel/fs/overlay.cpp）——lowerdir/upperdir/workdir 三个
    /// 目录路径，work 可为空串（本内核不落 workdir，仅做一致性占位）。
    fn wenkernel_overlay_mount(
        lower: *const u8,
        upper: *const u8,
        work: *const u8,
        target: *const u8,
    ) -> i32;
    /// M14.3：loop 设备（kernel/blk/loop.cpp），把普通文件挂成块设备。
    fn wenkernel_loop_attach(path: *const u8, out_index: *mut u32) -> i32;
    /// M11.13：mount(2) 的 /dev/fuse 分支（rust/wenkernel-sys/src/fuse.rs）。
    fn wenkernel_fuse_mount_dev_fd(fd: i32, path: *const u8, rootmode: u32) -> i32;
    /// M10.12：mknod 桥与 epoll 实例 fd 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_mknod(path: *const u8, mode: u32, rdev: u64) -> i32;
    /// M36：在内核 tmpfs 中建匿名文件并分配 fd（memfd_create 用）。
    fn wenkernel_vfs_memfd_alloc(out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_epollfd_create() -> i32;
    /// eventfd(2)/eventfd2(2) 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_eventfd(initval: u32, flags: u32, out_fd: *mut i32) -> i32;
    /// M18：userfaultfd(2) 与 UFFDIO_* ioctl 桥（C++ 实现，见 kernel/fs/vfs.cpp
    /// 与 kernel/mm/userfaultfd.cpp）。ioctl 命令字 type 为 0xAA。
    fn wenkernel_vfs_userfaultfd(flags: u32, out_fd: *mut i32) -> i32;
    fn wenkernel_uffd_ioctl(fd: i32, req: u32, arg: u64) -> i64;
    /// M15：timerfd(2) 三件套 + signalfd(2) 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    /// timerfd 的时间值是纳秒（Rust 侧折算 itimerspec）；settime 的
    /// out_* 可为 NULL（old_value 未请求）。
    fn wenkernel_vfs_timerfd_create(clockid: i32, flags: i32, out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_timerfd_settime(
        fd: i64,
        flags: i32,
        value_ns: u64,
        interval_ns: u64,
        out_value_ns: *mut u64,
        out_interval_ns: *mut u64,
    ) -> i32;
    fn wenkernel_vfs_timerfd_gettime(
        fd: i64,
        value_ns: *mut u64,
        interval_ns: *mut u64,
    ) -> i32;
    fn wenkernel_vfs_signalfd_create(mask: u64, flags: i32, out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_signalfd_set_mask(fd: i64, mask: u64) -> i32;
    /// M15 第二批：inotify 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_inotify_create(flags: i32, out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_inotify_add_watch(
        fd: i64,
        path: *const u8,
        mask: u32,
        out_wd: *mut i32,
    ) -> i32;
    fn wenkernel_vfs_inotify_rm_watch(fd: i64, wd: i32) -> i32;
    /// M15 第十二批：fanotify 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_fanotify_create(flags: u32, event_f_flags: i32, out_fd: *mut i32) -> i32;
    /// M15 第十四批：新 mount API 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_fsopen(fstype: *const u8, flags: u32, out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_fsconfig(
        fd: i64,
        cmd: i32,
        key: *const u8,
        value: *const u8,
    ) -> i32;
    fn wenkernel_vfs_fsctx_get(fd: i64, what: i32, out: *mut u8, cap: i32) -> i32;
    fn wenkernel_vfs_fsmount(
        ctx_fd: i64,
        sb: *mut core::ffi::c_void,
        attr_set: u32,
        out_fd: *mut i32,
    ) -> i32;
    fn wenkernel_vfs_move_mount(mfd: i64, target: *const u8) -> i32;
    fn wenkernel_vfs_open_tree_fd(path: *const u8, clone: i32, out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_mount_setattr(
        mfd: i64,
        attr_set: u32,
        attr_clr: u32,
        propagation: u32,
        recursive: i32,
    ) -> i32;
    /// M15 第十四批：ext2/fat 的「只造 sb 不挂载」桥。
    fn wenkernel_ext2_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut core::ffi::c_void;
    fn wenkernel_fat_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut core::ffi::c_void;
    /// M15 第十五批：io_uring 桥（ring 页与 SQ/CQE 记账在 kernel/fs/iouring.cpp）。
    fn wenkernel_vfs_iouring_create(
        entries: u32,
        params: *mut u8,
        out_fd: *mut i32,
    ) -> i32;
    fn wenkernel_vfs_iouring_enter(
        fd: i64,
        to_submit: u32,
        min_complete: u32,
        flags: u32,
    ) -> i32;
    fn wenkernel_vfs_iouring_register(
        fd: i64,
        opcode: u32,
        arg: *const u8,
        nr: u32,
    ) -> i32;
    /// M15 第十七批：Linux AIO 桥（C++ 实现，见 kernel/fs/aio.cpp）。
    /// 句柄是 aio.cpp 槽表里的不透明值，不是 fd；返回 0/-E* 或条数。
    fn wenkernel_aio_setup(nr_events: u32, out_ctx: *mut u64) -> i32;
    fn wenkernel_aio_destroy(ctx: u64) -> i32;
    fn wenkernel_aio_submit(ctx: u64, nr: u32, iocbs: *const u8) -> i32;
    fn wenkernel_aio_getevents(ctx: u64, nr: u32, out: *mut u8) -> i32;
    fn wenkernel_aio_cancel(ctx: u64, iocb_ptr: u64, out: *mut u8) -> i32;
    /// M15 第十三批：file handle 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_name_to_handle_at(
        path: *const u8,
        out: *mut u8,
        handle_bytes: *mut i32,
        mount_id: *mut i32,
    ) -> i32;
    fn wenkernel_vfs_open_by_handle_at(
        handle: *const u8,
        handle_len: i32,
        flags: i32,
        out_fd: *mut i32,
    ) -> i32;
    fn wenkernel_vfs_fanotify_mark(
        fd: i64,
        flags: u32,
        mask: u64,
        path: *const u8,
        out_wd: *mut i32,
    ) -> i32;
    /// M15 第四批：pidfd 桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_pidfd_open(pid: i64, flags: i32, out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_pidfd_pid(fd: i64, out_pid: *mut i64) -> i64;
    fn wenkernel_vfs_pidfd_getfd(pidfd: i64, target_fd: i64) -> i64;
    /// M15 第五批：内核日志环形缓冲（C++ 实现，见 kernel/lib/klog.cpp）。
    fn wenkernel_klog_ring_read(out: *mut u8, cap: u64, clear: i32) -> u64;
    fn wenkernel_klog_ring_count() -> u64;
    fn wenkernel_klog_ring_capacity() -> u64;
    /* M15 第九批：密钥环桥（type/desc 为内核指针，payload 已由本层拷贝）。 */
    fn wenkernel_key_add(type_: *const u8, desc: *const u8, payload: *const u8,
                     plen: u64, ringid: i64) -> i64;
    fn wenkernel_key_request(type_: *const u8, desc: *const u8, dest_ring: i64) -> i64;
    fn wenkernel_keyctl_get_keyring_id(id: i64, create: i64) -> i64;
    fn wenkernel_keyctl_join_session(name: *const u8) -> i64;
    fn wenkernel_keyctl_update(key: i64, payload: *const u8, plen: u64) -> i64;
    fn wenkernel_keyctl_revoke(key: i64) -> i64;
    fn wenkernel_keyctl_chown(key: i64, uid: i64, gid: i64) -> i64;
    fn wenkernel_keyctl_setperm(key: i64, perm: i64) -> i64;
    fn wenkernel_keyctl_describe(key: i64, out: *mut u8, cap: u64) -> i64;
    fn wenkernel_keyctl_clear(ring: i64) -> i64;
    fn wenkernel_keyctl_link(key: i64, ring: i64) -> i64;
    fn wenkernel_keyctl_unlink(key: i64, ring: i64) -> i64;
    fn wenkernel_keyctl_search(ring: i64, type_: *const u8, desc: *const u8) -> i64;
    fn wenkernel_keyctl_read(key: i64, out: *mut u8, cap: u64) -> i64;
    fn wenkernel_keyctl_invalidate(key: i64) -> i64;
    fn wenkernel_keyctl_get_persistent(uid: i64) -> i64;
    /* M15 batch 10：ptrace（kernel/sched/task.cpp 的停止/恢复桥、
     * kernel/sched/signal.cpp 的寄存器快照桥、arch/x86_64/mm/uspace.cpp
     * 的跨地址空间读写）。 */
    fn wenkernel_ptrace_traceme() -> i64;
    fn wenkernel_ptrace_attach(pid: i64, seize: i64) -> i64;
    fn wenkernel_ptrace_detach(pid: i64, sig: i64) -> i64;
    fn wenkernel_ptrace_resume(pid: i64, sig: i64) -> i64;
    fn wenkernel_ptrace_kill(pid: i64) -> i64;

    fn wenkernel_ptrace_get_regs(pid: i64, out: *mut u64, cap: u64) -> i64;
    fn wenkernel_ptrace_set_regs(pid: i64, regs: *const u64, cap: u64) -> i64;
    fn wenkernel_uspace_peek(pid: i64, addr: u64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_uspace_poke(pid: i64, addr: u64, buf: *const u8, len: u64) -> i64;
    /* M15 batch 16：move_pages 的单页定位（1=已映射、0=未映射、<0=错误）与
     * process_madvise 的跨 mm 建议（arch/x86_64/mm/uspace.cpp）。 */
    fn wenkernel_uspace_page_node(pid: i64, addr: u64, out_node: *mut i64) -> i64;
    fn wenkernel_uspace_madvise_in(pid: i64, addr: u64, len: u64, advice: i32) -> i64;
    /* M15 batch 11：kcmp（kernel/sched/task.cpp）。返回 0=同一对象、1=不同、
     * 负 errno。 */
    fn wenkernel_kcmp(pid1: i64, pid2: i64, type_: i64, idx1: u64, idx2: u64) -> i64;
    /// M15 第六批：POSIX per-process 定时器（kernel/time/postimer.cpp）。
    fn wenkernel_ptimer_create(
        clockid: i64,
        notify: i64,
        signo: i64,
        out_id: *mut i64,
    ) -> i64;
    fn wenkernel_ptimer_settime(
        id: i64,
        flags: i64,
        value_ns: u64,
        interval_ns: u64,
        out_value_ns: *mut u64,
        out_interval_ns: *mut u64,
    ) -> i64;
    fn wenkernel_ptimer_gettime(
        id: i64,
        value_ns: *mut u64,
        interval_ns: *mut u64,
    ) -> i64;
    fn wenkernel_ptimer_getoverrun(id: i64, out_overrun: *mut i64) -> i64;
    fn wenkernel_ptimer_delete(id: i64) -> i64;
    /// M19: acct(2) — NULL path disables accounting.
    fn wenkernel_acct_enable(path: *const u8) -> i64;
    /// M15 第六批：POSIX 消息队列（kernel/ipc/mqueue.cpp + vfs.cpp 的 fd 包装）。
    fn wenkernel_vfs_mqueue_open(
        name: *const u8,
        oflag: i64,
        attr: *const u8,
        attr_len: i64,
        out_fd: *mut i32,
    ) -> i32;
    fn wenkernel_vfs_mqueue_unlink(name: *const u8) -> i32;
    fn wenkernel_vfs_mqueue_send(fd: i64, data: *const u8, len: u64, prio: u64) -> i64;
    fn wenkernel_vfs_mqueue_receive(
        fd: i64,
        out: *mut u8,
        cap: u64,
        out_len: *mut u64,
        out_prio: *mut u64,
    ) -> i64;
    fn wenkernel_vfs_mqueue_getattr(fd: i64, out: *mut u8, out_len: i64) -> i32;
    fn wenkernel_vfs_mqueue_setattr(fd: i64, attr: *const u8, attr_len: i64) -> i32;
    fn wenkernel_vfs_mqueue_notify(fd: i64, notify: i64, signo: i64) -> i32;
    fn wenkernel_vfs_fd_kind(fd: i64) -> i64;
    /// M10.12：进程凭证桥（C++ 实现，见 kernel/sched/task.cpp）。
    fn wenkernel_task_get_uid() -> u32;
    fn wenkernel_task_get_gid() -> u32;
    fn wenkernel_task_get_euid() -> u32;
    fn wenkernel_task_get_egid() -> u32;
    fn wenkernel_task_get_suid() -> u32;
    fn wenkernel_task_get_sgid() -> u32;
    /// M28：内核 id -> 调用者 USER 命名空间 id（kind: 0=uid, 1=gid）。
    fn wenkernel_ns_id_to_outside(kind: i32, id: u32) -> u32;
    fn wenkernel_ns_id_to_inside(kind: i32, id: u32) -> u32;
    fn wenkernel_task_set_ids(uid: u32, gid: u32, euid: u32, egid: u32) -> i32;
    fn wenkernel_task_set_ids_ex(uid: u32, gid: u32, euid: u32, egid: u32, suid: u32, sgid: u32) -> i32;

    /// M13：安全子系统桥（C++ 实现，见 kernel/security/*.cpp）。
    /// 能力集 which：0=effective,1=permitted,2=inheritable,3=bounding,4=ambient。
    fn wenkernel_sec_cap_get(which: i32, out: *mut u64) -> i32;
    fn wenkernel_sec_capset(effective: u64, permitted: u64, inheritable: u64) -> i32;
    fn wenkernel_sec_capbset(op: i32, cap: u64) -> i32;
    fn wenkernel_sec_cap_ambient(subcmd: i32, cap: u64) -> i32;
    fn wenkernel_sec_get_no_new_privs() -> i32;
    fn wenkernel_sec_set_no_new_privs(value: i32) -> i32;
    fn wenkernel_sec_set_fsuid(uid: u32) -> u32;
    fn wenkernel_sec_set_fsgid(gid: u32) -> u32;
    fn wenkernel_sec_umask(mask: u32) -> u32;
    fn wenkernel_sec_get_umask() -> u32;
    /// 按 pid 取 fsuid/fsgid/五组能力集/no_new_privs/umask（/proc 与 capget 用）。
    fn wenkernel_sec_proc_task_creds(
        pid: u32,
        fsuid: *mut u32,
        fsgid: *mut u32,
        caps: *mut u64,
        no_new_privs: *mut i32,
        umask_out: *mut u32,
    ) -> i32;
    /// 把安全模块的内核句柄包装成 fd，以及反查（VFS 实现）。
    fn wenkernel_vfs_sec_fd_create(
        obj: *mut core::ffi::c_void,
        is_landlock: i32,
        obj_type: i32,
    ) -> i32;
    fn wenkernel_vfs_sec_fd_obj(fd: i64, is_landlock: i32) -> *mut core::ffi::c_void;
    /// seccomp：insns 为内核缓冲里的 `struct sock_filter` 数组。
    fn wenkernel_sec_seccomp_apply(insns: *const u8, count: u32, flags: u32) -> i32;
    fn wenkernel_sec_seccomp_strict() -> i32;
    /// 返回 SecVerdict（0=ALLOW,1=ERRNO,2=KILL,3=TRAP），errno_out 在 1 时写 errno。
    fn wenkernel_sec_seccomp_check(
        nr: i64,
        ip: u64,
        args6: *const u64,
        errno_out: *mut i32,
    ) -> i32;
    fn wenkernel_sec_seccomp_mode() -> i32;
    fn wenkernel_sec_seccomp_action_avail(action: u32) -> i32;
    fn wenkernel_sec_bpf(
        cmd: i32,
        attr_kernel: *const u8,
        attr_size: u32,
        key_buf: *mut u8,
        value_buf: *mut u8,
        next_key_buf: *mut u8,
    ) -> i64;
    fn wenkernel_sec_landlock_create(
        attr: *const u8,
        size: u64,
        flags: u32,
    ) -> *mut core::ffi::c_void;
    fn wenkernel_sec_landlock_add_rule(
        rs: *mut core::ffi::c_void,
        rule_type: i32,
        attr: *const u8,
        flags: u32,
    ) -> i32;
    fn wenkernel_sec_landlock_restrict(rs: *mut core::ffi::c_void, flags: u32) -> i32;

    /// M13：扩展属性桥（C++ 实现，见 kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_getxattr(
        path: *const u8,
        name: *const u8,
        value: *mut u8,
        size: u64,
        follow_last: u64,
    ) -> i64;
    fn wenkernel_vfs_fgetxattr(fd: i64, name: *const u8, value: *mut u8, size: u64) -> i64;
    fn wenkernel_vfs_setxattr(
        path: *const u8,
        name: *const u8,
        value: *const u8,
        size: u64,
        flags: u32,
        follow_last: u64,
    ) -> i32;
    fn wenkernel_vfs_fsetxattr(
        fd: i64,
        name: *const u8,
        value: *const u8,
        size: u64,
        flags: u32,
    ) -> i32;
    fn wenkernel_vfs_listxattr(path: *const u8, out: *mut u8, size: u64, follow_last: u64) -> i64;
    fn wenkernel_vfs_flistxattr(fd: i64, out: *mut u8, size: u64) -> i64;
    fn wenkernel_vfs_removexattr(path: *const u8, name: *const u8, follow_last: u64) -> i32;
    fn wenkernel_vfs_fremovexattr(fd: i64, name: *const u8) -> i32;
    /// 块设备枚举（kernel/blk/blkdev.h C 桥），用于 `mount /dev/vda ...`
    /// 的设备名 → 槽位解析。
    fn wenkernel_blk_count() -> u32;
    fn wenkernel_blk_info(
        index: u32,
        name: *mut u8,
        name_len: u32,
        sector_count: *mut u64,
        sector_size: *mut u32,
    ) -> i32;

    /// M9.7：网络 socket 桥（C++ 实现，见 net/socket.cpp 与 kernel/fs/vfs.cpp）。
    fn wenkernel_net_socket(domain: i64, typ: i64, protocol: i64) -> i64;
    /* M10.8：AF_UNIX 路径名形态。path 是 sockaddr_un.sun_path 的原始字节
     * （首字节 0 即抽象命名空间），长度由 path_len 显式给出，不依赖 NUL。
     * out_peer_path / out_src_path / out_path 缓冲均为 108 字节。 */
    fn wenkernel_net_unix_bind(id: i64, path: *const u8, path_len: i64) -> i64;
    fn wenkernel_net_unix_connect(id: i64, path: *const u8, path_len: i64) -> i64;
    fn wenkernel_net_unix_accept(
        id: i64,
        timeout_polls: u32,
        out_peer_path: *mut u8,
        out_peer_len: *mut u32,
    ) -> i64;
    fn wenkernel_net_unix_sendto(
        id: i64,
        path: *const u8,
        path_len: i64,
        data: *const u8,
        length: u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_unix_recvfrom(
        id: i64,
        out_src_path: *mut u8,
        out_src_len: *mut u32,
        buffer: *mut u8,
        capacity: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_unix_getsockname(id: i64, out_path: *mut u8, out_len: *mut u32) -> i64;
    fn wenkernel_net_unix_getpeername(id: i64, out_path: *mut u8, out_len: *mut u32) -> i64;
    /* M28：SCM_RIGHTS / SCM_CREDENTIALS。fd 以 VFS 不透明句柄传递。 */
    fn wenkernel_net_unix_send_scm(
        id: i64,
        data: *const u8,
        length: u32,
        fds: *const *mut core::ffi::c_void,
        nfds: u32,
        has_cred: i32,
        cred_pid: u32,
        cred_uid: u32,
        cred_gid: u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_unix_sendto_scm(
        id: i64,
        path: *const u8,
        path_len: i64,
        data: *const u8,
        length: u32,
        fds: *const *mut core::ffi::c_void,
        nfds: u32,
        has_cred: i32,
        cred_pid: u32,
        cred_uid: u32,
        cred_gid: u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_unix_recv_scm(
        id: i64,
        buffer: *mut u8,
        capacity: u32,
        out_len: *mut u32,
        out_fds: *mut *mut core::ffi::c_void,
        max_fds: u32,
        out_nfds: *mut u32,
        out_has_cred: *mut i32,
        out_cred_pid: *mut u32,
        out_cred_uid: *mut u32,
        out_cred_gid: *mut u32,
        timeout_polls: u32,
        out_src_path: *mut u8,
        out_src_len: *mut u32,
    ) -> i64;
    fn wenkernel_net_unix_set_passcred(id: i64, on: i32) -> i64;
    fn wenkernel_net_unix_peercred(
        id: i64,
        pid: *mut u32,
        uid: *mut u32,
        gid: *mut u32,
    ) -> i64;
    fn wenkernel_net_unix_type(id: i64) -> i64;
    fn wenkernel_net_unix_listening(id: i64) -> i64;
    /* M28：fd 传递的文件对象句柄（C++ vfs.cpp）。 */
    fn wenkernel_vfs_fileobj_ref(fd: i64) -> *mut core::ffi::c_void;
    fn wenkernel_vfs_fileobj_install(handle: *mut core::ffi::c_void) -> i64;
    fn wenkernel_vfs_fileobj_unref(handle: *mut core::ffi::c_void);
    fn wenkernel_net_socketpair(typ: i64, out_id0: *mut i64, out_id1: *mut i64) -> i64;
    fn wenkernel_net_close(id: i64) -> i64;
    fn wenkernel_net_bind(id: i64, address: u32, port: u16) -> i64;
    fn wenkernel_net_connect(id: i64, address: u32, port: u16, timeout_polls: u32) -> i64;
    fn wenkernel_net_listen(id: i64, backlog: i64) -> i64;
    fn wenkernel_net_accept(id: i64, timeout_polls: u32) -> i64;
    fn wenkernel_net_send(id: i64, data: *const u8, len: u32, timeout_polls: u32) -> i64;
    fn wenkernel_net_tcp_send_cancel(id: i64);
    fn wenkernel_net_recv(
        id: i64,
        data: *mut u8,
        cap: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_sendto(
        id: i64,
        address: u32,
        port: u16,
        data: *const u8,
        len: u32,
        timeout_polls: u32,
    ) -> i64;
    /* M35：IPv6 数据面（C++ net/socket.cpp），地址为 16 字节网络序。 */
    fn wenkernel_net_bind6(
        id: i64,
        address16: *const u8,
        port: u16,
        scope: u32,
    ) -> i64;
    fn wenkernel_net_connect6(
        id: i64,
        address16: *const u8,
        port: u16,
        scope: u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_sendto6(
        id: i64,
        address16: *const u8,
        port: u16,
        scope: u32,
        data: *const u8,
        len: u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_recvfrom6(
        id: i64,
        address16: *mut u8,
        port: *mut u16,
        scope: *mut u32,
        data: *mut u8,
        cap: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_getsockname6(
        id: i64,
        address16: *mut u8,
        port: *mut u16,
        scope: *mut u32,
    ) -> i64;
    fn wenkernel_net_getpeername6(
        id: i64,
        address16: *mut u8,
        port: *mut u16,
        scope: *mut u32,
    ) -> i64;
    fn wenkernel_net_recvfrom(
        id: i64,
        address: *mut u32,
        port: *mut u16,
        data: *mut u8,
        cap: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_shutdown(id: i64, how: i64) -> i64;
    fn wenkernel_net_getsockname(id: i64, address: *mut u32, port: *mut u16) -> i64;
    fn wenkernel_net_getpeername(id: i64, address: *mut u32, port: *mut u16) -> i64;
    fn wenkernel_net_socket_poll(id: i64, events: u32) -> i64;
    fn wenkernel_net_poll_once();
    fn wenkernel_net_link_up_count() -> u32;
    /// M10.19：AF_NETLINK（NETLINK_ROUTE）C 桥，见 net/netlink.cpp。
    fn wenkernel_net_nl_bind(id: i64, pid: u32, groups: u32) -> i64;
    fn wenkernel_net_nl_getsockname(id: i64, pid: *mut u32, groups: *mut u32) -> i64;
    /// M23：NETLINK_ADD_MEMBERSHIP / DROP_MEMBERSHIP。
    fn wenkernel_net_nl_add_membership(id: i64, group: u32, add: i32) -> i64;
    fn wenkernel_net_nl_send(
        id: i64,
        data: *const u8,
        length: u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_nl_recv(
        id: i64,
        buffer: *mut u8,
        capacity: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    /// M10.22：网络接口 ioctl 查询面（C++ 实现，见 net/ifconf.cpp）。
    /// ifr 是 40 字节内核缓冲（ifr_name 入参 / union 出参）。
    fn wenkernel_net_if_ioctl(req: u32, ifr: *mut u8) -> i64;
    fn wenkernel_net_if_conf(out: *mut u8, cap: u32, out_len: *mut u32) -> i64;
    /* M11.2 / M11.2 续：DRM/KMS ioctl 桥（drivers/drm/drm.cpp）。
     * fd 用于把 vblank / flip-complete 事件投递到该打开文件描述自己的
     * 队列（Linux drm_file 语义），PRIME/dma-buf 也按调用方 fd 表分配。 */
    /// seq 是 VFS 在 open 时记下的客户端序号（wenkernel_vfs_drm_fd_seq），
    /// 用来识别「fd 描述已关闭而事件队列 token 被复用」；0 = 无从校验。
    fn wenkernel_drm_ioctl(fd: i32, req: u32, arg: u64, seq: u64) -> i64;

    /// M11.9：/dev/uinput ioctl（UI_SET_*BIT / UI_DEV_SETUP / UI_DEV_CREATE ...）。
    fn wenkernel_uinput_ioctl(fd: i32, req: u32, arg: u64) -> i64;

    /* M22：伪终端桥（kernel/tty/pty.cpp）。主设备由 /dev/ptmx 的 open 分配，
     * 从设备由 /dev/pts/N 的 open 绑定；读写/termios/作业控制全在 C++ 层。 */
    fn wenkernel_pty_alloc() -> i64;
    fn wenkernel_pty_used(index: i32) -> i32;
    fn wenkernel_pty_number(index: i32) -> i32;
    fn wenkernel_pty_get_locked(index: i32) -> i32;
    fn wenkernel_pty_set_locked(index: i32, locked: i32) -> i32;
    fn wenkernel_pty_acquire(index: i32, is_master: i32) -> i64;
    fn wenkernel_pty_release(index: i32, is_master: i32) -> i64;
    fn wenkernel_pty_get_termios(index: i32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_pty_set_termios(index: i32, buf: *const u8, len: u64) -> i64;
    fn wenkernel_pty_get_pgrp(index: i32) -> u64;
    fn wenkernel_pty_set_pgrp(index: i32, pgid: i64) -> i64;
    fn wenkernel_pty_set_controlling(index: i32) -> i64;
    fn wenkernel_pty_get_winsz(index: i32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_pty_set_winsz(index: i32, buf: *const u8, len: u64) -> i64;
    /* M22：VFS 侧匿名 fd 包装与查询。 */
    fn wenkernel_vfs_pty_alloc(pty_slot: i32, is_master: i32, flags: u32, out_fd: *mut i32) -> i32;
    fn wenkernel_vfs_fd_pty(fd: i64, out_slot: *mut i32, out_is_master: *mut i32) -> i32;
    /* M11.7：evdev 输入设备桥（drivers/input/evdev.cpp）。 */
    fn wenkernel_evdev_fd_index(fd: i64) -> i32;
    fn wenkernel_evdev_info(
        index: i32,
        name: *mut u8,
        name_cap: u32,
        phys: *mut u8,
        phys_cap: u32,
        bustype: *mut u16,
        vendor: *mut u16,
        product: *mut u16,
        version: *mut u16,
    ) -> i32;
    fn wenkernel_evdev_bits(index: i32, ev_type: u32, out: *mut u8, cap: u32) -> i32;
    /* M11.8: evdev 客户端级操作 (每打开文件描述独立队列 + EVIOCGRAB 独占)。 */
    fn wenkernel_evdev_client_attach(index: i32, token: u64) -> i32;
    fn wenkernel_evdev_client_read(index: i32, token: u64, buf: *mut u8, len: u32, nonblock: bool) -> i64;
    fn wenkernel_evdev_client_poll(index: i32, token: u64, events: u32) -> u32;
    /* M11.8: evdev 设备级扩展查询/设置桥 (EVIOC* 补全)。 */
    fn wenkernel_evdev_get_repeat(index: i32, delay_ms: *mut u32, period_ms: *mut u32) -> i32;
    fn wenkernel_evdev_set_repeat(index: i32, delay_ms: u32, period_ms: u32) -> i32;
    fn wenkernel_evdev_get_keycode(index: i32, scancode: u16, keycode: *mut u16) -> i32;
    fn wenkernel_evdev_set_keycode(index: i32, scancode: u16, keycode: u16) -> i32;
    fn wenkernel_evdev_led_mask(index: i32) -> u32;
    fn wenkernel_evdev_set_led(index: i32, led_mask: u32) -> i32;
    fn wenkernel_evdev_get_absinfo(index: i32, code: u16, out: *mut u8) -> i32;
    fn wenkernel_evdev_grab(index: i32, token: u64) -> i32;
    fn wenkernel_evdev_ungrab(index: i32, token: u64) -> i32;
    fn wenkernel_evdev_revoke(index: i32, token: u64) -> i32;
    /// M10.31：路由 ioctl（SIOCADDRT/SIOCDELRT）。rt 是 120 字节
    /// rtentry 内核缓冲；dev 是已从 rt_dev 用户指针解引用的 16 字节
    /// 接口名缓冲（rt_dev 为空指针时传 null）。
    fn wenkernel_net_rt_ioctl(req: u32, rt: *const u8, dev: *const u8) -> i64;
    fn wenkernel_vfs_socket_alloc(socket_id: i64) -> i64;
    fn wenkernel_vfs_socket_id(fd: i64) -> i64;
    /// M36：epoll fd 的槽号（KIND_EPOLL 的 socket_id 复用；`vfs_socket_id` 对
    /// 非 socket 返回 -ENOTSOCK，不能用来取 epoll 槽位）。
    fn wenkernel_vfs_epoll_slot(fd: i64) -> i64;
    fn wenkernel_vfs_getfl(fd: i64) -> i64;
    fn wenkernel_vfs_setfl(fd: i64, flags: u64) -> i64;
    fn wenkernel_vfs_poll(fd: i64, events: u32) -> i64;
    fn wenkernel_vfs_dup_from(fd: i64, minfd: i64) -> i64;
    fn wenkernel_vfs_fd_get_cloexec(fd: i64) -> i64;
    fn wenkernel_vfs_fd_set_cloexec(fd: i64, on: i32) -> i64;
    fn wenkernel_vfs_set_cloexec_range(first: i64, last: i64) -> i64;
    fn wenkernel_vfs_close_cloexec() -> i64;
    fn wenkernel_vfs_file_token(fd: i64) -> u64;
    /// M11.2 续：DRM card0 fd 的客户端身份序号（非 DRM fd 回 0）。
    fn wenkernel_vfs_drm_fd_seq(fd: i64) -> u64;

    /// M9.3：串口控制台行规程（C++ 实现，见 kernel/tty/tty.cpp）。
    fn wenkernel_tty_read(buf: *mut u8, len: u64) -> i64;
    fn wenkernel_tty_write(buf: *const u8, len: u64) -> i64;
    /* M10.32：termios 活动设置的读写桥（36 字节内核 termios 布局）。 */
    fn wenkernel_tty_get_termios(buf: *mut u8, len: u64) -> i64;
    fn wenkernel_tty_set_termios(buf: *const u8, len: u64) -> i64;
    /* M10.33：进程组/会话桥（kernel/sched/task.cpp）。错误码数值与
     * Linux errno 一致（-1 EPERM / -3 ESRCH / -22 EINVAL）。 */
    fn wenkernel_task_pgid() -> u64;
    fn wenkernel_task_setsid() -> i64;
    fn wenkernel_task_get_pgid_of(pid: i64) -> i64;
    fn wenkernel_task_get_sid_of(pid: i64) -> i64;
    fn wenkernel_task_set_pgid(pid: i64, pgid: i64) -> i64;
    /* M10.33：tty 前台进程组/控制会话桥（kernel/tty/tty.cpp）。 */
    fn wenkernel_tty_get_pgrp() -> u64;
    fn wenkernel_tty_set_pgrp(pgid: i64) -> i64;
    fn wenkernel_tty_set_controlling() -> i64;
    /* M24：tty1..tty6 的分 VT 桥与 fd->inode 反查。 */
    fn wenkernel_vt_read(vt: u32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vt_write(vt: u32, buf: *const u8, len: u64) -> i64;
    fn wenkernel_vt_get_termios(vt: u32, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vt_set_termios(vt: u32, buf: *const u8, len: u64) -> i64;
    fn wenkernel_vt_flush_input(vt: u32) -> i64;
    fn wenkernel_vt_get_pgrp(vt: u32) -> u64;
    fn wenkernel_vt_set_pgrp(vt: u32, pgid: i64) -> i64;
    fn wenkernel_vt_set_controlling(vt: u32) -> i64;
    fn wenkernel_vt_release_controlling(vt: u32) -> i64;
    fn wenkernel_vt_maybe_set_controlling(vt: u32) -> i64;
    fn wenkernel_vt_bind(vt: u32);
    fn wenkernel_vt_winsize(vt: u32, rows: *mut u32, cols: *mut u32);
    fn wenkernel_vt_current_index() -> u32;
    fn wenkernel_vt_active() -> u32;
    fn wenkernel_vt_openqry() -> i64;
    fn wenkernel_vt_get_state(
        vt: u32,
        active: *mut u16,
        state: *mut u16,
        signal: *mut u16,
    ) -> i64;
    fn wenkernel_vt_activate(vt: u32) -> i64;
    fn wenkernel_vt_wait_active(vt: u32) -> i64;
    fn wenkernel_vt_disallocate(vt: u32) -> i64;
    fn wenkernel_vt_release_display(vt: u32, arg: i32) -> i64;
    fn wenkernel_vt_lock_switch(vt: u32, on: i32) -> i64;
    fn wenkernel_vt_get_mode_data(vt: u32, out8: *mut u8) -> i64;
    fn wenkernel_vt_set_mode_data(vt: u32, in8: *const u8) -> i64;
    fn wenkernel_vt_get_kbd_mode(vt: u32) -> i64;
    fn wenkernel_vt_set_kbd_mode(vt: u32, mode: i32) -> i64;
    fn wenkernel_vt_get_kbd_meta(vt: u32) -> i64;
    fn wenkernel_vt_set_kbd_meta(vt: u32, meta: i32) -> i64;
    fn wenkernel_vt_get_kbd_led(vt: u32) -> i64;
    fn wenkernel_vt_set_kbd_led(vt: u32, leds: i32) -> i64;
    fn wenkernel_vfs_fd_is_fb(fd: i64) -> i32;
    fn wenkernel_fb_present() -> i32;
    fn wenkernel_fb_set_graphics(vt: u32, on: i32) -> i32;
    fn wenkernel_fb_get_graphics(vt: u32) -> i32;
    fn wenkernel_fb_geometry(
        phys: *mut u64,
        size: *mut u64,
        width: *mut u32,
        height: *mut u32,
        pitch: *mut u32,
        depth: *mut u32,
        rpos: *mut u32,
        rlen: *mut u32,
        gpos: *mut u32,
        glen: *mut u32,
        bpos: *mut u32,
        blen: *mut u32,
    ) -> i32;
    fn wenkernel_fb_cmap_get(
        start: u32,
        len: u32,
        red: *mut u16,
        green: *mut u16,
        blue: *mut u16,
        transp: *mut u16,
    ) -> i32;
    fn wenkernel_fb_cmap_set(
        start: u32,
        len: u32,
        red: *const u16,
        green: *const u16,
        blue: *const u16,
        transp: *const u16,
    ) -> i32;
    fn wenkernel_vfs_fd_inode(fd: i64, magic: *mut u64, ino: *mut u64) -> i32;

    /// 用户态虚拟内存 / 进程桥（C++ 实现，见 arch/x86_64/mm/uspace.cpp）。
    fn wenkernel_uspace_brk(newbrk: u64) -> i64;
    fn wenkernel_uspace_mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, offset: u64) -> i64;
    fn wenkernel_uspace_munmap(addr: u64, len: u64) -> i64;
    /// mremap 的原地扩展（只接受纯匿名私有映射；失败返回负 errno）。
    fn wenkernel_uspace_mremap_extend(old_addr: u64, old_size: u64, new_size: u64) -> i64;
    fn wenkernel_uspace_mprotect(addr: u64, len: u64, prot: u64) -> i64;
    fn wenkernel_uspace_set_fs(base: u64) -> i64;

    /// M16.1：页缓存桥（C++ 实现：kernel/fs/vfs.cpp + pagecache.cpp）。
    fn wenkernel_vfs_fsync(fd: i64) -> i32;
    fn wenkernel_vfs_get_seals(fd: i64) -> i32;
    fn wenkernel_vfs_add_seals(fd: i64, seals: u32) -> i32;
    fn wenkernel_vfs_set_sealable(fd: i64) -> i32;
    fn wenkernel_vfs_sync_all() -> i32;
    fn wenkernel_vfs_readahead(fd: i64, off: u64, len: u64) -> i32;
    fn wenkernel_vfs_fadvise(fd: i64, off: u64, len: u64, advice: i32) -> i32;
    /// M21：咨询文件锁桥（C++ 实现：kernel/fs/filelock.cpp，fd 面在 vfs.cpp）。
    /// setlk/flock 返回 0 或负 errno；getlk 无冲突时回填 type = F_UNLCK。
    fn wenkernel_filelock_setlk(
        fd: i32,
        ltype: i32,
        whence: i32,
        start: i64,
        len: i64,
        ofd: i32,
        wait: i32,
    ) -> i32;
    fn wenkernel_filelock_getlk(
        fd: i32,
        ltype: i32,
        whence: i32,
        start: i64,
        len: i64,
        ofd: i32,
        out_type: *mut i32,
        out_start: *mut i64,
        out_len: *mut i64,
        out_pid: *mut i32,
    ) -> i32;
    fn wenkernel_filelock_flock(fd: i32, op: i32) -> i32;
    /// process_vm_readv/writev：跨地址空间按页拷贝（write 时对 COW 页做私有化）。
    fn wenkernel_process_vm_rw(
        pid: i64,
        local: u64,
        liovcnt: u64,
        remote: u64,
        riovcnt: u64,
        write: i32,
        out_written: *mut i64,
    ) -> i64;
    fn wenkernel_uspace_get_fs() -> u64;

    /// M8.6 进程 / 管道桥（C++ 实现，见 kernel/sched/task.cpp 与 kernel/fs/vfs.cpp）。
    fn wenkernel_task_fork(frame10: *const u64) -> i64;
    /* M10.10：reboot(169) 的机器操作（实现见 kernel/init/kmain.cpp）。 */
    fn wenkernel_machine_reset() -> i64;
    fn wenkernel_machine_halt() -> i64;
    fn wenkernel_machine_poweroff() -> i64;
    fn wenkernel_task_exit(code: i64) -> !;
    fn wenkernel_task_set_clear_child_tid(addr: u64);
    fn wenkernel_task_wait4(pid: i64, out_status: *mut i64, options: u64) -> i64;
    /// 按全局 pid 取 ppid/cpu_ticks/任务名（/proc/<pid>/stat、getrusage、times 复用）。
    fn wenkernel_proc_task_stat(
        pid: u32,
        ppid: *mut i64,
        ticks: *mut i64,
        name: *mut u8,
        name_len: u32,
    ) -> i64;
    fn wenkernel_proc_pid_at(index: u32) -> i64;
    fn wenkernel_uspace_execve(
        path: *const u8,
        argv: *const *const u8,
        envp: *const *const u8,
        frame10: *mut u64,
    ) -> i64;
    /// M10.23：execveat(322) 的内核路径形态（C++ uspace.cpp）。
    /// kernel_path 是 at_resolve 拼好的内核缓冲，argv/envp 仍是用户指针。
    fn wenkernel_uspace_execve_kpath(
        kernel_path: *const u8,
        argv: *const *const u8,
        envp: *const *const u8,
        frame10: *mut u64,
    ) -> i64;
    fn wenkernel_vfs_dup(fd: i64) -> i64;
    fn wenkernel_vfs_dup2(oldfd: i64, newfd: i64) -> i64;
    fn wenkernel_vfs_pipe(out2: *mut i64) -> i64;
    /// M15 第八批：tee(2) 的管道对拷（不消费源；返复制字节数或负 errno）。
    fn wenkernel_vfs_pipe_tee(in_fd: i64, out_fd: i64, len: u64) -> i64;
    fn wenkernel_user_range_valid(addr: u64, len: u64, write: bool) -> bool;

    /// M8.7 futex / clone / 线程组桥（C++ 实现，见 kernel/sched/futex.cpp、task.cpp）。
    fn wenkernel_task_clone(
        flags: u64,
        child_stack: u64,
        ptid: u64,
        ctid: u64,
        tls: u64,
        frame10: *const u64,
    ) -> i64;
    fn wenkernel_task_exit_group(code: i64) -> !;
    fn wenkernel_sched_yield();
    /// 真睡眠至多 ticks 个时钟滴答（kernel/sched/task.cpp 的 task_sleep_ticks）。
    /// 等待循环用它替代 `wenkernel_sched_yield` 忙轮询。
    fn wenkernel_task_sleep_ticks(ticks: u64);
    /// M23：epoll 阻塞唤醒桥（kernel/fs/poll_wq.cpp）。
    fn wenkernel_poll_gen() -> u64;
    fn wenkernel_poll_block(observed_gen: u64, ticks: u64) -> i64;
    fn wenkernel_futex_wait(uaddr: u64, expected: u32, bitset: u32, deadline_tick: u64) -> i64;
    fn wenkernel_futex_wake(uaddr: u64, n: u32, bitset: u32) -> i64;
    fn wenkernel_futex_requeue(
        uaddr: u64,
        uaddr2: u64,
        wake_n: u32,
        requeue_n: u32,
        cmp: u64,
    ) -> i64;

    /// M8.8 信号桥（C++ 实现，见 kernel/sched/signal.cpp）。
    fn wenkernel_signal_action(sig: i64, act: *const u8, oldact: *mut u8) -> i64;
    fn wenkernel_signal_procmask(how: i64, set: *const u64, oldset: *mut u64) -> i64;
    fn wenkernel_signal_mask_set(mask: u64) -> u64;
    fn wenkernel_signal_mask_restore(oldmask: u64);
    fn wenkernel_signal_kill(pid: i64, sig: i64) -> i64;
    fn wenkernel_signal_tkill(tid: i64, sig: i64) -> i64;
    fn wenkernel_signal_tgkill(tgid: i64, tid: i64, sig: i64) -> i64;
    fn wenkernel_signal_pending() -> u64;
    fn wenkernel_signal_take(set: u64) -> i64;
    fn wenkernel_signal_altstack(ss: *const u8, old_ss: *mut u8) -> i64;
    fn wenkernel_signal_wait_interruptible() -> i64;
    fn wenkernel_signal_deliverable() -> i64;
    fn wenkernel_signal_check(frame: *mut u8, ret: i64) -> i64;
    fn wenkernel_signal_sigreturn(frame: *mut u8) -> i64;

    /// M12：命名空间桥（C++ 实现，见 kernel/ns/ns.cpp）。
    /// flags 是 CLONE_NEW* 位集合，未识别的位返回 -EINVAL。
    fn wenkernel_ns_unshare(flags: u64) -> i64;
    /// kind 为 0..7（uts/ipc/mnt/pid/net/user/cgroup/time）。
    fn wenkernel_ns_setns(kind: i32, id: u64) -> i64;
    fn wenkernel_ns_self_pid() -> u64;
    fn wenkernel_ns_ppid() -> u64;
    fn wenkernel_ns_pid_local(global_pid: u64) -> i64;
    fn wenkernel_ns_pid_global(local_pid: u64) -> i64;
    fn wenkernel_ns_sethostname(name: *const u8, len: u64) -> i64;
    fn wenkernel_ns_setdomainname(name: *const u8, len: u64) -> i64;
    /// field 0 = nodename，1 = domainname；返回写入长度或负错误。
    fn wenkernel_ns_uname_field(field: i32, buf: *mut u8, len: u64) -> i64;
    /// M12：/proc/<pid>/ns 下魔链 fd 的内核侧归属查询（C++ vfs.cpp）。
    fn wenkernel_vfs_fd_ns_info(fd: i64, out_kind: *mut i32, out_id: *mut u64) -> i64;

    /// M12：cgroup 桥（C++ 实现，见 kernel/cgroup/）。
    fn wenkernel_cgroup_can_fork() -> i32;
    fn wenkernel_cgroup_make_sb(version: i32, controllers: *const u8) -> *mut core::ffi::c_void;

    /// M15：SysV IPC 桥（C++ 实现，见 kernel/ipc/sysvipc.cpp）。全部按
    /// Linux x86_64 的 ipc64 结构布局读写；stat/set 走内核栈缓冲，由这里
    /// 负责 copy_from_user/copy_to_user。
    fn wenkernel_ipc_semget(key: i64, nsems: i64, flags: i64) -> i64;
    fn wenkernel_ipc_semop(id: i64, ops: *const u8, nops: u64) -> i64;
    fn wenkernel_ipc_semctl(id: i64, semnum: i64, cmd: i64, arg: i64, buf: *mut u8, buflen: u64)
        -> i64;
    fn wenkernel_ipc_sem_nsems(id: i64) -> i64;
    fn wenkernel_ipc_msgget(key: i64, flags: i64) -> i64;
    fn wenkernel_ipc_msgsnd(id: i64, mtype: i64, data: *const u8, len: u64, flags: i64) -> i64;
    fn wenkernel_ipc_msgrcv(
        id: i64,
        msgtyp: i64,
        data: *mut u8,
        maxlen: u64,
        flags: i64,
        out_type: *mut i64,
    ) -> i64;
    fn wenkernel_ipc_msgctl(id: i64, cmd: i64, buf: *mut u8, buflen: u64) -> i64;
    fn wenkernel_ipc_shmget(key: i64, size: u64, flags: i64) -> i64;
    fn wenkernel_ipc_shmat(id: i64, addr: u64, flags: i64, out_addr: *mut u64) -> i64;
    fn wenkernel_ipc_shmdt(addr: u64) -> i64;
    fn wenkernel_ipc_shmctl(id: i64, cmd: i64, buf: *mut u8, buflen: u64) -> i64;

    /// M15：prctl / sched / ioprio 任务状态桥（C++ 实现，见 kernel/sched/task.cpp）。
    /// 查询型接口用负值/出参表达（pdeathsig/dumpable/subreaper/keepcaps 传 <0
    /// 查询，timerslack 传 0 查询）。
    fn wenkernel_task_set_name(name: *const u8) -> i64;
    fn wenkernel_task_get_name(out: *mut u8, cap: u64) -> i64;
    fn wenkernel_task_pdeathsig(sig: i64) -> i64;
    fn wenkernel_task_dumpable(value: i64) -> i64;
    fn wenkernel_task_subreaper(value: i64) -> i64;
    fn wenkernel_task_keepcaps(value: i64) -> i64;
    fn wenkernel_task_securebits(value: i64) -> i64;
    fn wenkernel_task_timerslack(value: u64) -> i64;
    fn wenkernel_task_set_sched_pid(pid: i64, policy: i64, priority: i64, nice: i64) -> i64;
    fn wenkernel_task_get_sched_pid(
        pid: i64,
        policy: *mut i64,
        priority: *mut i64,
        nice: *mut i64,
        out_pid: *mut i64,
    ) -> i64;
    fn wenkernel_task_set_ioprio_pid(pid: i64, value: i64) -> i64;
    fn wenkernel_task_get_ioprio_pid(pid: i64) -> i64;

    /// M15：mm 提示（C++ 实现，见 arch/x86_64/mm/uspace.cpp 的 M16.1 段）。
    fn wenkernel_uspace_msync(addr: u64, len: u64, flags: i32) -> i64;
    fn wenkernel_uspace_mlock(addr: u64, len: u64, flags: i32) -> i64;
    fn wenkernel_uspace_munlock(addr: u64, len: u64) -> i64;
    fn wenkernel_uspace_mlock_all(flags: i32) -> i64;
    fn wenkernel_uspace_munlock_all() -> i64;
    fn wenkernel_uspace_madvise(addr: u64, len: u64, advice: i32) -> i64;
}

/// Linux struct input_absinfo (uapi/linux/input.h, 6 x s32).
#[repr(C)]
struct AbsInfo {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

/// Linux errno。
const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const ESRCH: i64 = 3;
const EBADF: i64 = 9;
/// M10.35：wait4/waitid 无匹配子进程。
const ECHILD: i64 = 10;
const EAGAIN: i64 = 11;
/// M10.23：mincore 的 vec 超长。
const ENOMEM: i64 = 12;
const EFAULT: i64 = 14;
/// M10.11：mount(2) 的占用/未知文件系统类型。EBUSY 由 C++ 侧
/// vfs_umount 返回（Rust 透传不引用），保留常量供文档对照。
#[allow(dead_code)]
const EBUSY: i64 = 16;
const EEXIST: i64 = 17;
/// 跨文件系统 hardlink 由 VFS 报 -WENKERNEL_EXDEV(18)，这里只透传，不直接引用。
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const ENOSPC: i64 = 28;
/// M11.14：可写挂载被日志状态拒绝时由 ext2 后端报出，mount 据此退回只读。
const EROFS: i64 = 30;
const EINVAL: i64 = 22;
/// M15 第八批：splice 对管道一端给了非 NULL offset。
const ESPIPE: i64 = 29;
/// M15 第六批：mq_timed* 的到点返回（原先只在 net 侧内联过字面量 110）。
const ETIMEDOUT: i64 = 110;
const ENOTTY: i64 = 25;
/// M10.4：truncate 长度超过 tmpfs 单文件上限时由后端报出。
const EFBIG: i64 = 27;
const ERANGE: i64 = 34;
/// M10.11：mount(2) 未知/不支持的文件系统类型。
const ENODEV: i64 = 19;
const ENOSYS: i64 = 38;
const ENOTEMPTY: i64 = 39;
const ELOOP: i64 = 40;
const ENOTSOCK: i64 = 88;
const EMSGSIZE: i64 = 90;
const ENOPROTOOPT: i64 = 92;
const EPROTONOSUPPORT: i64 = 93;
const EOPNOTSUPP: i64 = 95;
const EAFNOSUPPORT: i64 = 97;
const EADDRINUSE: i64 = 98;
const ENETDOWN: i64 = 100;
const ENOTCONN: i64 = 107;
const ECONNREFUSED: i64 = 111;

/// 已实现的 Linux 系统调用号（后续按 `unistd_64.h` 冻结号表扩展）。
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_WRITEV: u64 = 20;
const SYS_CLOSE: u64 = 3;
const SYS_FSTAT: u64 = 5;
const SYS_LSEEK: u64 = 8;
const SYS_MMAP: u64 = 9;
const SYS_PREAD64: u64 = 17;
const SYS_MPROTECT: u64 = 10;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_EXIT: u64 = 60;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_GETPID: u64 = 39;
/* M10.11：定时器桩。38=setitimer、36=getitimer、37=alarm。busybox login
 * 的登录超时经 musl alarm() 落到 setitimer，返 0 让调用方认为定时器已
 * 安装（实际不触发，超时不会 fire 属已知偏差）。 */
const SYS_SETITIMER: u64 = 38;
const SYS_GETITIMER: u64 = 36;
const SYS_ALARM: u64 = 37;
const SYS_IOCTL: u64 = 16;
const SYS_MADVISE: u64 = 28;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_GETTID: u64 = 186;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_GETDENTS64: u64 = 217;
const SYS_UNAME: u64 = 63;
const SYS_OPEN: u64 = 2;
const SYS_OPENAT: u64 = 257;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_STAT: u64 = 4;
const SYS_LSTAT: u64 = 6;
/* M10.3：当前工作目录。79=getcwd、80=chdir。此前 VFS 只接受绝对路径，
 * 补上 cwd 后 *at 系的相对路径才真正可用（dirfd 仍忽略，见下）。 */
const SYS_GETCWD: u64 = 79;
const SYS_CHDIR: u64 = 80;
/* M10.3：改名一族。82=rename、264=renameat、316=renameat2。renameat 与
 * renameat2 的参数顺序是 (olddirfd, oldpath, newdirfd, newpath[, flags])，
 * 与 openat 一族不同，取参时别按 a1/a2 顺位读。dirfd 与 openat 一样走
 * at_resolve。flags 目前只支持 RENAME_NOREPLACE，其余位（EXCHANGE/WHITEOUT）
 * 返 -EINVAL。 */
const SYS_RENAME: u64 = 82;
const SYS_RENAMEAT: u64 = 264;
const SYS_RENAMEAT2: u64 = 316;
const SYS_FCHDIR: u64 = 81;
/* M10.4：文件元数据一族（Linux x86_64 权威号）：76=truncate、77=ftruncate、
 * 90=chmod、91=fchmod、92=chown、93=fchown、94=lchown、260=fchownat、
 * 268=fchmodat、280=utimensat。
 * 注意 76/77 曾被写反（76 是 truncate、77 是 ftruncate，与 i386 的 92/93 同序），
 * 写反会让 musl 的 truncate() 落进按 fd 截断、ftruncate() 落进按路径截断。
 * utimensat 同时承接 musl 的 futimens（pathname=NULL + dirfd 是文件 fd）与
 * utimes（musl 把 timeval 换成 timespec 后发同一个号）。 */
const SYS_TRUNCATE: u64 = 76;
const SYS_FTRUNCATE: u64 = 77;
const SYS_CHMOD: u64 = 90;
const SYS_FCHMOD: u64 = 91;
const SYS_CHOWN: u64 = 92;
const SYS_FCHOWN: u64 = 93;
const SYS_LCHOWN: u64 = 94;
const SYS_FCHOWNAT: u64 = 260;
const SYS_FCHMODAT: u64 = 268;
const SYS_UTIMENSAT: u64 = 280;
/* M10.13：utimes(2)（x86_64 权威号 235）—— utimensat 的 timeval 形态，
 * glibc 兼容层仍会直接发；musl 走 utimensat 不经过这里。 */
const SYS_UTIMES: u64 = 235;
/* M10.16：现代工具链补全（Linux x86_64 权威号）：40=sendfile（定义见下）、
 * 277=sync_file_range、285=fallocate、306=syncfs、326=copy_file_range、
 * 332=statx、452=fchmodat2。全部是 VFS 层 4 KiB 循环，没有页缓存直通。 */
const SYS_SYNC_FILE_RANGE: u64 = 277;
const SYS_FALLOCATE: u64 = 285;
const SYS_SYNCFS: u64 = 306;
const SYS_COPY_FILE_RANGE: u64 = 326;
const SYS_STATX: u64 = 332;
const SYS_FCHMODAT2: u64 = 452;
/* M10.2：符号链接与目录项一族。号表按 Linux x86_64 权威 unistd_64.h：
 * 83=mkdir、84=rmdir、86=link、87=unlink、88=symlink、89=readlink、
 * 258=mkdirat、263=unlinkat、265=linkat、266=symlinkat、267=readlinkat。
 * 注意 87 是 unlink 而不是 readlink：musl 的 readlink() 发 89、glibc 发 267，
 * 两个号都接；*at 变体同理（dirfd 一律忽略，只接受绝对路径）。 */
const SYS_MKDIR: u64 = 83;
const SYS_RMDIR: u64 = 84;
const SYS_LINK: u64 = 86;
const SYS_UNLINK: u64 = 87;
const SYS_SYMLINK: u64 = 88;
const SYS_READLINK: u64 = 89;
const SYS_MKDIRAT: u64 = 258;
const SYS_UNLINKAT: u64 = 263;
const SYS_LINKAT: u64 = 265;
const SYS_SYMLINKAT: u64 = 266;
/* 号表按 Linux x86_64 权威 unistd_64.h：96=gettimeofday、97=getrlimit、
 * 107=geteuid、108=getegid（103=syslog、105=setuid、106=setgid）。 */
const SYS_GETTIMEOFDAY: u64 = 96;
const SYS_GETRLIMIT: u64 = 97;
const SYS_GETUID: u64 = 102;
const SYS_GETGID: u64 = 104;
const SYS_GETEUID: u64 = 107;
const SYS_GETEGID: u64 = 108;
/* M10.12：凭证与设备节点（Linux x86_64 权威号）。 */
const SYS_SETUID: u64 = 105;
const SYS_SETGID: u64 = 106;
const SYS_MKNOD: u64 = 133;
const SYS_MKNODAT: u64 = 259;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_PRLIMIT64: u64 = 302;
const SYS_FCNTL: u64 = 72;
const SYS_SENDFILE: u64 = 40;
/* M15 第八批：splice 族（275/276/278）。零拷贝语义没有实现，三者都
 * 走 4 KiB 内核 bounce buffer；flags 只接受 SPLICE_F_* 四位并当作提示。 */
const SYS_SPLICE: u64 = 275;
const SYS_TEE: u64 = 276;
const SYS_VMSPLICE: u64 = 278;
const SPLICE_F_MOVE: u64 = 1;
const SPLICE_F_NONBLOCK: u64 = 2;
const SPLICE_F_MORE: u64 = 4;
const SPLICE_F_GIFT: u64 = 8;
const IOV_MAX_SEGS: u64 = 1024;
const KIND_PIPE_READ: i64 = 2;
const KIND_PIPE_WRITE: i64 = 3;
const SYS_TIME: u64 = 201;
const SYS_READLINKAT: u64 = 267;
const SYS_GETRANDOM: u64 = 318;
const SYS_RSEQ: u64 = 334;
/* M10.5：发行版工具（Alpine 的 apk）依赖的通用号（Linux x86_64 权威号）。 */
const SYS_FLOCK: u64 = 73;
const SYS_UMASK: u64 = 95;
/* 权威号（asm/unistd_64.h）：getgroups=115、setgroups=116、umask=95。
 * 曾把 getgroups 误挂 116（setgroups 的号），M10.11 登录链修正：
 * busybox login 的 change_identity 先 setgroups(0,NULL)。 */
const SYS_GETGROUPS: u64 = 115;
const SYS_SETGROUPS: u64 = 116;
/* Linux x86_64 权威号：statfs=137、fstatfs=138（此前写反，M10.12 修正）。 */
const SYS_STATFS: u64 = 137;
const SYS_FSTATFS: u64 = 138;
const SYS_SYNC: u64 = 162;
const SYS_SETXATTR: u64 = 188;
const SYS_LSETXATTR: u64 = 189;
const SYS_FSETXATTR: u64 = 190;
const SYS_GETXATTR: u64 = 191;
const SYS_LGETXATTR: u64 = 192;
const SYS_FGETXATTR: u64 = 193;
const SYS_LISTXATTR: u64 = 194;
const SYS_LLISTXATTR: u64 = 195;
const SYS_FLISTXATTR: u64 = 196;
const SYS_REMOVEXATTR: u64 = 197;
const SYS_LREMOVEXATTR: u64 = 198;
const SYS_FREMOVEXATTR: u64 = 199;
/* M8.6：进程控制 / 管道 / fd 复制（Linux x86_64 权威号）。 */
const SYS_DUP: u64 = 32;
const SYS_PIPE: u64 = 22;
const SYS_DUP2: u64 = 33;
const SYS_FORK: u64 = 57;

/* x86_64：57=fork、58=vfork、56=clone。busybox init 派生子进程走 vfork
 * （unhandled → "can't fork"），必须补。 */
const SYS_VFORK: u64 = 58;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
const SYS_GETPPID: u64 = 110;

/* M10.10：busybox init 初始化链：setsid(112) + reboot(RB_DISABLE_CAD)(169)。 */
const SYS_SETSID: u64 = 112;
/* M10.11：busybox getty 先 getpgid(0) 判断进程组再 setsid(2)。 */
const SYS_GETPGID: u64 = 121;
/* M10.11：ash setjobctl 尾部 setpgid(0, pgrp)。每任务自成进程组，
 * 对自身 setpgid 即成功（0）；其余 -ESRCH。 */
const SYS_SETPGID: u64 = 109;
/* M10.11：登录后 shell 常用一批补缺（x86_64 权威号，来自宿主
 * asm/unistd_64.h）：fsync=74、fdatasync=75、getrusage=98、sysinfo=99、
 * setreuid=113、setregid=114、setresuid=117、getresuid=118、setresgid=119、
 * getresgid=120、personality=135、getpriority=140、setpriority=141、
 * prctl=157、setrlimit=160、chroot=161、sched_setaffinity=203、
 * sched_getaffinity=204、getcpu=309、membarrier=324。 */
const SYS_FSYNC: u64 = 74;
const SYS_FDATASYNC: u64 = 75;
const SYS_GETRUSAGE: u64 = 98;
const SYS_SYSINFO: u64 = 99;
const SYS_SETREUID: u64 = 113;
const SYS_SETREGID: u64 = 114;
const SYS_SETRESUID: u64 = 117;
const SYS_GETRESUID: u64 = 118;
const SYS_SETRESGID: u64 = 119;
const SYS_GETRESGID: u64 = 120;
const SYS_PERSONALITY: u64 = 135;
const SYS_GETPRIORITY: u64 = 140;
const SYS_SETPRIORITY: u64 = 141;
const SYS_PRCTL: u64 = 157;
const SYS_SETRLIMIT: u64 = 160;
const SYS_CHROOT: u64 = 161;
const SYS_PIVOT_ROOT: u64 = 155;
const SYS_SCHED_SETAFFINITY: u64 = 203;
const SYS_SCHED_GETAFFINITY: u64 = 204;
const SYS_GETCPU: u64 = 309;
const SYS_MEMBARRIER: u64 = 324;
const SYS_REBOOT: u64 = 169;
/* M10.11：发行版工作流 mount(2)（x86_64 权威号：mount=165、umount2=166）。 */
const SYS_MOUNT: u64 = 165;
const SYS_UMOUNT2: u64 = 166;
/* M11.8：交换分区开关（x86_64 权威号：swapon=167、swapoff=168）。 */
const SYS_SWAPON: u64 = 167;
const SYS_SWAPOFF: u64 = 168;
/* M8.7：线程 / futex（Linux x86_64 权威号）。 */
const SYS_CLONE: u64 = 56;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_FUTEX: u64 = 202;
/* Linux 兼容补齐（unistd_64.h 权威号）：vector IO / access / mremap / sleep /
 * pipe2 / dup3。 */
const SYS_READV: u64 = 19;
const SYS_ACCESS: u64 = 21;
const SYS_MREMAP: u64 = 25;
const SYS_NANOSLEEP: u64 = 35;
const SYS_CLOCK_NANOSLEEP: u64 = 230;
const SYS_FACCESSAT: u64 = 269;
/* M10.13：faccessat2(439)——Linux 5.8 引入；musl/glibc 在 flags 非 0 时优先
 * 走它，本内核语义与 faccessat(269) 完全一致（flags 只认 NOFOLLOW/EACCESS）。 */
const SYS_FACCESSAT2: u64 = 439;
const SYS_DUP3: u64 = 292;
const SYS_PIPE2: u64 = 293;
/* M8.8：信号（Linux x86_64 权威号）。 */
const SYS_RT_SIGRETURN: u64 = 15;
const SYS_PAUSE: u64 = 34;
const SYS_KILL: u64 = 62;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_RT_SIGTIMEDWAIT: u64 = 128;
const SYS_RT_SIGSUSPEND: u64 = 130;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_TKILL: u64 = 200;
const SYS_TGKILL: u64 = 234;
/* M9.7：socket（Linux x86_64 权威号）。 */
const SYS_POLL: u64 = 7;
const SYS_PPOLL: u64 = 271;
const SYS_SELECT: u64 = 23;
const SYS_SOCKET: u64 = 41;
const SYS_CONNECT: u64 = 42;
const SYS_ACCEPT: u64 = 43;
const SYS_SENDTO: u64 = 44;
const SYS_RECVFROM: u64 = 45;
const SYS_SENDMSG: u64 = 46;
const SYS_RECVMSG: u64 = 47;
const SYS_SHUTDOWN: u64 = 48;
const SYS_BIND: u64 = 49;
const SYS_LISTEN: u64 = 50;
const SYS_GETSOCKNAME: u64 = 51;
const SYS_GETPEERNAME: u64 = 52;
const SYS_SOCKETPAIR: u64 = 53;
const SYS_SETSOCKOPT: u64 = 54;
const SYS_GETSOCKOPT: u64 = 55;
const SYS_ACCEPT4: u64 = 288;
/* M10.12：epoll（Linux x86_64 权威 unistd_64.h）：
 * 213=epoll_create、214=epoll_ctl_old、215=epoll_wait_old、
 * 232=epoll_wait、233=epoll_ctl、281=epoll_pwait、291=epoll_create1。
 * 注意 232/233 是 wait 在前、ctl 在后（此前误写成 232=ctl/233=wait，
 * 导致 glibc 的 epoll_ctl 落到 sys_epoll_wait 把 op/fd 当指针读，
 * systemd manager_setup_signals() 的 sd_event_add_io 报 -EFAULT：
 * `Failed to allocate manager object: Bad address`，实测 `#1482 n=233
 * a1=0x4 a2=0x1 a3=0x5 FAILED -14`）。 */
const SYS_EPOLL_CREATE: u64 = 213;
const SYS_EPOLL_CTL: u64 = 233;
const SYS_EPOLL_WAIT: u64 = 232;
const SYS_EPOLL_PWAIT: u64 = 281;
const SYS_EPOLL_CREATE1: u64 = 291;

/* eventfd 族（Linux x86_64 权威号表）：284=eventfd、290=eventfd2。 */
const SYS_EVENTFD: u64 = 284;
const SYS_EVENTFD2: u64 = 290;
const EFD_SEMAPHORE: u64 = 0x1;
const EFD_NONBLOCK: u64 = 0x800;
const EFD_CLOEXEC: u64 = 0x80000;

/* M15：timerfd/signalfd 族（Linux x86_64 权威号表）：
 * 282=signalfd、289=signalfd4、283=timerfd_create、286=timerfd_settime、
 * 287=timerfd_gettime。signalfd 与 signalfd4 的区别只有 flags 参数
 * （旧号没有 flags，Linux 等价于 flags=0）。 */
const SYS_SIGNALFD: u64 = 282;
const SYS_TIMERFD_CREATE: u64 = 283;
const SYS_TIMERFD_SETTIME: u64 = 286;
const SYS_TIMERFD_GETTIME: u64 = 287;
const SYS_SIGNALFD4: u64 = 289;
const TFD_TIMER_ABSTIME: u64 = 0x1;
const TFD_NONBLOCK: u64 = 0o4000;
const TFD_CLOEXEC: u64 = 0o2000000;
const SFD_NONBLOCK: u64 = 0o4000;
const SFD_CLOEXEC: u64 = 0o2000000;
/// `signalfd_siginfo` 的固定尺寸（uapi/linux/signalfd.h）。
const SIGNALFD_SIGINFO_SIZE: u64 = 128;

/* M15 第二批：inotify 族。253=inotify_init、254=inotify_add_watch、
 * 255=inotify_rm_watch、294=inotify_init1。inotify_init 没有 flags 参数，
 * 等价于 inotify_init1(0)。 */
const SYS_INOTIFY_INIT: u64 = 253;
const SYS_INOTIFY_ADD_WATCH: u64 = 254;
const SYS_INOTIFY_RM_WATCH: u64 = 255;
const SYS_INOTIFY_INIT1: u64 = 294;
const IN_NONBLOCK: u64 = 0o4000;
const IN_CLOEXEC: u64 = 0o2000000;

/* M15 第十二批：fanotify 族。300=fanotify_init、301=fanotify_mark。
 * 内核只实现 fd 模式（FAN_REPORT_FID/DIR_FID/NAME 都 -EINVAL），事件元数据
 * 是 24 字节（event_len/vers/metadata_len/mask/fd/pid）。 */
const SYS_FANOTIFY_INIT: u64 = 300;
const SYS_FANOTIFY_MARK: u64 = 301;
const FAN_CLOEXEC: u64 = 0x1;
const FAN_NONBLOCK: u64 = 0x2;
const FAN_CLASS_CONTENT: u64 = 0x4;
const FAN_CLASS_PRE_CONTENT: u64 = 0x8;
const FAN_UNLIMITED_QUEUE: u64 = 0x10;
const FAN_UNLIMITED_MARKS: u64 = 0x20;
const FAN_ACCESS: u64 = 0x1;
const FAN_MODIFY: u64 = 0x2;
const FAN_CLOSE_WRITE: u64 = 0x8;
const FAN_CLOSE_NOWRITE: u64 = 0x10;
const FAN_OPEN: u64 = 0x20;
const FAN_ONDIR: u64 = 0x4000_0000;
const FAN_MARK_ADD: u64 = 0x1;
const FAN_MARK_REMOVE: u64 = 0x2;
const FAN_MARK_FLUSH: u64 = 0x4;
const FAN_MARK_ONLYDIR: u64 = 0x10;
const FAN_METADATA_LEN: u64 = 24;

/* M15 第十三批：name_to_handle_at(303)/open_by_handle_at(304)。handle 是内核
 * 自定义的 16 字节不透明串（magic + 挂载表序号 + inode 号）。 */
const SYS_NAME_TO_HANDLE_AT: u64 = 303;
const SYS_OPEN_BY_HANDLE_AT: u64 = 304;
/// M15 第十四批：新 mount API。fsopen→fsconfig→fsmount→move_mount 串起
/// 「先配参数、再分离挂载、最后落到路径」，open_tree/fspick 取已有挂载句柄。
const SYS_OPEN_TREE: u64 = 428;
const SYS_MOVE_MOUNT: u64 = 429;
const SYS_FSOPEN: u64 = 430;
const SYS_FSCONFIG: u64 = 431;
const SYS_FSMOUNT: u64 = 432;
const SYS_FSPICK: u64 = 433;
const SYS_MOUNT_SETATTR: u64 = 442;
/// AT_RECURSIVE：open_tree/mount_setattr 递归作用于整棵子树。
const AT_RECURSIVE: u64 = 0x8000;
const FILE_HANDLE_HEADER: usize = 8; /* handle_bytes@0 + handle_type@4 */
const FILE_HANDLE_BYTES: usize = 16;
const WENKERNEL_HANDLE_TYPE: i32 = 1;
/* EOVERFLOW(75)：句柄缓冲不足时内核回填所需字节数并返它（Linux 同）。 */
const EOVERFLOW_H: i32 = 75;
const ERANGE_H: i32 = 34;

/* M15 第四批：pidfd 族。424=pidfd_send_signal、434=pidfd_open、438=pidfd_getfd。
 * PIDFD_NONBLOCK 与 O_NONBLOCK 同值；内核只支持这一个 flag。 */
const SYS_PIDFD_SEND_SIGNAL: u64 = 424;
const SYS_PIDFD_OPEN: u64 = 434;
const SYS_PIDFD_GETFD: u64 = 438;
const PIDFD_NONBLOCK: u64 = 0o4000;

/* M15 第五批：syslog(2) 的动作号（uapi/linux/syslog.h）。只实现读方向；
 * 0/1（CLOSE/OPEN）、6/7/8（CONSOLE_*）仍按 -EINVAL 拒绝并记偏差。 */
const SYSLOG_ACTION_READ: u64 = 2;
const SYSLOG_ACTION_READ_ALL: u64 = 3;
const SYSLOG_ACTION_READ_CLEAR: u64 = 4;
const SYSLOG_ACTION_CLEAR: u64 = 5;
const SYSLOG_ACTION_SIZE_UNREAD: u64 = 9;
const SYSLOG_ACTION_SIZE_BUFFER: u64 = 10;
/// 单次 syslog 读取的上限（内核环形缓冲就是 64 KiB）。
const SYSLOG_READ_MAX: u64 = 64 * 1024;

/* ---- M15 第九批：内核密钥环（add_key 248 / request_key 249 / keyctl 250） ----
 * 内核侧在 kernel/security/keyring.{h,cpp}；本层只做用户指针拷贝与命令分派。
 * 偏差：没有 /sbin/request-key 上行调用（request_key 找不到就 -ENOKEY）、
 * payload 上限 1024 字节、无 key 超时与 DH 计算。 */
const KEYCTL_GET_KEYRING_ID: u64 = 0;
const KEYCTL_JOIN_SESSION_KEYRING: u64 = 1;
const KEYCTL_UPDATE: u64 = 2;
const KEYCTL_REVOKE: u64 = 3;
const KEYCTL_CHOWN: u64 = 4;
const KEYCTL_SETPERM: u64 = 5;
const KEYCTL_DESCRIBE: u64 = 6;
const KEYCTL_CLEAR: u64 = 7;
const KEYCTL_LINK: u64 = 8;
const KEYCTL_UNLINK: u64 = 9;
const KEYCTL_SEARCH: u64 = 10;
const KEYCTL_READ: u64 = 11;
const KEYCTL_INVALIDATE: u64 = 21;
const KEYCTL_GET_PERSISTENT: u64 = 22;
const KEYCTL_CAPABILITIES: u64 = 31;
const KEY_SPEC_SESSION_KEYRING: i64 = -3;
const KEY_PAYLOAD_MAX: usize = 1024;
const KEY_DESC_MAX: usize = 64;

/* M10.23：Linux x86_64 权威号表全量补缺（对照宿主 asm/unistd_64.h，
 * 逐号比对 tools/cmp-syscalls.sh 报出 204 个缺失号）。分四类：
 *  1) 真实实现：18 pwrite64、85 creat、100 times、111 getpgrp、124 getsid、
 *     122 setfsuid、123 setfsgid、129 rt_sigqueueinfo、132 utime、
 *     229 clock_getres、247 waitid、261 futimesat、270 pselect6、
 *     274 get_robust_list、295 preadv、296 pwritev、299 recvmmsg、307 sendmmsg、
 *     319 memfd_create、329 pkey_mprotect、336 close_range、437 openat2、
 *     441 epoll_pwait2、27 mincore；dispatch 特检：322 execveat、435 clone3。
 *  2) 接受忽略桩（记偏差）：26 msync、149-152 mlock 族、325 mlock2、
 *     251/252 ioprio、142-148 sched 族、314/315 sched_attr、272 unshare。
 *  3) -EPERM 桩（特权面拒绝）：153 vhangup、159/305 adjtimex、164 settimeofday、
 *     170/171 set{host,domain}name、227 clock_settime。**101 ptrace 与 103 syslog
 *     已分别在 M15 第十批/第五批转真实实现，248-250 keyctl 族第九批转实现，
 *     125/126 capget/capset 也已实装。**
 *  4) -ENOSYS 桩（集中在 handle_linux 的 ENOSYS 大臂）：当初这一批含 SysV IPC、POSIX mqueue、timer 族、signalfd/eventfd/inotify、splice/vmsplice/tee、io_ 族、perf/seccomp/bpf/userfaultfd/io_uring/pidfd、mount API、440-471 新族、legacy 号与 78 getdents（旧布局，musl 用 64）。**其中 SysV IPC、timer 族(222-226/283-287)signalfd、eventfd、inotify、pidfd、splice/tee/vmsplice、fanotify(300/301)、name_to_handle_at/open_by_handle_at(303/304)、kcmp(312)/模块加载(175/176/313)/olduname(179) 自 M15 各批已转真实实现**；仍为 -ENOSYS 的是 io_ 族、perf、userfaultfd、mount API(428-433/442)、440/443/447-471、move_pages(279)、legacy 号与 78 getdents（旧布局，musl 用 64）。 */
const SYS_PWRITE64: u64 = 18;
const SYS_MINCORE: u64 = 27;
const SYS_CREAT: u64 = 85;
const SYS_TIMES: u64 = 100;
const SYS_GETPGRP: u64 = 111;
const SYS_GETSID: u64 = 124;
const SYS_SETFSUID: u64 = 122;
const SYS_SETFSGID: u64 = 123;
const SYS_RT_SIGQUEUEINFO: u64 = 129;
const SYS_UTIME: u64 = 132;
const SYS_CLOCK_GETRES: u64 = 229;
const SYS_WAITID: u64 = 247;
const SYS_FUTIMESAT: u64 = 261;
const SYS_PSELECT6: u64 = 270;
const SYS_GET_ROBUST_LIST: u64 = 274;
const SYS_PREADV: u64 = 295;
const SYS_PWRITEV: u64 = 296;
const SYS_PREADV2: u64 = 327;
const SYS_PWRITEV2: u64 = 328;
const SYS_PKEY_ALLOC: u64 = 330;
const SYS_PKEY_FREE: u64 = 331;
const SYS_RT_TGSIGQUEUEINFO: u64 = 297;
const SYS_RECVMMSG: u64 = 299;
const SYS_SENDMMSG: u64 = 307;
const SYS_MEMFD_CREATE: u64 = 319;
const SYS_PROCESS_VM_READV: u64 = 310;
const SYS_PROCESS_VM_WRITEV: u64 = 311;
const SYS_EXECVEAT: u64 = 322;
/* M18: userfaultfd(2) —— flags 只接受 O_CLOEXEC/O_NONBLOCK（C 层校验）。 */
const SYS_USERFAULTFD: u64 = 323;
const SYS_PKEY_MPROTECT: u64 = 329;
const SYS_CLOSE_RANGE: u64 = 436;
const SYS_OPENAT2: u64 = 437;
const SYS_EPOLL_PWAIT2: u64 = 441;
const SYS_CLONE3: u64 = 435;
/* ---- 以下仅为 -ENOSYS / 忽略 / -EPERM 桩使用的号（无真实语义） ---- */
const SYS_MSYNC: u64 = 26;
const SYS_MLOCK: u64 = 149;
const SYS_MUNLOCK: u64 = 150;
const SYS_MLOCKALL: u64 = 151;
const SYS_MUNLOCKALL: u64 = 152;
const SYS_MLOCK2: u64 = 325;
const SYS_IOPRIO_GET: u64 = 252;
const SYS_IOPRIO_SET: u64 = 251;
const SYS_SCHED_SETPARAM: u64 = 142;
const SYS_SCHED_GETPARAM: u64 = 143;
const SYS_SCHED_SETSCHEDULER: u64 = 144;
const SYS_SCHED_GETSCHEDULER: u64 = 145;
const SYS_SCHED_GET_PRIORITY_MAX: u64 = 146;
const SYS_SCHED_GET_PRIORITY_MIN: u64 = 147;
const SYS_SCHED_RR_GET_INTERVAL: u64 = 148;
const SYS_SCHED_SETATTR: u64 = 314;
const SYS_SCHED_GETATTR: u64 = 315;
const SYS_UNSHARE: u64 = 272;
const SYS_SETNS: u64 = 308;
const SYS_PTRACE: u64 = 101;
/* M15 batch 10: PTRACE_* 请求号（Linux x86_64 asm/ptrace-abi.h 的值）。 */
const PTRACE_TRACEME: u64 = 0;
const PTRACE_PEEKTEXT: u64 = 1;
const PTRACE_PEEKDATA: u64 = 2;
const PTRACE_PEEKUSR: u64 = 3;
const PTRACE_POKETEXT: u64 = 4;
const PTRACE_POKEDATA: u64 = 5;
const PTRACE_POKEUSR: u64 = 6;
const PTRACE_CONT: u64 = 7;
const PTRACE_KILL: u64 = 8;
const PTRACE_SINGLESTEP: u64 = 9;
const PTRACE_GETREGS: u64 = 12;
const PTRACE_SETREGS: u64 = 13;
const PTRACE_ATTACH: u64 = 16;
const PTRACE_DETACH: u64 = 17;
const PTRACE_SYSCALL: u64 = 24;
const PTRACE_SEIZE: u64 = 0x4206;
/* `struct user_regs_struct` 的 64 位字段数（x86_64）。 */
const USER_REGS_COUNT: usize = 27;
/* M19: BSD process accounting, acct(2). */
const SYS_ACCT: u64 = 163;
/* M15 第十一批：kcmp(312) 的比较类型（Linux uapi）与内核模块镜像上限。 */
const SYS_KCMP: u64 = 312;
const KCMP_FILE: u64 = 0;
const MODULE_IMAGE_MAX: usize = 16 * 1024 * 1024;
/* M15 第十五批：io_uring（425-427）与 io_uring_params 结构尺寸。 */
const SYS_IO_URING_SETUP: u64 = 425;
const SYS_IO_URING_ENTER: u64 = 426;
const SYS_IO_URING_REGISTER: u64 = 427;
const IO_URING_PARAMS_SIZE: usize = 120;
/* M15 第十六批：move_pages(279) / process_madvise(440) / quotactl_fd(443)。 */
const SYS_MOVE_PAGES: u64 = 279;
const SYS_PROCESS_MADVISE: u64 = 440;
const SYS_QUOTACTL_FD: u64 = 443;
/* M15 第十七批：Linux AIO（206-210）与 io_pgetevents(333)。
 * 上限与 kernel/fs/aio.h 的 kAioMax* 保持一致。 */
const SYS_IO_SETUP: u64 = 206;
const SYS_IO_DESTROY: u64 = 207;
const SYS_IO_SUBMIT: u64 = 208;
const SYS_IO_CANCEL: u64 = 209;
const SYS_IO_GETEVENTS: u64 = 210;
const SYS_IO_PGETEVENTS: u64 = 333;
const AIO_IOCB_SIZE: usize = 64; /* uapi struct iocb */
const AIO_EVENT_SIZE: usize = 32; /* uapi struct io_event */
const AIO_MAX_EVENTS: usize = 128;
const AIO_MAX_SUBMIT: usize = 64;
const AIO_MAX_IOVECS: usize = 8;
const SYS_SYSLOG: u64 = 103;
const SYS_VHANGUP: u64 = 153;
const SYS_ADJTIMEX: u64 = 159;
const SYS_SETTIMEOFDAY: u64 = 164;
const SYS_SETHOSTNAME: u64 = 170;
const SYS_SETDOMAINNAME: u64 = 171;
const SYS_CLOCK_SETTIME: u64 = 227;
const SYS_ADD_KEY: u64 = 248;
const SYS_REQUEST_KEY: u64 = 249;
const SYS_KEYCTL: u64 = 250;
const SYS_CAPGET: u64 = 125;
const SYS_CAPSET: u64 = 126;
/* M13：安全子系统。
 * 317=seccomp、321=bpf、444..446=landlock_create_ruleset/add_rule/restrict_self。 */
const SYS_SECCOMP: u64 = 317;
const SYS_BPF: u64 = 321;
const SYS_LANDLOCK_CREATE_RULESET: u64 = 444;
const SYS_LANDLOCK_ADD_RULE: u64 = 445;
const SYS_LANDLOCK_RESTRICT_SELF: u64 = 446;
/* 78=getdents（旧布局）、187=readahead、221=fadvise64：忽略桩。 */
const SYS_GETDENTS: u64 = 78;
const SYS_READAHEAD: u64 = 187;
const SYS_FADVISE64: u64 = 221;
/* M15：SysV IPC。号表取上游 unistd_64.h：29/30/31=shmget/shmat/shmctl、
 * 64/65/66/67=semget/semop/semctl/shmdt（**67 是 shmdt，不是 semctl**）、
 * 68/69/70/71=msgget/msgsnd/msgrcv/msgctl、220=semtimedop。 */
const SYS_SHMGET: u64 = 29;
const SYS_SHMAT: u64 = 30;
const SYS_SHMCTL: u64 = 31;
const SYS_SEMGET: u64 = 64;
const SYS_SEMOP: u64 = 65;
const SYS_SEMCTL: u64 = 66;
const SYS_SHMDT: u64 = 67;
const SYS_MSGGET: u64 = 68;
const SYS_MSGSND: u64 = 69;
const SYS_MSGRCV: u64 = 70;
const SYS_MSGCTL: u64 = 71;
const SYS_SEMTIMEDOP: u64 = 220;
/* M15 第六批：POSIX per-process 定时器与 POSIX 消息队列。
 * 222-226 = timer_create/timer_settime/timer_gettime/timer_getoverrun/
 * timer_delete；240-245 = mq_open/mq_unlink/mq_timedsend/mq_timedreceive/
 * mq_notify/mq_getsetattr。 */
const SYS_TIMER_CREATE: u64 = 222;
const SYS_TIMER_SETTIME: u64 = 223;
const SYS_TIMER_GETTIME: u64 = 224;
const SYS_TIMER_GETOVERRUN: u64 = 225;
const SYS_TIMER_DELETE: u64 = 226;
const SYS_MQ_OPEN: u64 = 240;
const SYS_MQ_UNLINK: u64 = 241;
const SYS_MQ_TIMEDSEND: u64 = 242;
const SYS_MQ_TIMEDRECEIVE: u64 = 243;
const SYS_MQ_NOTIFY: u64 = 244;
const SYS_MQ_GETSETATTR: u64 = 245;
/// `timer_create` 的默认 sigevent：NULL 指针等价于 SIGEV_SIGNAL + SIGALRM。
const SIGEV_SIGNAL: i64 = 0;
const SIGEV_NONE: i64 = 1;
const SIGALRM: i64 = 14;
/// POSIX mqueue 的 sigevent.notify 上限同样只认 SIGNAL/NONE。
const MQ_MAX_PRIO: u64 = 32768;

const AF_INET: u64 = 2;
const AF_UNIX: u64 = 1;
const AF_NETLINK: u64 = 16;
/* M35：IPv6 地址族（Linux 取值为 10）。当前只支持 UDP6 与 raw ICMPv6。 */
const AF_INET6: u64 = 10;
const NETLINK_ROUTE: u64 = 0;
/* M11.6：KOBJECT_UEVENT 只收内核广播的 uevent 原始字节流。 */
const NETLINK_KOBJECT_UEVENT: u64 = 15;
/* 与 C++ net/socket.h 的 kSocketUnixBase/kMaxUnixSockets 一致。
 * M10.8：槽位从 16 扩到 32（accept 消耗槽）；后续再增至 256 以容纳 systemd
 * 早期大量 journal socket 连接（每个 pending 连接占用 2 个槽位），上限必须
 * 同步，否则超出旧上限的 unix 句柄会被误判成非 unix、走 sockaddr_in 解析
 * （EAFNOSUPPORT）。注意不可超过 0x400（NETLINK 基址）。 */
const UNIX_SOCKET_ID_BASE: i64 = 0x300;
const UNIX_SOCKET_ID_LIMIT: i64 = 0x400;
/* M10.19：netlink 句柄段，与 C++ net/netlink.h 的 kNetlinkBase/kNetlinkMax 一致。 */
const NETLINK_SOCKET_ID_BASE: i64 = 0x400;
const NETLINK_SOCKET_ID_LIMIT: i64 = 0x420;
/* M10.29：TCP 句柄段，与 C++ net/socket.h 的 kSocketTcpBase/kMaxTcpSockets
 * （0x200 + 8 槽）一致，用于发送路径中止后的续传游标清理。 */
const TCP_SOCKET_ID_BASE: i64 = 0x200;
const TCP_SOCKET_ID_LIMIT: i64 = 0x208;
/* M35：IPv6 句柄段，与 C++ net/socket.h 的 kSocketUdp6Base/kSocketRaw6Base
 * 一致：0x600..0x607 UDP6、0x610..0x613 raw ICMPv6，统一按 0x600..0x620 判定。 */
const IPV6_SOCKET_ID_BASE: i64 = 0x600;
const IPV6_SOCKET_ID_LIMIT: i64 = 0x620;

fn id_is_unix(id: i64) -> bool {
    id >= UNIX_SOCKET_ID_BASE && id < UNIX_SOCKET_ID_LIMIT
}

fn id_is_netlink(id: i64) -> bool {
    id >= NETLINK_SOCKET_ID_BASE && id < NETLINK_SOCKET_ID_LIMIT
}

fn id_is_tcp(id: i64) -> bool {
    id >= TCP_SOCKET_ID_BASE && id < TCP_SOCKET_ID_LIMIT
}

fn id_is_ipv6(id: i64) -> bool {
    id >= IPV6_SOCKET_ID_BASE && id < IPV6_SOCKET_ID_LIMIT
}
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_SEQPACKET: u64 = 5;
const SOCK_TYPE_MASK: u64 = 0x0F;
/* Linux socket()/accept4() 的非类型标志位。 */
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const SOCK_ACCEPT_FLAGS: u64 = SOCK_NONBLOCK | SOCK_CLOEXEC;
const SOL_SOCKET: u64 = 1;

/// futex 子命令与标志。
const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_CMD_MASK: u64 = 0x7F;
const FUTEX_ANY: u32 = 0xFFFFFFFF;

/// arch_prctl 码。
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;

/// AT_FDCWD：相对当前工作目录。
const AT_FDCWD: u64 = (-100i64) as u64;

/// `*at` 系 dirfd 判 AT_FDCWD 时必须按 **int** 截断：x86_64 调用方（编译器
/// 用 `mov edi, 0xffffff9c` 零扩展 32 位常量，或 glibc 直接传 int）会把
/// -100 传成 `0x00000000ffffff9c`，而不是符号扩展的 `0xffffffffffffff9c`。
/// 内核 syscall 形参是 `int dfd`，只取低 32 位。只比较 64 位值会把
/// `newfstatat(AT_FDCWD, "/usr/sbin", ...)` 误判成目录 fd 而失败。
#[inline]
fn is_at_fdcwd(dfd: u64) -> bool {
    (dfd as u32 as i32) == -100
}

/// AT_NO_AUTOMOUNT：Linux 对 newfstatat/statx 接受并忽略（本内核无自动挂载）。
const AT_NO_AUTOMOUNT: u64 = 0x800;
/// AT_STATX_SYNC_TYPE 及其两个取值（statx 专用，本内核无缓存同步差异）。
const AT_STATX_SYNC_TYPE: u64 = 0x6000;

/// AT_SYMLINK_NOFOLLOW：`newfstatat` 末段不跟随符号链接（musl `lstat` 走这条路）。
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
/// AT_EACCESS：`faccessat` 用有效 uid/gid 检查（本内核 root 语义，不影响判定）。
const AT_EACCESS: u64 = 0x200;
/// AT_REMOVEDIR：`unlinkat` 删除目录（等价 rmdir）。
const AT_REMOVEDIR: u64 = 0x200;
/// AT_SYMLINK_FOLLOW：`linkat` 末段跟随符号链接（`link(2)` 的默认行为）。
const AT_SYMLINK_FOLLOW: u64 = 0x400;
/// AT_EMPTY_PATH：`statx`/`fchmodat2` 允许空路径并直接作用于 `dirfd`。
const AT_EMPTY_PATH: u64 = 0x1000;

/// renameat2(2) 的标志位；其余位由 syscall 层以 -EINVAL 拒绝。
const RENAME_NOREPLACE: u64 = 1;

/// 打开标志子集（与 kernel/fs/vfs.h 对齐）。
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200000;

/// 节点类型（与 kernel/fs/vfs.h 一致）。
const NODE_FILE: u32 = 1;
const NODE_DIR: u32 = 2;
const NODE_CHARDEV: u32 = 3;
const NODE_BLOCKDEV: u32 = 4;

/// FileKind::KIND_CONSOLE（与 kernel/fs/vfs.cpp 的 FileKind 一致）。
/// fd 0/1/2 只在 `vfs_task_fds_init` 之后**默认**是控制台；`close(0)` 之后
/// 重新 open 出来的文件可以合法占用 0..2，所以读/写分派必须看对象类型，
/// 不能看 fd 号。
const KIND_CONSOLE: i64 = 1;
const KIND_SOCKET: i64 = 4;
const NODE_SYMLINK: u32 = 5;
const NODE_SOCKET: u32 = 6;
const NODE_FIFO: u32 = 7;

/// 用户缓冲区单次拷贝上限（copy_to_user/copy_from_user 的内部控制块大小）。
/// 注意：这不再是 syscall 参数长度上限——read/write 等在内部按 256B~4KiB
/// 分块，单个 count 只受 MAX_RW_COUNT 截断。
const USER_COPY_MAX: u64 = 0x10000;

/// 单次 read/write 的最大传输量（与 Linux 相同 0x7ffff000）。超出部分被
/// 静默截断而不是报 -EINVAL：M10.17 前 sys_read 拒绝了 >64 KiB 的 count，
/// 而 apk-tools 的 istream 一次 read 128 KiB，导致其把完好的 v2 数据库
/// 误判为“v2 database format error”。
const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// M10.3：cwd 缓冲上限，必须与 C++ 的 `TASK_CWD_MAX`（kernel/sched/task.h）一致。
const CWD_BUF_MAX: usize = 256;

/// VFS 属性（与 `struct wenkernel_vfs_attr` 布局一致，96 字节）。
/// M10.4 起尾部追加 uid/gid/rdev 与 atime/mtime/ctime；偏移必须与
/// `kernel/fs/vfs.h`、`fsabi::Attr`、`initramfs::StatAttr` 三处严格一致，
/// 否则内核会往调用方的栈缓冲多写 56 字节。
#[repr(C)]
struct VfsAttr {
    ino: u64,
    typ: u32,
    mode: u32,
    size: u64,
    nlink: u64,
    uid: u32,
    gid: u32,
    rdev: u64,
    atime_sec: i64,
    atime_nsec: u64,
    mtime_sec: i64,
    mtime_nsec: u64,
    ctime_sec: i64,
    ctime_nsec: u64,
}

/// 全零的 `VfsAttr`。C 侧各 FS 只填自己关心的字段，调用方必须先清零，
/// 未填字段才不会带着栈上的垃圾进入 `struct stat`。
fn attr_zero() -> VfsAttr {
    VfsAttr {
        ino: 0,
        typ: 0,
        mode: 0,
        size: 0,
        nlink: 0,
        uid: 0,
        gid: 0,
        rdev: 0,
        atime_sec: 0,
        atime_nsec: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
        ctime_sec: 0,
        ctime_nsec: 0,
    }
}

/// syscall 入口桩填充的寄存器帧（布局须与 syscall_entry.asm 一致）。
#[repr(C)]
pub struct SyscallFrame {
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
    pub rcx: u64,
    pub r11: u64,
    pub user_rsp: u64,
    /* callee-saved：fork 子进程经 syscall_iret_frame 首次进用户态时须恢复为用户值。 */
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

/// 带长度校验的用户态 -> 内核态拷贝（尚未启用 SMAP/SMEP）。
///
/// # Safety
/// `src` 必须是可读的用户指针，`dst` 必须是内核可写缓冲区。
pub unsafe fn copy_from_user(dst: *mut u8, src: *const u8, len: usize) -> bool {
    if len == 0 { return true; }
    if dst.is_null() || src.is_null() || len as u64 > USER_COPY_MAX { return false; }
    let addr = src as u64;
    if !user_range_ok(addr, len as u64, false) { return false; }
    wenkernel_copy_from_user_asm(dst, src, len) == 0
}

/// 带长度校验的内核态 -> 用户态拷贝。
///
/// # Safety
/// `dst` 必须是可写的用户指针。
#[allow(dead_code)]
pub unsafe fn copy_to_user(dst: *mut u8, src: *const u8, len: usize) -> bool {
    if len == 0 { return true; }
    if dst.is_null() || src.is_null() || len as u64 > USER_COPY_MAX { return false; }
    let addr = dst as u64;
    if !user_range_ok(addr, len as u64, true) { return false; }
    wenkernel_copy_to_user_asm(dst, src, len) == 0
}

/// 内核自测窗口：置位期间 `user_range_ok` 放行内核高半区指针。
///
/// 内核自测在启动阶段直接调用 `handle_linux()`/`native_handle_linux()`，传入的指针是
/// 静态/栈上的内核地址，无法通过“必须位于 [USER_BASE, USER_MMAP_LIMIT)
/// 且页表带 PTE_USER”的用户指针预检。开关只由自测入口通过
/// `KernelSelftestGuard` 置位：
/// - 启动阶段尚无用户态任务，且没有任何 syscall 能写此开关；
/// - guard 的 `Drop` 保证自测退出时清除，窗口不会外泄。
static KERNEL_SELFTEST: AtomicBool = AtomicBool::new(false);

/// 当前是否处于内核自测窗口（native.rs 的拷贝助手也会查询）。
pub(crate) fn kernel_selftest_active() -> bool {
    KERNEL_SELFTEST.load(Ordering::SeqCst)
}

/// RAII：进入内核自测窗口；析构时关闭。
pub(crate) struct KernelSelftestGuard;

impl KernelSelftestGuard {
    pub(crate) fn enter() -> KernelSelftestGuard {
        KERNEL_SELFTEST.store(true, Ordering::SeqCst);
        KernelSelftestGuard
    }
}

impl Drop for KernelSelftestGuard {
    fn drop(&mut self) {
        KERNEL_SELFTEST.store(false, Ordering::SeqCst);
    }
}

/// Preflight a user buffer against the current page tables. This must only be
/// called from syscall_dispatch, not from kernel self-tests using kernel pointers.
/// 内核自测窗口激活时直接放行（见 `KERNEL_SELFTEST`）。
fn user_range_ok(addr: u64, len: u64, write: bool) -> bool {
    if kernel_selftest_active() { return true; }
    unsafe { wenkernel_user_range_valid(addr, len, write) }
}

/// 按页批量拷贝用户 C 字符串（M11 perf 轮）。
///
/// 旧实现逐字节调用 copy_from_user：每个字节 2 次跨语言 FFI + 一次完整
/// 4 级页表软件遍历，256 字节路径就是约 256 次重复验证。现按"到页边界
/// 为止"分块，每块一次范围校验 + 一次 asm 拷贝后在块内找 NUL。块从不
/// 跨页，因此块尾验证与逐字节验证的页语义完全一致（NUL 之后同页字节
/// 本就有效）。
///
/// 返回 true 表示在 out.len() 内读到 NUL（字节已拷入 out）。
unsafe fn copy_user_cstr_paged(src: u64, out: &mut [u8]) -> bool {
    const PAGE_MASK: u64 = 0xFFF;
    let mut off = 0usize;
    while off < out.len() {
        let addr = match src.checked_add(off as u64) { Some(v) => v, None => return false };
        let page_left = (PAGE_MASK + 1 - (addr & PAGE_MASK)) as usize;
        let chunk = (out.len() - off).min(page_left);
        if chunk == 0 { return false; }
        if !copy_from_user(out[off..].as_mut_ptr(), addr as *const u8, chunk) { return false; }
        if out[off..off + chunk].iter().any(|&b| b == 0) {
            return true;
        }
        off += chunk;
    }
    false
}

/// Validate a user C string without reading a byte until its page is checked.
unsafe fn validate_user_cstr(src: u64, max_len: usize) -> bool {
    let mut buf = [0u8; 256];
    let n = max_len.min(buf.len());
    if n == 0 { return false; }
    copy_user_cstr_paged(src, &mut buf[..n])
}

/// Validate argv pointers and each NUL-terminated string before C++ execve reads them.
unsafe fn validate_user_argv(argv: u64) -> bool {
    if argv == 0 { return true; }
    for i in 0..16u64 {
        let slot = match argv.checked_add(i * 8) { Some(v) => v, None => return false };
        let mut raw = [0u8; 8];
        if !copy_from_user(raw.as_mut_ptr(), slot as *const u8, raw.len()) { return false; }
        let p = u64::from_ne_bytes(raw);
        if p == 0 { return true; }
        if !validate_user_cstr(p, 128) { return false; }
    }
    false
}

/// 内核态字符串拷贝（最多 255 字节 + NUL 结尾）。返回是否成功读到 NUL。
unsafe fn copy_path(src: u64, out: &mut [u8; 256]) -> bool {
    if src == 0 { return false; }
    copy_user_cstr_paged(src, out)
}

/// 节点类型 + 权限位 -> 完整 st_mode（含 S_IF* 类型位）。
/// M10.16 起 `fill_stat` 与 `sys_statx` 共用，避免两处类型映射漂移。
fn stat_mode_full(a: &VfsAttr) -> u32 {
    match a.typ {
        NODE_DIR => 0o040000 | (a.mode & 0o7777),
        NODE_CHARDEV => 0o020000 | (a.mode & 0o7777),
        NODE_BLOCKDEV => 0o060000 | (a.mode & 0o7777),
        NODE_SYMLINK => 0o120000 | 0o777,
        NODE_SOCKET => 0o140000 | 0o777,
        NODE_FIFO => 0o010000 | (a.mode & 0o7777),
        _ => 0o100000 | (a.mode & 0o7777),
    }
}

/// 填充 x86_64 `struct stat`（144 字节）。
unsafe fn fill_stat(out: u64, a: &VfsAttr) -> bool {
    if out == 0 { return false; }
    let mut b = [0u8; 144];
    /* M36：st_dev（偏移 0，8B）是文件所属“超级块”身份。systemd 的
     * stat_is_set(st) = st->st_dev != 0 && st->st_mode != MODE_INVALID；
     * 此前这里恒 0 → stat_is_set 假 → stat_inode_same 永假 →
     * running_in_chroot() 判 /proc/1/root 与 / 不同 → 启动即报
     * "Cannot be run in a chroot() environment."。
     * 取合成 dev 1:0（major=1,minor=0 → 0x100），与 sys_statx 的 stx_dev_* 一致。 */
    b[0..8].copy_from_slice(&0x100u64.to_ne_bytes());
    b[8..16].copy_from_slice(&a.ino.to_ne_bytes());
    b[16..24].copy_from_slice(&a.nlink.to_ne_bytes());
    /* M10.4：目录改用后端报上来的真实权限位（此前恒 0755），cpio 里的
     * /tmp 1777、/root 0700 一类才不会被抹平；块设备补上 S_IFBLK。 */
    let mode = stat_mode_full(a);
    b[24..28].copy_from_slice(&mode.to_ne_bytes());
    /* M10.4：属主、设备号与三个时间戳。此前恒为 0，`ls -l` 只能显示
     * root:root 与 1970；现在 initramfs 从 cpio 头带进来的 uid/gid/mtime
     * 与 devfs 的 major/minor 能如实报告。 */
    b[28..32].copy_from_slice(&a.uid.to_ne_bytes());
    b[32..36].copy_from_slice(&a.gid.to_ne_bytes());
    b[40..48].copy_from_slice(&a.rdev.to_ne_bytes());
    b[48..56].copy_from_slice(&(a.size as i64).to_ne_bytes());
    b[56..64].copy_from_slice(&(512i64).to_ne_bytes());
    b[64..72].copy_from_slice(&(((a.size + 511) / 512) as i64).to_ne_bytes());
    b[72..80].copy_from_slice(&a.atime_sec.to_ne_bytes());
    b[80..88].copy_from_slice(&(a.atime_nsec as i64).to_ne_bytes());
    b[88..96].copy_from_slice(&a.mtime_sec.to_ne_bytes());
    b[96..104].copy_from_slice(&(a.mtime_nsec as i64).to_ne_bytes());
    b[104..112].copy_from_slice(&a.ctime_sec.to_ne_bytes());
    b[112..120].copy_from_slice(&(a.ctime_nsec as i64).to_ne_bytes());
    copy_to_user(out as *mut u8, b.as_ptr(), b.len())
}

fn align8(n: u64) -> u64 {
    (n + 7) & !7
}

/// 节点类型 -> linux_dirent64 的 d_type。
fn dtype(typ: u32) -> u8 {
    match typ {
        NODE_DIR => 4,     // DT_DIR
        NODE_CHARDEV => 2, // DT_CHR
        NODE_BLOCKDEV => 6, // DT_BLK
        NODE_FILE => 8,    // DT_REG
        NODE_SYMLINK => 10, // DT_LNK
        NODE_FIFO => 1,    // DT_FIFO
        _ => 0,            // DT_UNKNOWN
    }
}

fn sys_read(fd: u64, buf: u64, count: u64) -> i64 {
    if count == 0 { return 0; }
    /* M10.17：大 count 按 Linux 语义截断，不再返回 -EINVAL。 */
    let count = count.min(MAX_RW_COUNT);
    /* M11 perf 轮：文件路径 bounce 从 256B 提到 4KB——socket 分支已在同
     * 栈深用 4096B 缓冲，安全有据；大读写每 256B 一次 FFI + 页表预检 +
     * asm 拷贝的固定税降为 1/16。tty 仍按行截 256。 */
    let mut tmp = [0u8; 4096];
    if unsafe { wenkernel_vfs_fd_kind(fd as i64) } == KIND_CONSOLE {
        /* 控制台读每次至多一行；无数据时在内核内阻塞（可被信号打断）。 */
        let n = count.min(256u64) as usize;
        let r = unsafe { wenkernel_tty_read(tmp.as_mut_ptr(), n as u64) };
        if r < 0 { return r; }
        if r == 0 { return 0; }
        if !unsafe { copy_to_user(buf as *mut u8, tmp.as_ptr(), r as usize) } {
            return -EFAULT;
        }
        return r;
    }
    if unsafe { wenkernel_vfs_socket_id(fd as i64) } >= 0 {
        /* socket 读一次返回一个数据报/一段可用 TCP 数据，不能按文件语义
         * 循环到 count 满，否则会额外阻塞等待下一段。 */
        let mut sbuf = [0u8; 4096];
        let n = count.min(sbuf.len() as u64) as usize;
        let r = unsafe { wenkernel_vfs_read(fd as i64, sbuf.as_mut_ptr(), n as u64) };
        if r < 0 { return r; }
        if r == 0 { return 0; }
        if !unsafe { copy_to_user(buf as *mut u8, sbuf.as_ptr(), r as usize) } {
            return -EFAULT;
        }
        return r;
    }
    let mut done = 0u64;
    while done < count {
        let n = (count - done).min(tmp.len() as u64) as usize;
        let r = unsafe { wenkernel_vfs_read(fd as i64, tmp.as_mut_ptr(), n as u64) };
        if r < 0 { return if done > 0 { done as i64 } else { r }; }
        if r == 0 { break; }
        let addr = match buf.checked_add(done) { Some(v) => v, None => return if done > 0 { done as i64 } else { -EFAULT } };
        if !unsafe { copy_to_user(addr as *mut u8, tmp.as_ptr(), r as usize) } { return if done > 0 { done as i64 } else { -EFAULT }; }
        done += r as u64;
        if r < n as i64 { break; }
    }
    done as i64
}

fn sys_write(fd: u64, buf: u64, count: u64) -> i64 {
    if count == 0 { return 0; }
    let count = count.min(MAX_RW_COUNT);
    if unsafe { wenkernel_vfs_socket_id(fd as i64) } >= 0 {
        /* socket 写一次最多提交 4096B；TCP 由 socket 层分段，UDP 受 1472B
         * 限制。返回实际写入字节数，避免文件式循环写拆成多个 UDP 包。 */
        let mut sbuf = [0u8; 4096];
        let n = count.min(sbuf.len() as u64) as usize;
        if !unsafe { copy_from_user(sbuf.as_mut_ptr(), buf as *const u8, n) } {
            return -EFAULT;
        }
        return unsafe { wenkernel_vfs_write(fd as i64, sbuf.as_ptr(), n as u64) };
    }
    let mut tmp = [0u8; 4096];
    let mut done = 0u64;
    while done < count {
        let n = (count - done).min(tmp.len() as u64) as usize;
        let addr = match buf.checked_add(done) { Some(v) => v, None => return if done > 0 { done as i64 } else { -EFAULT } };
        if !unsafe { copy_from_user(tmp.as_mut_ptr(), addr as *const u8, n) } { return if done > 0 { done as i64 } else { -EFAULT }; }
        if unsafe { wenkernel_vfs_fd_kind(fd as i64) } == KIND_CONSOLE {
            let w = unsafe { wenkernel_tty_write(tmp.as_ptr(), n as u64) };
            if w < 0 { return if done > 0 { done as i64 } else { w }; }
            done += w as u64;
            if w < n as i64 { break; }
        } else {
            let w = unsafe { wenkernel_vfs_write(fd as i64, tmp.as_ptr(), n as u64) };
            if w < 0 { return if done > 0 { done as i64 } else { w }; }
            done += w as u64;
            if w < n as i64 { break; }
        }
    }
    done as i64
}

fn sys_writev(fd: u64, iov: u64, cnt: u64) -> i64 {
    if cnt == 0 {
        return 0;
    }
    if cnt > 1024 {
        return -EINVAL;
    }
    /* Linux 语义：socket 上的 writev 是「一条消息」，多个 iovec 必须合并成
     * 同一次发送；逐 iovec 调 write 会把一个数据报拆成多条（systemd 的
     * writev(uid, gid, unit_name) 用户查找消息正因此被拆坏）。 */
    if let Ok(id) = socket_id_from_fd(fd) {
        let mut tmp = [0u8; 4096];
        let mut total = 0usize;
        for i in 0..cnt {
            let slot = match iov.checked_add(i * 16) {
                Some(v) => v,
                None => return -EFAULT,
            };
            let mut ent = [0u8; 16];
            if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, ent.len()) } {
                return -EFAULT;
            }
            let base = u64::from_ne_bytes(ent[0..8].try_into().unwrap());
            let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
            if len == 0 {
                continue;
            }
            if len > (tmp.len() - total) as u64 {
                return -EMSGSIZE;
            }
            if !unsafe { copy_from_user(tmp[total..].as_mut_ptr(), base as *const u8, len as usize) } {
                return -EFAULT;
            }
            total += len as usize;
        }
        let timeout = socket_timeout(fd);
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            wenkernel_net_send(id, tmp.as_ptr(), total as u32, probe)
        });
        tcp_send_cancel_on_abort(id, r);
        return r;
    }
    let mut total: i64 = 0;
    for i in 0..cnt {
        let slot = match iov.checked_add(i * 16) { Some(v) => v, None => return if total > 0 { total } else { -EFAULT } };
        let mut ent = [0u8; 16];
        if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, ent.len()) } { return if total > 0 { total } else { -EFAULT }; }
        let base = u64::from_ne_bytes(ent[0..8].try_into().unwrap());
        let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
        let r = sys_write(fd, base, len);
        if r < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
    }
    total
}

fn sys_readv(fd: u64, iov: u64, cnt: u64) -> i64 {
    if cnt == 0 {
        return 0;
    }
    if cnt > 1024 {
        return -EINVAL;
    }
    /* socket：readv 只消费「一条消息」并按 iovec 分散写入（Linux 语义）；
     * 逐 iovec 调 read 会把多条数据报/流片段塞进同一次 readv。 */
    if let Ok(id) = socket_id_from_fd(fd) {
        let mut capacity = 0usize;
        for i in 0..cnt {
            let slot = match iov.checked_add(i * 16) {
                Some(v) => v,
                None => return -EFAULT,
            };
            let mut ent = [0u8; 16];
            if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, ent.len()) } {
                return -EFAULT;
            }
            let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
            if len > (4096 - capacity) as u64 {
                capacity = 4096;
                break;
            }
            capacity += len as usize;
        }
        if capacity == 0 {
            return 0;
        }
        let mut tmp = [0u8; 4096];
        let want = capacity.min(tmp.len());
        let mut out_len = 0u32;
        let mut src_path = [0u8; SUN_PATH_MAX];
        let mut src_len = 0u32;
        let timeout = socket_timeout(fd);
        let r = if id_is_netlink(id) {
            unsafe { wenkernel_net_nl_recv(id, tmp.as_mut_ptr(), want as u32, &mut out_len, timeout) }
        } else if id_is_unix(id) {
            recv_wait_poll(timeout, || unsafe {
                wenkernel_net_unix_recv_scm(
                    id,
                    tmp.as_mut_ptr(),
                    want as u32,
                    &mut out_len,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    1,
                    src_path.as_mut_ptr(),
                    &mut src_len,
                )
            })
        } else {
            recv_wait_poll(timeout, || unsafe {
                wenkernel_net_recv(id, tmp.as_mut_ptr(), want as u32, &mut out_len, 1)
            })
        };
        if r < 0 {
            return r;
        }
        let n = (out_len as usize).min(want);
        let mut copied = 0usize;
        for i in 0..cnt {
            if copied >= n {
                break;
            }
            let slot = match iov.checked_add(i * 16) {
                Some(v) => v,
                None => return -EFAULT,
            };
            let mut ent = [0u8; 16];
            if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, ent.len()) } {
                return -EFAULT;
            }
            let base = u64::from_ne_bytes(ent[0..8].try_into().unwrap());
            let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
            let take = (len as usize).min(n - copied);
            if take != 0 && !unsafe { copy_to_user(base as *mut u8, tmp[copied..].as_ptr(), take) } {
                return -EFAULT;
            }
            copied += take;
        }
        return n as i64;
    }
    let mut total: i64 = 0;
    for i in 0..cnt {
        let slot = match iov.checked_add(i * 16) { Some(v) => v, None => return if total > 0 { total } else { -EFAULT } };
        let mut ent = [0u8; 16];
        if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, ent.len()) } { return if total > 0 { total } else { -EFAULT }; }
        let base = u64::from_ne_bytes(ent[0..8].try_into().unwrap());
        let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
        if len == 0 {
            continue;
        }
        let r = sys_read(fd, base, len);
        if r < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
        if (r as u64) < len {
            break;
        }
    }
    total
}

/// `access(2)` / `faccessat(2)`：VFS stat 探测存在性；无 per-User 权限模型，
/// 以 root 语义放行 R/W/X（与本实现 getuid/geteuid=0 一致）。
const X_OK: u64 = 1;
const W_OK: u64 = 2;
const R_OK: u64 = 4;
/// `access(2)` / `faccessat(2)`：M10.21 起 R_OK/W_OK/X_OK 走 VFS 的 mode
/// 检查（`wenkernel_vfs_access`：root 放行、owner/group/other 段、getattr 失败
/// 保守放行）；F_OK 仍是存在性探测。
fn sys_access(path: u64, mode: u64) -> i64 {
    if mode > R_OK | W_OK | X_OK {
        return -EINVAL;
    }
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    if mode != 0 {
        return unsafe { wenkernel_vfs_access(pb.as_ptr(), mode as i32) } as i64;
    }
    let mut a = attr_zero();
    let r = unsafe { wenkernel_vfs_stat(pb.as_ptr(), &mut a) };
    if r != 0 {
        /* 桥返回负 errno；以前这里返回正数 2，musl 不把它当错误（只认
         * [-4095,-1]），于是 apk 的 faccessat 把已存在的目录判成不存在，
         * 紧接着 mkdirat 拿到 -EEXIST → "failed to prepare dirs for hook
         * scripts: File exists"。 */
        return r as i64;
    }
    0
}

/// `faccessat(2)`（269）：dirfd 支持 `AT_FDCWD` 与目录 fd（与 newfstatat 同法），
/// `flags` 只认 `AT_SYMLINK_NOFOLLOW` 与 `AT_EACCESS`（无 per-User 权限模型，
/// 两者都不改变存在性判定）。apk 用 `faccessat(root_fd, "lib/apk/exec", F_OK, 0)`
/// 判断 trigger 脚本目录，忽略 dirfd 会按 cwd 解析而查错路径。
fn sys_faccessat(dirfd: u64, path: u64, mode: u64, flags: u64) -> i64 {
    /* M36：补 AT_EMPTY_PATH（faccessat2(fd, "", W_OK, AT_EMPTY_PATH) 是
     * systemd 检查 /sys 等 O_PATH 句柄可写性的标准做法；此前 flags 校验
     * 直接 -EINVAL）。空路径由 at_resolve 按 dirfd 的路径展开。 */
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EACCESS | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    if mode > R_OK | W_OK | X_OK {
        return -EINVAL;
    }
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    /* M10.21：R/W/X 位走真实权限检查；F_OK 仍用 stat 探测（apk 依赖）。
     * AT_SYMLINK_NOFOLLOW 时按链接自身判定，不跟随末段目标。 */
    if mode != 0 {
        return unsafe {
            if flags & AT_SYMLINK_NOFOLLOW != 0 {
                wenkernel_vfs_access_nofollow(ap.as_ptr(), mode as i32)
            } else {
                wenkernel_vfs_access(ap.as_ptr(), mode as i32)
            }
        } as i64;
    }
    let mut a = attr_zero();
    let r = unsafe {
        if flags & AT_SYMLINK_NOFOLLOW != 0 {
            wenkernel_vfs_lstat(ap.as_ptr(), &mut a)
        } else {
            wenkernel_vfs_stat(ap.as_ptr(), &mut a)
        }
    };
    if r != 0 {
        return r as i64;
    }
    0
}

/// `umask(2)`：保存并返回旧值。`do_mkdir`/`sys_openat` 已用它在创建时
/// 掩码 mode（M10.13）。M13 起同一份掩码也写进任务结构（`Task.umask`），
/// 供 fork 继承与 `/proc/<pid>/status` 的 Umask 行报告。
static UMASK: AtomicU32 = AtomicU32::new(0o022);

/// 当前生效的 umask。M13 起 umask 是任务属性（fork 后各自独立、可被
/// `/proc/<pid>/status` 读到），因此有任务上下文时以任务值为准；内核
/// 自测（无任务）退回模块内的全局值。
fn current_umask() -> u32 {
    if unsafe { wenkernel_current_pid() } == 0 {
        UMASK.load(Ordering::Relaxed)
    } else {
        unsafe { wenkernel_sec_get_umask() }
    }
}

fn sys_umask(mask: u64) -> i64 {
    let m = (mask & 0o777) as u32;
    let old = UMASK.swap(m, Ordering::Relaxed);
    unsafe {
        let _ = wenkernel_sec_umask(m);
    }
    old as i64
}

/// `flock(2)`：M21 起是真实实现（锁表与冲突/拆分/合并逻辑在
/// `kernel/fs/filelock.cpp`）。op 的位定义与 Linux 一致：`LOCK_SH=1`、
/// `LOCK_EX=2`、`LOCK_NB=4`、`LOCK_UN=8`；不带 `LOCK_NB` 时阻塞等待。
/// 无 `LOCK_NB` 的独占/共享请求会睡在统一等待队列上，被信号打断返回
/// `-EINTR`，锁被别的打开文件描述占着则一直等到它释放。
/// 内核自测在 idle 上下文调用时会退化为 `-EWOULDBLOCK`（`-EAGAIN`），
/// 因为没有任何上下文能替它放锁。
fn sys_flock(fd: u64, op: u64) -> i64 {
    unsafe { wenkernel_filelock_flock(fd as i32, op as i32) as i64 }
}

/// `struct statfs`（x86_64）填充。M36 起 f_type 由调用方从真实超级块取
/// （`wenkernel_vfs_fs_magic`）；容量仍取全局 PMM 页数，`f_bsize`/`f_frsize`
/// 固定 4096，`f_namelen` 255。systemd 只用 f_type 判 proc/sysfs/cgroup2，
/// apk 只用容量判断余量。
fn fill_statfs(out: u64, magic: u64) -> i64 {
    const BLOCK: u64 = 4096;
    let total = unsafe { wenkernel_pmm_total_bytes() } / BLOCK;
    let free = unsafe { wenkernel_pmm_free_bytes() } / BLOCK;
    let mut b = [0u8; 120];
    b[0..8].copy_from_slice(&magic.to_ne_bytes());
    b[8..16].copy_from_slice(&BLOCK.to_ne_bytes());
    b[16..24].copy_from_slice(&total.to_ne_bytes());
    b[24..32].copy_from_slice(&free.to_ne_bytes());
    b[32..40].copy_from_slice(&free.to_ne_bytes());
    /* f_files/f_ffree/f_fsid 保持 0 */
    b[64..72].copy_from_slice(&255u64.to_ne_bytes());
    b[72..80].copy_from_slice(&BLOCK.to_ne_bytes());
    if !user_range_ok(out, b.len() as u64, true) {
        return -EFAULT;
    }
    if !unsafe { copy_to_user(out as *mut u8, b.as_ptr(), b.len()) } {
        return -EFAULT;
    }
    0
}

fn sys_fstatfs(fd: u64, out: u64) -> i64 {
    let mut magic = 0u64;
    let rc = unsafe { wenkernel_vfs_fd_fs_magic(fd as i64, &mut magic) };
    if rc != 0 {
        return rc as i64;
    }
    fill_statfs(out, magic)
}

fn sys_statfs(path: u64, out: u64) -> i64 {
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    let mut magic = 0u64;
    let rc = unsafe { wenkernel_vfs_fs_magic(pb.as_ptr(), &mut magic) };
    if rc != 0 {
        return rc as i64;
    }
    fill_statfs(out, magic)
}

/// `getgroups(2)`：没有任何附加组（getgid/getegid 恒 0），直接返回 0。
fn sys_getgroups(_size: u64, _list: u64) -> i64 {
    0
}

/// `mremap(2)` 最小兼容：原地缩小/等尺寸返回原地址；扩展无 MAYMOVE 实现时
/// 返回 -ENOMEM（musl/glibc malloc 会退回 mmap 重新分配，语义不破坏）。
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
fn sys_mremap(old: u64, old_size: u64, new_size: u64, flags: u64) -> i64 {
    const PAGE: u64 = 4096;
    if old == 0 || old_size == 0 || new_size == 0 {
        return -EINVAL;
    }
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED) != 0 {
        return -EINVAL;
    }
    /* MREMAP_FIXED 需要把映射搬到指定地址；当前没有 VMA 描述符，
     * 无法安全地重建文件/共享映射，明确拒绝而不是搬错。 */
    if flags & MREMAP_FIXED != 0 {
        return -EINVAL;
    }
    if (old & (PAGE - 1)) != 0 {
        return -EINVAL;
    }
    if new_size == old_size {
        return old as i64;
    }
    if new_size < old_size {
        /* 缩小：保留 [old, old+new_size)，把尾部解除映射。Linux 对
         * 非页对齐的 new_size 向上取整，这里保持一致。 */
        let keep = match new_size.checked_add(PAGE - 1) {
            Some(v) => v & !(PAGE - 1),
            None => return -EINVAL,
        };
        let old_aligned = match old_size.checked_add(PAGE - 1) {
            Some(v) => v & !(PAGE - 1),
            None => return -EINVAL,
        };
        if keep >= old_aligned {
            return old as i64;
        }
        let drop_addr = match old.checked_add(keep) {
            Some(v) => v,
            None => return -EINVAL,
        };
        let rc = unsafe { wenkernel_uspace_munmap(drop_addr, old_aligned - keep) };
        if rc != 0 {
            return rc;
        }
        return old as i64;
    }
    /* 扩大：先尝试原地扩展（匿名私有映射）。失败返回 ENOMEM，由
     * malloc 等调用方回退到 mmap+copy；不在这里做跨映射搬迁，避免
     * 把文件/共享映射复制成匿名页。 */
    let old_aligned = match old_size.checked_add(PAGE - 1) {
        Some(v) => v & !(PAGE - 1),
        None => return -EINVAL,
    };
    let new_aligned = match new_size.checked_add(PAGE - 1) {
        Some(v) => v & !(PAGE - 1),
        None => return -EINVAL,
    };
    let rc = unsafe { wenkernel_uspace_mremap_extend(old, old_aligned, new_aligned) };
    if rc == 0 {
        old as i64
    } else {
        rc
    }
}

/// 睡眠到绝对 uptime 纳秒：自旋 + 让出 CPU（定时器中断推进 uptime）。
/// M8.8：可中断睡眠——出现待递送信号时以 -EINTR 返回（由返回路径递送）。
fn sleep_until_ns(end_ns: u128) -> i64 {
    let freq = unsafe { wenkernel_timer_frequency() } as u128;
    if freq == 0 {
        return -ENOSYS;
    }
    loop {
        if unsafe { wenkernel_signal_deliverable() } != 0 {
            return -4; /* -EINTR */
        }
        let ticks = unsafe { wenkernel_uptime_ticks() } as u128;
        let now_ns = (ticks * 1_000_000_000u128) / freq;
        if now_ns >= end_ns {
            return 0;
        }
        /* 真睡眠到目标时刻。不能 sched_yield 忙轮询：pick_next 返回自己时
         * schedule() 走短路分支，既不切栈也不恢复 IF，调用方陷在 syscall
         * 入口的 cli 上下文里会永久挡住时钟中断。向上取整到 1 tick，
         * 避免 0 被 task_sleep_ticks 当成无操作。 */
        let remain = end_ns - now_ns;
        let remain_ticks = ((remain * freq) + 999_999_999u128) / 1_000_000_000u128;
        unsafe { wenkernel_task_sleep_ticks(remain_ticks.max(1).min(u64::MAX as u128) as u64) };
    }
}

/// `nanosleep(2)`：请求相对延时，rem 缓冲不需要补给（从不被信号打断）。
fn sys_nanosleep(req: u64) -> i64 {
    if req == 0 {
        return -EFAULT;
    }
    let mut ts = [0u8; 16];
    if !unsafe { copy_from_user(ts.as_mut_ptr(), req as *const u8, ts.len()) } { return -EFAULT; }
    let sec = i64::from_ne_bytes(ts[0..8].try_into().unwrap());
    let nsec = i64::from_ne_bytes(ts[8..16].try_into().unwrap());
    if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
        return -EINVAL;
    }
    let freq = unsafe { wenkernel_timer_frequency() } as u128;
    if freq == 0 {
        return -ENOSYS;
    }
    let now_ns = ((unsafe { wenkernel_uptime_ticks() } as u128) * 1_000_000_000u128) / freq;
    let total = (sec as u128) * 1_000_000_000u128 + nsec as u128;
    sleep_until_ns(now_ns + total)
}

/// ---- M10.26：ITIMER_REAL（SIGALRM） ----

/// sec/usec 换算成 ticks；全零输入返回 0（表示无/取消）。非零值至少 1 tick。
fn itimer_to_ticks(sec: u64, usec: u64, freq: u64) -> u64 {
    if sec == 0 && usec == 0 {
        return 0;
    }
    let t = (sec as u128) * (freq as u128)
        + ((usec as u128) * (freq as u128)) / 1_000_000u128;
    if t > u64::MAX as u128 {
        u64::MAX
    } else {
        t.max(1) as u64
    }
}

/// ticks 剩余量换算回 (sec, usec)。
fn itimer_ticks_to_time(ticks: u64, freq: u64) -> (u64, u64) {
    if ticks == 0 || freq == 0 {
        return (0, 0);
    }
    let ns = (ticks as u128) * 1_000_000_000u128 / (freq as u128);
    let sec = ns / 1_000_000_000u128;
    let usec = (ns % 1_000_000_000u128) / 1_000u128;
    (sec.min(u64::MAX as u128) as u64, usec as u64)
}

/// 把当前任务 itimer 的剩余时间写进 32 字节 struct itimerval 缓冲。
fn itimer_fill_remaining(buf: *mut u8) -> bool {
    let mut deadline: u64 = 0;
    let mut interval: u64 = 0;
    if unsafe { wenkernel_itimer_get(0, &mut deadline, &mut interval) } != 0 {
        return false;
    }
    let (vsec, vusec) = if deadline == 0 {
        (0u64, 0u64)
    } else {
        let now = unsafe { wenkernel_uptime_ticks() };
        let left = deadline.saturating_sub(now);
        itimer_ticks_to_time(left, unsafe { wenkernel_timer_frequency() })
    };
    let (isec, iusec) = itimer_ticks_to_time(
        interval,
        unsafe { wenkernel_timer_frequency() },
    );
    let mut out = [0u8; 32];
    /* Linux 布局：it_interval 在前（offset 0），it_value 在后（offset 16）。 */
    out[0..8].copy_from_slice(&isec.to_ne_bytes());
    out[8..16].copy_from_slice(&iusec.to_ne_bytes());
    out[16..24].copy_from_slice(&vsec.to_ne_bytes());
    out[24..32].copy_from_slice(&vusec.to_ne_bytes());
    unsafe { copy_to_user(buf, out.as_ptr(), out.len()) }
}

/// `alarm(2)`：单次 ITIMER_REAL。返回旧定时器剩余秒（Linux 语义）。
fn sys_alarm(seconds: u64) -> i64 {
    if seconds > (u64::MAX / 1000) {
        return -EINVAL;
    }
    /* 先取旧剩余（设置会覆盖）。 */
    let mut old_left: (u64, u64) = (0, 0);
    {
        let mut deadline: u64 = 0;
        let mut interval: u64 = 0;
        if unsafe { wenkernel_itimer_get(0, &mut deadline, &mut interval) } == 0 && deadline != 0 {
            let now = unsafe { wenkernel_uptime_ticks() };
            let left = deadline.saturating_sub(now);
            old_left = itimer_ticks_to_time(left, unsafe { wenkernel_timer_frequency() });
        }
    }
    let freq = unsafe { wenkernel_timer_frequency() };
    if freq == 0 {
        return 0;
    }
    let deadline = if seconds == 0 {
        0
    } else {
        unsafe { wenkernel_uptime_ticks() }.saturating_add((seconds as u128 * freq as u128).min(u64::MAX as u128) as u64)
    };
    if unsafe { wenkernel_itimer_set(0, deadline, 0) } != 0 {
        return -EINVAL;
    }
    old_left.0.min(i64::MAX as u64) as i64
}

/// `setitimer(2)`：只支持 ITIMER_REAL(0)。new=nullptr 时不改变定时器
/// （只读取）；value 全零表示取消。old 缓冲回填旧剩余（32B itimerval）。
fn sys_setitimer(which: u64, new: u64, old: u64) -> i64 {
    if which != 0 {
        return -EINVAL; /* ITIMER_VIRTUAL/ITIMER_PROF 未实现 */
    }
    if old != 0 && !itimer_fill_remaining(old as *mut u8) {
        return -EFAULT;
    }
    if new == 0 {
        return 0;
    }
    let mut iv = [0u8; 32];
    if !unsafe { copy_from_user(iv.as_mut_ptr(), new as *const u8, iv.len()) } {
        return -EFAULT;
    }
    /* Linux struct itimerval 布局：it_interval 在前（offset 0），
     * it_value 在后（offset 16）；不要弄反。 */
    let isec = u64::from_ne_bytes(iv[0..8].try_into().unwrap());
    let iusec = u64::from_ne_bytes(iv[8..16].try_into().unwrap());
    let vsec = u64::from_ne_bytes(iv[16..24].try_into().unwrap());
    let vusec = u64::from_ne_bytes(iv[24..32].try_into().unwrap());
    if vusec >= 1_000_000 || iusec >= 1_000_000 {
        return -EINVAL;
    }
    let freq = unsafe { wenkernel_timer_frequency() };
    if freq == 0 {
        return -ENOSYS;
    }
    let value_ticks = itimer_to_ticks(vsec, vusec, freq);
    let interval_ticks = itimer_to_ticks(isec, iusec, freq);
    let deadline = if value_ticks == 0 {
        0
    } else {
        unsafe { wenkernel_uptime_ticks() }.saturating_add(value_ticks)
    };
    if unsafe { wenkernel_itimer_set(0, deadline, interval_ticks) } != 0 {
        return -EINVAL;
    }
    0
}

/// `getitimer(2)`：回填 32B itimerval（value=剩余，interval=周期）。
fn sys_getitimer(which: u64, curr: u64) -> i64 {
    if which != 0 {
        return -EINVAL;
    }
    if curr == 0 {
        return -EFAULT;
    }
    if !itimer_fill_remaining(curr as *mut u8) {
        return -EFAULT;
    }
    0
}

/// `clock_nanosleep(2)`：支持相对（flags=0）与绝对（flags=1，TIMER_ABSTIME）；
/// 时钟只接受本实现能给出的一致基准的 0..3。
const TIMER_ABSTIME: i64 = 1;
fn sys_clock_nanosleep(clk: u64, flags: u64, req: u64) -> i64 {
    if clk > 3 {
        return -EINVAL;
    }
    if flags > 1 {
        return -EINVAL;
    }
    if req == 0 {
        return -EFAULT;
    }
    let mut ts = [0u8; 16];
    if !unsafe { copy_from_user(ts.as_mut_ptr(), req as *const u8, ts.len()) } { return -EFAULT; }
    let sec = i64::from_ne_bytes(ts[0..8].try_into().unwrap());
    let nsec = i64::from_ne_bytes(ts[8..16].try_into().unwrap());
    if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
        return -EINVAL;
    }
    let freq = unsafe { wenkernel_timer_frequency() } as u128;
    if freq == 0 {
        return -ENOSYS;
    }
    let now_ns = ((unsafe { wenkernel_uptime_ticks() } as u128) * 1_000_000_000u128) / freq;
    let req_ns = (sec as u128) * 1_000_000_000u128 + nsec as u128;
    let target = if (flags as i64) == TIMER_ABSTIME {
        req_ns
    } else {
        now_ns + req_ns
    };
    sleep_until_ns(target)
}

fn sys_close(fd: u64) -> i64 {
    /* 0/1/2 也是普通 fd：`close(0)` 必须真的释放槽位，之后 `open()` 才能
     * 拿回 0（POSIX 最小空闲 fd）。busybox ash 给后台作业重定向 stdin 就是
     * `close(0); open("/dev/null") != 0 -> 报错`；此前这里对 0..2 直接返回
     * 成功而不关闭，导致每个 `( ... ) &` 都失败。 */
    unsafe { wenkernel_vfs_close(fd as i64) }
}

fn sys_lseek(fd: u64, off: u64, whence: u64) -> i64 {
    unsafe { wenkernel_vfs_lseek(fd as i64, off as i64, whence as i64) }
}

fn sys_open(path: u64, flags: u64, mode: u64) -> i64 {
    /* open(2) 是 openat(AT_FDCWD, ...) 的别名。这里必须传 AT_FDCWD 而非 0：
     * at_resolve 对相对路径会用 dirfd 查打开的目录 fd，传 0 会落到 fd 0
     * （console，非 KIND_FILE）→ wenkernel_vfs_fd_path 返 -EBADF，导致所有相对
     * 路径 open 失败（绝对路径因 at_resolve 先判 '/' 短路而侥幸正常）。
     * musl 的 open() 在 x86_64 上走 SYS_open，正中此路径。 */
    sys_openat(AT_FDCWD, path, flags, mode)
}

/// fcntl：F_GETFL/F_SETFL 落到 VFS FileObj.flags，支持 O_NONBLOCK；
/// F_DUPFD/F_DUPFD_CLOEXEC 走 VFS 复制（CLOEXEC 位内核无 exec 语义，忽略）。
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
/// M21：咨询记录锁（uapi/linux/fcntl.h 的 F_GETLK/F_SETLK/F_SETLKW 与三个
/// OFD 变体）。语义与属主规则见 kernel/fs/filelock.h。
const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_OFD_GETLK: u64 = 36;
const F_OFD_SETLK: u64 = 37;
const F_OFD_SETLKW: u64 = 38;
const F_DUPFD_CLOEXEC: u64 = 1030;
/// M16.1：memfd 密封（uapi/linux/fcntl.h）。
const F_ADD_SEALS: u64 = 1033;
const F_GET_SEALS: u64 = 1034;
const O_LARGEFILE: i64 = 0x8000;
const O_NONBLOCK: i64 = 0x800;

/// `struct flock`（x86_64）：l_type i16 @0、l_whence i16 @2、l_start i64 @8、
/// l_len i64 @16、l_pid i32 @24，共 32 字节。l_len == 0 表示「到文件尾」。
const FLOCK_SIZE: u64 = 32;

/// 读用户态的 `struct flock`。返回 (l_type, l_whence, l_start, l_len)。
fn flock_read(arg: u64, write: bool) -> Option<(i16, i16, i64, i64)> {
    if arg == 0 || !user_range_ok(arg, FLOCK_SIZE, write) {
        return None;
    }
    let mut b = [0u8; 32];
    if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, 32) } {
        return None;
    }
    Some((
        i16::from_ne_bytes([b[0], b[1]]),
        i16::from_ne_bytes([b[2], b[3]]),
        i64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        i64::from_ne_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
    ))
}

fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            if (arg as i64) < 0 {
                return -EINVAL;
            }
            let nfd = unsafe { wenkernel_vfs_dup_from(fd as i64, arg as i64) };
            if nfd >= 0 && cmd == F_DUPFD_CLOEXEC {
                let rc = unsafe { wenkernel_vfs_fd_set_cloexec(nfd, 1) };
                if rc < 0 {
                    unsafe { wenkernel_vfs_close(nfd) };
                    return rc;
                }
            }
            nfd
        }
        F_GETFL => {
            let flags = unsafe { wenkernel_vfs_getfl(fd as i64) };
            if flags < 0 {
                flags
            } else {
                flags | O_LARGEFILE
            }
        }
        F_SETFL => unsafe { wenkernel_vfs_setfl(fd as i64, arg) },
        F_ADD_SEALS => {
            /* 只接受已定义的 seal 位；F_SEAL_FUTURE_WRITE 与 F_SEAL_WRITE
             * 互斥（同时给按 EINVAL 处理，与 Linux 一致）。 */
            const KNOWN: u64 = 0x1F;
            if arg & !KNOWN != 0 {
                return -EINVAL;
            }
            if (arg & 0x8) != 0 && (arg & 0x10) != 0 {
                return -EINVAL;
            }
            unsafe { wenkernel_vfs_add_seals(fd as i64, arg as u32) as i64 }
        }
        F_GET_SEALS => unsafe { wenkernel_vfs_get_seals(fd as i64) as i64 },
        F_GETLK | F_OFD_GETLK => {
            let ofd: i32 = if cmd == F_OFD_GETLK { 1 } else { 0 };
            let Some((ty, wh, start, len)) = flock_read(arg, true) else {
                return -EFAULT;
            };
            let mut out_type: i32 = 0;
            let mut out_start: i64 = 0;
            let mut out_len: i64 = 0;
            let mut out_pid: i32 = 0;
            let rc = unsafe {
                wenkernel_filelock_getlk(
                    fd as i32,
                    ty as i32,
                    wh as i32,
                    start,
                    len,
                    ofd,
                    &mut out_type,
                    &mut out_start,
                    &mut out_len,
                    &mut out_pid,
                )
            };
            if rc != 0 {
                return rc as i64;
            }
            /* 回写整条 struct flock：命中区间一律折算成 SEEK_SET 绝对偏移，
             * 未命中时 linux 只保证 l_type == F_UNLCK。 */
            let mut b = [0u8; 32];
            b[0..2].copy_from_slice(&(out_type as i16).to_ne_bytes());
            b[2..4].copy_from_slice(&0i16.to_ne_bytes());
            b[8..16].copy_from_slice(&out_start.to_ne_bytes());
            b[16..24].copy_from_slice(&out_len.to_ne_bytes());
            b[24..28].copy_from_slice(&out_pid.to_ne_bytes());
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), 32) } {
                return -EFAULT;
            }
            0
        }
        F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW => {
            let ofd: i32 = if cmd == F_OFD_SETLK || cmd == F_OFD_SETLKW { 1 } else { 0 };
            let wait: i32 = if cmd == F_SETLKW || cmd == F_OFD_SETLKW { 1 } else { 0 };
            let Some((ty, wh, start, len)) = flock_read(arg, false) else {
                return -EFAULT;
            };
            unsafe {
                wenkernel_filelock_setlk(fd as i32, ty as i32, wh as i32, start, len, ofd, wait)
                    as i64
            }
        }
        F_GETFD => unsafe { wenkernel_vfs_fd_get_cloexec(fd as i64) },
        F_SETFD => unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, (arg & 1) as i32) },
        _ => -EINVAL,
    }
}

fn socket_timeout(fd: u64) -> u32 {
    let flags = unsafe { wenkernel_vfs_getfl(fd as i64) };
    if flags >= 0 && (flags & O_NONBLOCK) != 0 {
        0
    } else {
        5_000_000
    }
}

/// M10.27：INET 阻塞收包的可中断等待。syscall 入口全程 cli
/// （syscall_entry.asm），期间定时器中断被屏蔽、`timer_ticks()` 停涨；
/// 原先 C 层一次自旋 5M 次 poll 的等待方式让 ITIMER_REAL/SIGALRM 的
/// 绝对 deadline 永不到期（busybox ping 首包后断流的根因）。
/// 这里改成外层循环：每次单次试探（timeout=1 → -EAGAIN）→ 检查待递送
/// 信号（-EINTR，返回路径递送）→ 真睡眠 1 tick，额度（polls）耗尽才
/// -ETIMEDOUT。注意不能只 `sched_yield`：`pick_next` 返回自己时
/// `schedule()` 走短路分支，既不切栈也不恢复 IF，调用方会一直待在
/// syscall 入口的 cli 上下文里，把时钟中断永久挡在 LAPIC IRR 中。
/// 与 `sleep_until_ns` 同一等待语义。
fn recv_wait_poll(timeout: u32, mut try_once: impl FnMut() -> i64) -> i64 {
    if timeout == 0 {
        return try_once();
    }
    let mut polled: u32 = 0;
    loop {
        if unsafe { wenkernel_signal_deliverable() } != 0 {
            return -4; /* -EINTR */
        }
        /* M26：先推进一次协议栈。raw/UDP/TCP 的入包只在 net::poll 里从设备
         * 环取出，光试探队列永远看不到刚到的那一帧。 */
        unsafe { wenkernel_net_poll_once() };
        /* 世代号必须在"推进 + 试探"之后读：net_poll_once 自己会递增世代，
         * 读早了 poll_block 立刻返回，退化成忙循环。 */
        let generation = unsafe { wenkernel_poll_gen() };
        let r = try_once();
        if r != -EAGAIN {
            return r;
        }
        polled += 1;
        if polled >= timeout {
            return -ETIMEDOUT;
        }
        /* 真正阻塞而不是固定睡满 1 tick：net/link.cpp 的 deliver() 收到帧后
         * 会 poll_signal，ping 的 RTT 因此是真实往返而不是 10 ms 的整数倍。 */
        let _ = unsafe { wenkernel_poll_block(generation, 1) };
    }
}

/// M10.29：发送族等待被 -EINTR/-ETIMEDOUT 中止时清 TCP 续传游标
/// （C 层 send_resume），防止用户下次 send 从旧偏移续传跳字节。
/// 仅对 TCP 句柄段生效；unix/udp/raw 在此直接跳过（C 桥本身也会静默
/// 忽略，这里省一次无谓的 FFI 调用）。
fn tcp_send_cancel_on_abort(id: i64, r: i64) {
    if id_is_tcp(id) && (r == -EINTR || r == -ETIMEDOUT) {
        unsafe { wenkernel_net_tcp_send_cancel(id) };
    }
}

/// M22：`/dev/ptmx` 与 `/dev/pts/N` 的 open 特判。
///
/// VFS 的 `InodeOps` 没有 open 回调，后端拿不到 fd，因此无法在 devfs 侧
/// 为每次 open 创建独立实例（`/dev/ptmx` 是单一 inode，每次 open 必须
/// 得到一对新的 pty）。这里在路径解析之后、进 VFS 之前接管。
///
/// 返回 `Some(rc)` 表示已处理（fd 或负 errno），`None` 表示走普通路径。
fn pty_open_special(path: &[u8], flags: u64) -> Option<i64> {
    let name = match path.iter().position(|&b| b == 0) {
        Some(n) => &path[..n],
        None => path,
    };
    let mut is_master = false;
    let mut slave_no: i32 = -1;
    if name == b"/dev/ptmx" || name == b"/dev/pts/ptmx" {
        is_master = true;
    } else if let Some(rest) = name.strip_prefix(b"/dev/pts/") {
        if rest.is_empty() || rest.len() > 3 {
            return None;
        }
        let mut v: i32 = 0;
        for &c in rest {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as i32;
        }
        slave_no = v;
    } else {
        return None;
    }

    /* pty 恒为 O_RDWR；O_NONBLOCK 透传（VFS 的 flags 只用来驱动读写阻塞
     * 行为），O_NOCTTY/O_CLOEXEC 由调用方自己维护。 */
    let mut vfs_flags: u32 = 2; /* O_RDWR */
    if flags & (O_NONBLOCK as u64) != 0 {
        vfs_flags |= 0x800;
    }
    let mut fd: i32 = -1;
    if is_master {
        let slot = unsafe { wenkernel_pty_alloc() };
        if slot < 0 {
            return Some(slot);
        }
        let rc = unsafe { wenkernel_vfs_pty_alloc(slot as i32, 1, vfs_flags, &mut fd) };
        if rc < 0 {
            let _ = unsafe { wenkernel_pty_release(slot as i32, 1) };
            return Some(rc as i64);
        }
    } else {
        if unsafe { wenkernel_pty_used(slave_no) } == 0 {
            return Some(-ENOENT);
        }
        let rc = unsafe { wenkernel_pty_acquire(slave_no, 0) };
        if rc < 0 {
            return Some(rc);
        }
        let rc2 = unsafe { wenkernel_vfs_pty_alloc(slave_no, 0, vfs_flags, &mut fd) };
        if rc2 < 0 {
            let _ = unsafe { wenkernel_pty_release(slave_no, 0) };
            return Some(rc2 as i64);
        }
    }
    Some(fd as i64)
}

fn sys_openat(dirfd: u64, path: u64, flags: u64, mode: u64) -> i64 {
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    /* M22：pty 主/从设备走匿名 fd 路径。 */
    let fd = if let Some(rc) = pty_open_special(&ap, flags) {
        rc
    } else {
        /* O_CREAT 时 mode 按进程 umask 掩码后传给 VFS（Linux 语义；
         * 非 O_CREAT 时 C++ 侧会忽略 mode）。 */
        let mode = mode & !(current_umask() as u64);
        unsafe { wenkernel_vfs_open(ap.as_ptr(), flags, mode) }
    };
    if fd >= 0 {
        if flags & O_CLOEXEC != 0 {
            let rc = unsafe { wenkernel_vfs_fd_set_cloexec(fd, 1) };
            if rc < 0 {
                unsafe { wenkernel_vfs_close(fd) };
                return rc;
            }
        }
        if let Some(vt) = fd_vt_index_opt(fd as u64) {
            /* M24：打开 /dev/ttyN 就把该 VT 绑成任务的默认控制台。这一步与
             * "取控制终端"解耦：login 打 issue、子进程继承 console 占位 fd
             * 这类路径不满足 pgid==sid，若只在会话 leader 分支绑定，它们的
             * 输出会全部落到 tty1（多个 tty 的 banner 叠在同一屏）。 */
            unsafe { wenkernel_vt_bind(vt) };
            if flags & 0x100 /* O_NOCTTY */ == 0 {
                unsafe { wenkernel_vt_maybe_set_controlling(vt) };
            }
        }
    }
    fd
}

fn sys_fstat(fd: u64, statbuf: u64) -> i64 {
    let mut a = attr_zero();
    let r = unsafe { wenkernel_vfs_fstat(fd as i64, &mut a) };
    if r != 0 {
        return r as i64;
    }
    if !unsafe { fill_stat(statbuf, &a) } { return -EFAULT; }
    0
}

/// `newfstatat(2)`：`dirfd` 支持 `AT_FDCWD` 与打开的目录 fd。`flags` 认
/// `AT_SYMLINK_NOFOLLOW`（musl 的 `lstat` 就是 `newfstatat` 带这个标志），
/// 置位时末段符号链接报告链接自身；`AT_EMPTY_PATH`（path 为空字符串）时
/// 改按 `dirfd` 做 fstat（Linux 语义，coreutils/glibc 的 fstat 走这条）；
/// 其余标志返回 -EINVAL。
fn sys_newfstatat(dirfd: u64, path: u64, statbuf: u64, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT) != 0 {
        return -EINVAL;
    }
    /* AT_EMPTY_PATH + 空路径：直接 stat dirfd 指向的对象。 */
    if flags & AT_EMPTY_PATH != 0 {
        if is_at_fdcwd(dirfd) {
            return -EINVAL; /* Linux：AT_FDCWD 时必须是空 flags，这里不合法 */
        }
        let mut a = attr_zero();
        let r = unsafe { wenkernel_vfs_fstat(dirfd as i64, &mut a) };
        if r != 0 {
            return r as i64;
        }
        if !unsafe { fill_stat(statbuf, &a) } { return -EFAULT; }
        return 0;
    }
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    let mut a = attr_zero();
    let r = unsafe {
        if flags & AT_SYMLINK_NOFOLLOW != 0 {
            wenkernel_vfs_lstat(ap.as_ptr(), &mut a)
        } else {
            wenkernel_vfs_stat(ap.as_ptr(), &mut a)
        }
    };
    if r != 0 {
        return r as i64;
    }
    if !unsafe { fill_stat(statbuf, &a) } { return -EFAULT; }
    0
}

/// `lstat(2)`（旧号 6）：语义同 `newfstatat(AT_SYMLINK_NOFOLLOW)`。
/// musl 不发这个号（它走 262），保留给 glibc 静态程序与调试用途。
fn sys_lstat(path: u64, buf: u64) -> i64 {
    sys_newfstatat(AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW)
}

fn sys_getdents64(fd: u64, buf: u64, count: u64) -> i64 {
    if buf == 0 {
        return -EFAULT;
    }
    let mut off: u64 = 0;
    // getdents64 游标持久化在 fd 的 file offset（readdir 位置），EOF 时归还 0
    let mut index: u64 = unsafe { wenkernel_vfs_file_getoff(fd as i64) };
    loop {
        let mut name = [0u8; 64];
        let mut ino: u64 = 0;
        let mut ty: u32 = 0;
        let r =
            unsafe { wenkernel_vfs_getdents(fd as i64, index, name.as_mut_ptr(), &mut ino, &mut ty) };
        if r != 0 {
            if off == 0 {
                // 目录读完：EOF
                unsafe { wenkernel_vfs_file_setoff(fd as i64, 0) };
                return 0;
            }
            // 已填若干条目但目录未尽：保存游标供下次继续
            unsafe { wenkernel_vfs_file_setoff(fd as i64, index) };
            break;
        }
        let namelen = name.iter().position(|&c| c == 0).unwrap_or(name.len()) as u64;
        let reclen = align8(19 + namelen + 1);
        if off + reclen > count {
            // 缓冲装不下下一条：保存游标，下次调用从该条继续
            unsafe { wenkernel_vfs_file_setoff(fd as i64, index) };
            break;
        }
        let mut entry = [0u8; 256];
        if reclen as usize > entry.len() { return if off == 0 { -EINVAL } else { off as i64 }; }
        entry[0..8].copy_from_slice(&ino.to_ne_bytes());
        entry[8..16].copy_from_slice(&(index as i64).to_ne_bytes());
        entry[16..18].copy_from_slice(&(reclen as u16).to_ne_bytes());
        entry[18] = dtype(ty);
        entry[19..19 + namelen as usize].copy_from_slice(&name[..namelen as usize]);
        let dst = match buf.checked_add(off) { Some(v) => v, None => return -EFAULT };
        if !unsafe { copy_to_user(dst as *mut u8, entry.as_ptr(), reclen as usize) } { return if off == 0 { -EFAULT } else { off as i64 }; }
        off += reclen;
        index += 1;
    }
    off as i64
}

fn sys_brk(newbrk: u64) -> i64 {
    unsafe { wenkernel_uspace_brk(newbrk) }
}

fn sys_mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, offset: u64) -> i64 {
    if len == 0 {
        return -EINVAL;
    }
    unsafe { wenkernel_uspace_mmap(addr, len, prot, flags, fd, offset) }
}

/// pread64：从 fd 的 offset 读入用户缓冲，不改变文件位置（musl ld.so 读 phdr 用）。
fn sys_pread64(fd: u64, buf: u64, count: u64, offset: u64) -> i64 {
    if offset > i64::MAX as u64 {
        return -EINVAL;
    }
    if count == 0 {
        return 0;
    }
    if buf == 0 {
        return -EFAULT;
    }
    let saved = unsafe { wenkernel_vfs_file_getoff(fd as i64) };
    let mut total: u64 = 0;
    let mut chunk = [0u8; 4096];
    while total < count {
        let want = core::cmp::min(count - total, chunk.len() as u64);
        let current_offset = match offset.checked_add(total) {
            Some(v) if v <= i64::MAX as u64 => v,
            _ => {
                unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
                return if total > 0 { total as i64 } else { -EINVAL };
            }
        };
        let s = unsafe { wenkernel_vfs_lseek(fd as i64, current_offset as i64, 0) };
        if s < 0 {
            unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
            return if total > 0 { total as i64 } else { s };
        }
        let n = unsafe { wenkernel_vfs_read(fd as i64, chunk.as_mut_ptr(), want) };
        if n < 0 {
            unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
            return if total > 0 { total as i64 } else { n };
        }
        if n == 0 {
            break;
        }
        if !unsafe { copy_to_user((buf + total) as *mut u8, chunk.as_ptr(), n as usize) } {
            unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
            return -EFAULT;
        }
        total += n as u64;
        if (n as u64) < want {
            break;
        }
    }
    unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
    total as i64
}

/* ---------------------------------------------------------------------------
 * M10.16：现代工具链面（sendfile/copy_file_range/statx/fallocate/sync*）。
 * 全部在 VFS 层做 4 KiB 循环拷贝，没有页缓存直通或 splice 语义。
 * ------------------------------------------------------------------------- */

/// 从 `fd` 的 `pos` 位置读入 `buf`（显式 lseek，调用者负责恢复游标）。
unsafe fn fd_read_at(fd: u64, pos: u64, buf: &mut [u8]) -> i64 {
    if pos > i64::MAX as u64 { return -EINVAL; }
    let s = wenkernel_vfs_lseek(fd as i64, pos as i64, 0);
    if s < 0 { return s; }
    wenkernel_vfs_read(fd as i64, buf.as_mut_ptr(), buf.len() as u64)
}

/// 向 `fd` 的 `pos` 位置写入 `buf`（显式 lseek）。
unsafe fn fd_write_at(fd: u64, pos: u64, buf: &[u8]) -> i64 {
    if pos > i64::MAX as u64 { return -EINVAL; }
    let s = wenkernel_vfs_lseek(fd as i64, pos as i64, 0);
    if s < 0 { return s; }
    wenkernel_vfs_write(fd as i64, buf.as_ptr(), buf.len() as u64)
}

/// `sendfile(2)`（40）：`in_fd` -> `out_fd` 的内核内拷贝。
/// `offset` 非 NULL 时从该偏移读、结束后写回新偏移且不改 `in_fd` 游标；
/// NULL 时沿用并推进 `in_fd` 游标。`out_fd` 走 VFS 写路径（socket 也可）。
/// fd 是否可用交给 VFS 判（0..2 在 close 之后可以重新指向普通文件）。
fn sys_sendfile(out_fd: u64, in_fd: u64, offset: u64, count: u64) -> i64 {
    if count == 0 { return 0; }
    let explicit = offset != 0;
    let mut ob = [0u8; 8];
    let saved = unsafe { wenkernel_vfs_file_getoff(in_fd as i64) };
    let mut pos = saved;
    if explicit {
        if !unsafe { copy_from_user(ob.as_mut_ptr(), offset as *const u8, 8) } {
            return -EFAULT;
        }
        pos = u64::from_ne_bytes(ob);
    }
    if pos > i64::MAX as u64 { return -EINVAL; }
    let mut total: u64 = 0;
    let mut chunk = [0u8; 4096];
    while total < count {
        let want = core::cmp::min(count - total, chunk.len() as u64) as usize;
        let n = unsafe { fd_read_at(in_fd, pos, &mut chunk[..want]) };
        if n < 0 {
            unsafe { wenkernel_vfs_file_setoff(in_fd as i64, saved) };
            return if total > 0 { total as i64 } else { n };
        }
        if n == 0 { break; }
        let w = unsafe { wenkernel_vfs_write(out_fd as i64, chunk.as_ptr(), n as u64) };
        if w < 0 {
            unsafe { wenkernel_vfs_file_setoff(in_fd as i64, saved) };
            return if total > 0 { total as i64 } else { w };
        }
        total += w as u64;
        pos += w as u64;
        if w < n { break; }
    }
    if explicit {
        unsafe { wenkernel_vfs_file_setoff(in_fd as i64, saved) };
        ob = pos.to_ne_bytes();
        if !unsafe { copy_to_user(offset as *mut u8, ob.as_ptr(), 8) } {
            return -EFAULT;
        }
    } else {
        unsafe { wenkernel_vfs_file_setoff(in_fd as i64, pos) };
    }
    total as i64
}

/// `copy_file_range(2)`（326）：两个 fd 之间的 4 KiB 循环拷贝。
/// `off_in`/`off_out` 非 NULL 时用显式偏移并在结束后写回；NULL 时沿用
/// 各自的文件游标。`flags` 必须为 0（Linux 当前也只接受 0）。
fn sys_copy_file_range(
    fd_in: u64,
    off_in: u64,
    fd_out: u64,
    off_out: u64,
    len: u64,
    flags: u64,
) -> i64 {
    if flags != 0 { return -EINVAL; }
    if fd_in < 3 || fd_out < 3 { return -EINVAL; }
    if len == 0 { return 0; }
    let saved_in = unsafe { wenkernel_vfs_file_getoff(fd_in as i64) };
    let saved_out = unsafe { wenkernel_vfs_file_getoff(fd_out as i64) };
    let mut ib = [0u8; 8];
    let mut ob = [0u8; 8];
    let mut pin = saved_in;
    let mut pout = saved_out;
    if off_in != 0 {
        if !unsafe { copy_from_user(ib.as_mut_ptr(), off_in as *const u8, 8) } {
            return -EFAULT;
        }
        pin = u64::from_ne_bytes(ib);
    }
    if off_out != 0 {
        if !unsafe { copy_from_user(ob.as_mut_ptr(), off_out as *const u8, 8) } {
            return -EFAULT;
        }
        pout = u64::from_ne_bytes(ob);
    }
    if pin > i64::MAX as u64 || pout > i64::MAX as u64 { return -EINVAL; }
    let mut total: u64 = 0;
    let mut chunk = [0u8; 4096];
    while total < len {
        let want = core::cmp::min(len - total, chunk.len() as u64) as usize;
        let n = unsafe { fd_read_at(fd_in, pin, &mut chunk[..want]) };
        if n < 0 {
            unsafe {
                wenkernel_vfs_file_setoff(fd_in as i64, saved_in);
                wenkernel_vfs_file_setoff(fd_out as i64, saved_out);
            }
            return if total > 0 { total as i64 } else { n };
        }
        if n == 0 { break; }
        let w = unsafe { fd_write_at(fd_out, pout, &chunk[..n as usize]) };
        if w < 0 {
            unsafe {
                wenkernel_vfs_file_setoff(fd_in as i64, saved_in);
                wenkernel_vfs_file_setoff(fd_out as i64, saved_out);
            }
            return if total > 0 { total as i64 } else { w };
        }
        total += w as u64;
        pin += n as u64;
        pout += w as u64;
        if w < n { break; }
    }
    unsafe {
        if off_in != 0 { wenkernel_vfs_file_setoff(fd_in as i64, saved_in); } else { wenkernel_vfs_file_setoff(fd_in as i64, pin); }
        if off_out != 0 { wenkernel_vfs_file_setoff(fd_out as i64, saved_out); } else { wenkernel_vfs_file_setoff(fd_out as i64, pout); }
    }
    if off_in != 0 {
        ib = pin.to_ne_bytes();
        if !unsafe { copy_to_user(off_in as *mut u8, ib.as_ptr(), 8) } { return -EFAULT; }
    }
    if off_out != 0 {
        ob = pout.to_ne_bytes();
        if !unsafe { copy_to_user(off_out as *mut u8, ob.as_ptr(), 8) } { return -EFAULT; }
    }
    total as i64
}

/* -------------------------------------------------------------------------
 * M15 第八批：splice / tee / vmsplice（275/276/278）
 *
 * 没有零拷贝：三者都用 4 KiB 内核 bounce buffer。splice 的两端各自走
 * 「管道 = wenkernel_vfs_read/write」「文件 = 显式 offset 或文件游标」，与
 * sendfile/copy_file_range 是同一套搬运原语；tee 交给 C++ 侧的
 * vfs_pipe_tee()，在关中断区里对两个环形缓冲做对拷、不消费源管道。
 * 偏差：SPLICE_F_MOVE/MORE/GIFT 只是接受不实现；管道容量 1 KiB 决定了
 * 单次 tee 的上限；vmsplice 的 gift/页固定语义没有。
 * ------------------------------------------------------------------------- */

/// 取 fd 的 FileKind（<0 说明 fd 无效），判断是不是管道端。
fn splice_fd_kind(fd: u64) -> i64 {
    unsafe { wenkernel_vfs_fd_kind(fd as i64) }
}

fn splice_flags_ok(flags: u64) -> bool {
    flags & !(SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT) == 0
}

/// `splice(2)`（275）：管道与文件之间的搬运。Linux 要求至少一端是管道；
/// 给管道一端传 offset 是非法的（`-ESPIPE`）。`off_*` 非 NULL 时用显式偏移，
/// 结束时把新偏移写回用户内存且不改文件游标；NULL 时沿用并推进游标。
fn sys_splice(
    fd_in: u64,
    off_in: u64,
    fd_out: u64,
    off_out: u64,
    len: u64,
    flags: u64,
) -> i64 {
    if !splice_flags_ok(flags) { return -EINVAL; }
    if len == 0 { return 0; }
    let kin = splice_fd_kind(fd_in);
    let kout = splice_fd_kind(fd_out);
    if kin < 0 || kout < 0 { return -EBADF; }
    let in_pipe = kin == KIND_PIPE_READ;
    let out_pipe = kout == KIND_PIPE_WRITE;
    /* 至少一端是管道；给了反方向的管道端（读端当输出）是 -EBADF。 */
    if !in_pipe && !out_pipe { return -EINVAL; }
    if kin == KIND_PIPE_WRITE || kout == KIND_PIPE_READ { return -EBADF; }
    if (in_pipe && off_in != 0) || (out_pipe && off_out != 0) { return -ESPIPE; }

    let saved_in = unsafe { wenkernel_vfs_file_getoff(fd_in as i64) };
    let saved_out = unsafe { wenkernel_vfs_file_getoff(fd_out as i64) };
    let mut pin = saved_in;
    let mut pout = saved_out;
    let mut ob = [0u8; 8];
    if off_in != 0 {
        if !unsafe { copy_from_user(ob.as_mut_ptr(), off_in as *const u8, 8) } { return -EFAULT; }
        pin = u64::from_ne_bytes(ob);
    }
    if off_out != 0 {
        if !unsafe { copy_from_user(ob.as_mut_ptr(), off_out as *const u8, 8) } { return -EFAULT; }
        pout = u64::from_ne_bytes(ob);
    }
    if pin > i64::MAX as u64 || pout > i64::MAX as u64 { return -EINVAL; }

    let mut total: u64 = 0;
    let mut buf = [0u8; 4096];
    while total < len {
        let want = core::cmp::min(len - total, buf.len() as u64) as usize;
        let n = if in_pipe {
            unsafe { wenkernel_vfs_read(fd_in as i64, buf.as_mut_ptr(), want as u64) }
        } else {
            unsafe { fd_read_at(fd_in, pin, &mut buf[..want]) }
        };
        if n < 0 {
            unsafe {
                wenkernel_vfs_file_setoff(fd_in as i64, saved_in);
                wenkernel_vfs_file_setoff(fd_out as i64, saved_out);
            }
            return if total > 0 { total as i64 } else { n };
        }
        if n == 0 { break; }
        let w = if out_pipe {
            unsafe { wenkernel_vfs_write(fd_out as i64, buf.as_ptr(), n as u64) }
        } else {
            unsafe { fd_write_at(fd_out, pout, &buf[..n as usize]) }
        };
        if w < 0 {
            unsafe {
                wenkernel_vfs_file_setoff(fd_in as i64, saved_in);
                wenkernel_vfs_file_setoff(fd_out as i64, saved_out);
            }
            return if total > 0 { total as i64 } else { w };
        }
        total += w as u64;
        if !in_pipe { pin += n as u64; }
        if !out_pipe { pout += w as u64; }
        if w < n { break; }
    }
    unsafe {
        if off_in != 0 {
            wenkernel_vfs_file_setoff(fd_in as i64, saved_in);
            let b = pin.to_ne_bytes();
            if !copy_to_user(off_in as *mut u8, b.as_ptr(), 8) { return -EFAULT; }
        } else {
            wenkernel_vfs_file_setoff(fd_in as i64, pin);
        }
        if off_out != 0 {
            wenkernel_vfs_file_setoff(fd_out as i64, saved_out);
            let b = pout.to_ne_bytes();
            if !copy_to_user(off_out as *mut u8, b.as_ptr(), 8) { return -EFAULT; }
        } else {
            wenkernel_vfs_file_setoff(fd_out as i64, pout);
        }
    }
    total as i64
}

/// `tee(2)`（276）：把管道读端的数据复制到另一个管道写端，**不消费**源。
/// 两个 fd 必须都是管道（读端 -> 写端），否则 `-EINVAL`；读端为空返 0，
/// 与 Linux 的「不阻塞」一致。
fn sys_tee(fd_in: u64, fd_out: u64, len: u64, flags: u64) -> i64 {
    if !splice_flags_ok(flags) { return -EINVAL; }
    let kin = splice_fd_kind(fd_in);
    let kout = splice_fd_kind(fd_out);
    if kin < 0 || kout < 0 { return -EBADF; }
    if kin != KIND_PIPE_READ || kout != KIND_PIPE_WRITE { return -EINVAL; }
    if len == 0 { return 0; }
    unsafe { wenkernel_vfs_pipe_tee(fd_in as i64, fd_out as i64, len) }
}

/// `vmsplice(2)`（278）：把用户态 iovec 写进管道（本内核只支持写端）。
/// 逐段拷进 4 KiB bounce buffer 再写管道；`nr_segs` 上限 `IOV_MAX_SEGS`。
fn sys_vmsplice(fd: u64, iov: u64, nr_segs: u64, flags: u64) -> i64 {
    if !splice_flags_ok(flags) { return -EINVAL; }
    if nr_segs > IOV_MAX_SEGS { return -EINVAL; }
    if nr_segs == 0 { return 0; }
    if iov == 0 { return -EFAULT; }
    let kind = splice_fd_kind(fd);
    if kind < 0 { return -EBADF; }
    if kind != KIND_PIPE_WRITE { return -EINVAL; }
    let mut total: u64 = 0;
    let mut rec = [0u8; 16];
    let mut buf = [0u8; 4096];
    let mut seg: u64 = 0;
    while seg < nr_segs {
        if !unsafe { copy_from_user(rec.as_mut_ptr(), (iov + seg * 16) as *const u8, 16) } {
            return -EFAULT;
        }
        let base = u64::from_ne_bytes(rec[0..8].try_into().unwrap());
        let ilen = u64::from_ne_bytes(rec[8..16].try_into().unwrap());
        let mut done: u64 = 0;
        while done < ilen {
            let want = core::cmp::min(ilen - done, buf.len() as u64) as usize;
            if !unsafe {
                copy_from_user(buf.as_mut_ptr(), (base + done) as *const u8, want)
            } {
                return if total > 0 { total as i64 } else { -EFAULT };
            }
            let w = unsafe { wenkernel_vfs_write(fd as i64, buf.as_ptr(), want as u64) };
            if w < 0 { return if total > 0 { total as i64 } else { w }; }
            total += w as u64;
            done += w as u64;
            if (w as usize) < want { break; }
        }
        seg += 1;
    }
    total as i64
}

/// `statx(2)`（332）：256 字节 `struct statx`（Linux x86_64 布局）。
/// `mask` 参数被忽略，恒返回 `STATX_BASIC_STATS | STATX_MNT_ID`；无 birth
/// time，`stx_dev` 为 0:0，`stx_mnt_id` 取 VFS 挂载表身份（根为 1，挂载点
/// 为槽位号+2）。systemd 的 `fds_are_same_mount()` 依赖 `STATX_MNT_ID`：
/// 此前 mask 恒 0x7ff 不含它，systemd 退回 name_to_handle_at，而根句柄的
/// mount_id 又被回填成 -1 → `assert(mntid >= 0)` abort。
fn sys_statx(dirfd: u64, path: u64, flags: u64, _mask: u64, buf: u64) -> i64 {
    /* AT_NO_AUTOMOUNT / AT_STATX_SYNC_* 都是 Linux 接受的提示位：本内核无
     * 自动挂载、也没有属性缓存需要同步，接受并忽略即可（systemd 的
     * `statx_fallback()` 会带 `AT_NO_AUTOMOUNT|AT_STATX_DONT_SYNC`，拒绝会
     * 让它在挂载点/同 inode 判定上回退到 fstatat）。 */
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_STATX_SYNC_TYPE) != 0 {
        return -EINVAL;
    }
    if buf == 0 { return -EFAULT; }
    let mut pb = [0u8; 256];
    let path_ok = path != 0 && unsafe { copy_path(path, &mut pb) };
    if path != 0 && !path_ok { return -EFAULT; }
    let empty = path == 0 || pb[0] == 0;
    let mut ap = [0u8; AT_PATH_MAX];
    let mut a = attr_zero();
    let r = if empty {
        if flags & AT_EMPTY_PATH == 0 {
            return if path == 0 { -EFAULT } else { -ENOENT };
        }
        unsafe { wenkernel_vfs_fstat(dirfd as i64, &mut a) }
    } else {
        let rr = unsafe { at_resolve(dirfd, path, &mut ap) };
        if rr != 0 { return rr; }
        unsafe {
            if flags & AT_SYMLINK_NOFOLLOW != 0 {
                wenkernel_vfs_lstat(ap.as_ptr(), &mut a)
            } else {
                wenkernel_vfs_stat(ap.as_ptr(), &mut a)
            }
        }
    };
    if r != 0 { return r as i64; }
    let mut mnt_id: u64 = 1;
    let mid = if empty {
        unsafe { wenkernel_vfs_fd_mnt_id(dirfd as i64, &mut mnt_id) }
    } else {
        unsafe { wenkernel_vfs_path_mnt_id(ap.as_ptr(), &mut mnt_id) }
    };
    if mid != 0 { mnt_id = 1; }
    let mut b = [0u8; 256];
    /* STATX_BASIC_STATS(0x7ff) | STATX_MNT_ID(0x1000) */
    b[0..4].copy_from_slice(&0x17ffu32.to_ne_bytes());
    b[4..8].copy_from_slice(&4096u32.to_ne_bytes());
    b[16..20].copy_from_slice(&(a.nlink as u32).to_ne_bytes());
    b[20..24].copy_from_slice(&a.uid.to_ne_bytes());
    b[24..28].copy_from_slice(&a.gid.to_ne_bytes());
    b[28..30].copy_from_slice(&(stat_mode_full(&a) as u16).to_ne_bytes());
    b[32..40].copy_from_slice(&a.ino.to_ne_bytes());
    b[40..48].copy_from_slice(&a.size.to_ne_bytes());
    b[48..56].copy_from_slice(&((a.size + 511) / 512).to_ne_bytes());
    b[64..72].copy_from_slice(&a.atime_sec.to_ne_bytes());
    b[72..76].copy_from_slice(&(a.atime_nsec as u32).to_ne_bytes());
    /* struct statx_timestamp = { s64 tv_sec; u32 tv_nsec; s32 reserved; }
     * 每个占 16 字节：nsec 在 sec 后 8 字节处，旧代码写成 100/116 把
     * nsec 盖进了 tv_sec 高 32 位。 */
    b[96..104].copy_from_slice(&a.ctime_sec.to_ne_bytes());
    b[104..108].copy_from_slice(&(a.ctime_nsec as u32).to_ne_bytes());
    b[112..120].copy_from_slice(&a.mtime_sec.to_ne_bytes());
    b[120..124].copy_from_slice(&(a.mtime_nsec as u32).to_ne_bytes());
    let rdev_major = ((a.rdev >> 8) & 0xfff) as u32;
    let rdev_minor = ((a.rdev & 0xff) | ((a.rdev >> 12) & 0xfff00)) as u32;
    b[128..132].copy_from_slice(&rdev_major.to_ne_bytes());
    b[132..136].copy_from_slice(&rdev_minor.to_ne_bytes());
    /* M36：stx_dev_major/minor 报 1:0，与 fill_stat 的 st_dev=0x100 一致
     * （若留 0:0，stat→statx 回退与 sys_statx 直出的比较会不等）。 */
    b[136..140].copy_from_slice(&1u32.to_ne_bytes());
    b[144..152].copy_from_slice(&mnt_id.to_ne_bytes());
    if !unsafe { copy_to_user(buf as *mut u8, b.as_ptr(), b.len()) } { return -EFAULT; }
    0
}

/// `fallocate(2)`（285）：只支持 mode=0 的“扩展或预占”，实现是把文件
/// 截到 `offset+len`（不缩容）；其余模式（PUNCH_HOLE/ZERO_RANGE/KEEP_SIZE）
/// 返 -EOPNOTSUPP。
fn sys_fallocate(fd: u64, mode: u64, offset: u64, len: u64) -> i64 {
    if mode != 0 { return -EOPNOTSUPP; }
    let end = match offset.checked_add(len) {
        Some(v) => v,
        None => return -EFBIG,
    };
    let mut a = attr_zero();
    let r = unsafe { wenkernel_vfs_fstat(fd as i64, &mut a) };
    if r != 0 { return r as i64; }
    if end <= a.size { return 0; }
    let mut req = setattr_zero();
    req.valid = ATTR_SIZE;
    req.size = end;
    unsafe { wenkernel_vfs_fsetattr(fd as i64, &req) as i64 }
}

/// `syncfs(2)`（306）：把该 fd 所属文件系统的脏页落盘。实现按「该 inode 的
/// 脏页全部回写」近似（本内核没有按超级块聚合的回写队列）。
fn sys_syncfs(fd: u64) -> i64 {
    let mut a = attr_zero();
    let r = unsafe { wenkernel_vfs_fstat(fd as i64, &mut a) };
    if r != 0 { return r as i64; }
    unsafe { wenkernel_vfs_fsync(fd as i64) as i64 }
}

/// `sync_file_range(2)`（277）：按区间发起回写。本实现退化为整 inode 回写
/// （页缓存按 4 KiB 页组织，区间回写收益极小），flags 只做校验。
fn sys_sync_file_range(fd: u64, _offset: u64, _nbytes: u64, flags: u64) -> i64 {
    const VALID: u64 = 0x1 | 0x2 | 0x4; /* WAIT_BEFORE|WRITE|WAIT_AFTER */
    if flags & !VALID != 0 { return -EINVAL; }
    let mut a = attr_zero();
    let r = unsafe { wenkernel_vfs_fstat(fd as i64, &mut a) };
    if r != 0 { return r as i64; }
    unsafe { wenkernel_vfs_fsync(fd as i64) as i64 }
}

/// `fchmodat2(2)`（452）：glibc 2.39+ 的 `fchmodat` 实现落到这里。
/// 支持 `AT_SYMLINK_NOFOLLOW` 与 `AT_EMPTY_PATH`（systemd 的 fd-based
/// `chmod_and_chown` 用 `fchmodat2(fd, "", mode, AT_EMPTY_PATH)`），其余标志 -EINVAL。
fn sys_fchmodat2(dfd: u64, path: u64, mode: u64, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    if flags & AT_EMPTY_PATH != 0 {
        if path == 0 {
            return -EFAULT;
        }
        let mut first = [0u8; 1];
        if !unsafe { copy_from_user(first.as_mut_ptr(), path as *const u8, 1) } {
            return -EFAULT;
        }
        if first[0] == 0 {
            if dfd > i32::MAX as u64 {
                return -EBADF;
            }
            let mut req = setattr_zero();
            req.valid = ATTR_MODE;
            req.mode = (mode & 0o7777) as u32;
            return unsafe { wenkernel_vfs_fsetattr(dfd as i64, &req) as i64 };
        }
    }
    sys_fchmodat(dfd, path, mode, flags & AT_SYMLINK_NOFOLLOW)
}

fn sys_mprotect(addr: u64, len: u64, prot: u64) -> i64 {
    unsafe { wenkernel_uspace_mprotect(addr, len, prot) }
}

/// `msync(2)`（26）：MS_ASYNC(1)/MS_INVALIDATE(2)/MS_SYNC(4) 组合。
/// 映射到页缓存页的（文件映射）把脏页回写；匿名页无后端可写，直接成功。
fn sys_msync(addr: u64, len: u64, flags: u64) -> i64 {
    unsafe { wenkernel_uspace_msync(addr, len, flags as i32) }
}

/// `madvise(2)`（28）：DONTNEED/FREE 真正丢页，DONTFORK/MERGEABLE/
/// HUGEPAGE/DONTDUMP 记进 VMA 属性表，其余接受即成功（偏差见 docs/memory.md）。
fn sys_madvise(addr: u64, len: u64, advice: u64) -> i64 {
    unsafe { wenkernel_uspace_madvise(addr, len, advice as i32) }
}

/// `mlock(2)`（149）：MCL_CURRENT——锁住区间内已存在的页。
fn sys_mlock(addr: u64, len: u64) -> i64 {
    unsafe { wenkernel_uspace_mlock(addr, len, 1) }
}

/// `munlock(2)`（150）。
fn sys_munlock(addr: u64, len: u64) -> i64 {
    unsafe { wenkernel_uspace_munlock(addr, len) }
}

/// `mlockall(2)`（151）：MCL_CURRENT(1)|MCL_FUTURE(2)|MCL_ONFAULT(4)。
fn sys_mlockall(flags: u64) -> i64 {
    unsafe { wenkernel_uspace_mlock_all(flags as i32) }
}

/// `munlockall(2)`（152）。
fn sys_munlockall() -> i64 {
    unsafe { wenkernel_uspace_munlock_all() }
}

/// `mlock2(2)`（325）：flags 只认 MLOCK_ONFAULT(1)；按 MCL_CURRENT|MCL_ONFAULT
/// 处理（内核里 ONFAULT 与 CURRENT 同义，见 uspace_mlock 的偏差注释）。
fn sys_mlock2(addr: u64, len: u64, flags: u64) -> i64 {
    if flags & !1 != 0 {
        return -EINVAL;
    }
    let mcl = if flags & 1 != 0 { 1 | 4 } else { 1 };
    unsafe { wenkernel_uspace_mlock(addr, len, mcl) }
}

/// `readahead(2)`（187）：把 [offset, offset+count) 预读进页缓存。
fn sys_readahead(fd: u64, offset: u64, count: u64) -> i64 {
    unsafe { wenkernel_vfs_readahead(fd as i64, offset, count) as i64 }
}

/// `fadvise64(2)`（221）：POSIX_FADV_* 建议。WILLNEED 触发预读，
/// DONTNEED 丢弃缓存页，其余只校验（顺序/随机提示本实现不区分）。
fn sys_fadvise64(fd: u64, offset: u64, len: u64, advice: u64) -> i64 {
    if advice > 5 {
        return -EINVAL;
    }
    unsafe { wenkernel_vfs_fadvise(fd as i64, offset, len, advice as i32) as i64 }
}

/// `process_vm_readv(2)`（310）/`process_vm_writev(2)`（311）：
/// 跨地址空间按页拷贝。目标须是能 ptrace 的进程（本实现按「同 uid」判定），
/// 目标页必须已映射（不做缺页注入），远程写还会对 COW 页做私有化。
fn sys_process_vm(pid: u64, local_iov: u64, liovcnt: u64, remote_iov: u64, riovcnt: u64,
                  flags: u64, write: bool) -> i64 {
    const IOV_MAX: u64 = 1024;
    if flags != 0 {
        return -EINVAL;
    }
    if pid == 0 || pid > i32::MAX as u64 {
        return -EINVAL;
    }
    if liovcnt > IOV_MAX || riovcnt > IOV_MAX {
        return -EINVAL;
    }
    let mut written: i64 = 0;
    let r = unsafe {
        wenkernel_process_vm_rw(
            pid as i64,
            local_iov,
            liovcnt,
            remote_iov,
            riovcnt,
            if write { 1 } else { 0 },
            &mut written,
        )
    };
    if r != 0 {
        return r;
    }
    written
}

fn sys_munmap(addr: u64, len: u64) -> i64 {
    unsafe { wenkernel_uspace_munmap(addr, len) }
}

fn sys_arch_prctl(code: u64, addr: u64) -> i64 {
    match code {
        ARCH_SET_FS => unsafe { wenkernel_uspace_set_fs(addr) },
        ARCH_GET_FS => {
            if addr == 0 {
                return -EFAULT;
            }
            let bytes = unsafe { wenkernel_uspace_get_fs() }.to_ne_bytes();
            if unsafe { copy_to_user(addr as *mut u8, bytes.as_ptr(), bytes.len()) } { 0 } else { -EFAULT }
        }
        _ => -EINVAL,
    }
}

fn sys_exit(code: u64) -> i64 {
    unsafe { wenkernel_task_exit(code as i64) }
}

fn sys_dup(fd: u64) -> i64 {
    unsafe { wenkernel_vfs_dup(fd as i64) }
}

fn sys_dup2(oldfd: u64, newfd: u64) -> i64 {
    unsafe { wenkernel_vfs_dup2(oldfd as i64, newfd as i64) }
}

/// `pipe(2)`：内核分配一对 fd，写回用户 `int[2]`（读端、写端）。
fn sys_pipe(out: u64) -> i64 {
    if out == 0 {
        return -EFAULT;
    }
    let mut fds2: [i64; 2] = [0, 0];
    let r = unsafe { wenkernel_vfs_pipe(fds2.as_mut_ptr()) };
    if r < 0 {
        return r;
    }
    let bytes = [
        (fds2[0] as i32).to_ne_bytes(),
        (fds2[1] as i32).to_ne_bytes(),
    ];
    if unsafe { copy_to_user(out as *mut u8, bytes.as_ptr() as *const u8, 8) } {
        0
    } else {
        -EFAULT
    }
}

/// `dup3(2)`：dup2 加参数校验（oldfd==newfd 非法），O_CLOEXEC 设置到新 fd。
const O_CLOEXEC: u64 = 0o2000000;
fn sys_dup3(oldfd: u64, newfd: u64, flags: u64) -> i64 {
    if oldfd == newfd {
        return -EINVAL;
    }
    if flags != 0 && flags != O_CLOEXEC {
        return -EINVAL;
    }
    let rc = unsafe { wenkernel_vfs_dup2(oldfd as i64, newfd as i64) };
    if rc >= 0 && flags == O_CLOEXEC {
        let s = unsafe { wenkernel_vfs_fd_set_cloexec(rc, 1) };
        if s < 0 {
            return s;
        }
    }
    rc
}

/// `pipe2(2)`：musl `pipe()` 在 x86_64 直接走 pipe2；flags 支持
/// 0 / O_CLOEXEC / O_NONBLOCK。
const O_NONBLOCK_U: u64 = 0x800;
fn sys_pipe2(out: u64, flags: u64) -> i64 {
    if flags & !(O_CLOEXEC | O_NONBLOCK_U) != 0 {
        return -EINVAL;
    }
    let r = sys_pipe(out);
    if r != 0 {
        return r;
    }
    let mut pair = [-1i32; 2];
    if !unsafe { copy_from_user(pair.as_mut_ptr() as *mut u8, out as *const u8, 8) } {
        if pair[0] >= 0 { unsafe { wenkernel_vfs_close(pair[0] as i64) }; }
        if pair[1] >= 0 { unsafe { wenkernel_vfs_close(pair[1] as i64) }; }
        return -EFAULT;
    }
    if flags & O_NONBLOCK_U != 0 {
        unsafe { wenkernel_vfs_setfl(pair[0] as i64, O_NONBLOCK_U) };
        unsafe { wenkernel_vfs_setfl(pair[1] as i64, O_NONBLOCK_U) };
    }
    if flags & O_CLOEXEC != 0 {
        unsafe { wenkernel_vfs_fd_set_cloexec(pair[0] as i64, 1) };
        unsafe { wenkernel_vfs_fd_set_cloexec(pair[1] as i64, 1) };
    }
    /* M36 诊断：PID1 的 pipe2 结果（定位 idle_pipe 等 fd 对为何变成 {0,0}）。 */
    if unsafe { wenkernel_current_pid() } == 1 {
        let mut b = [0u8; 96];
        let mut q = 0usize;
        fmt_str_into(&mut b, &mut q, b"[pipe2] pid1 fds=");
        fmt_dec_into(&mut b, &mut q, pair[0] as i64 as u64);
        fmt_str_into(&mut b, &mut q, b",");
        fmt_dec_into(&mut b, &mut q, pair[1] as i64 as u64);
        fmt_str_into(&mut b, &mut q, b"\r\n");
        unsafe { serial_write(b.as_ptr(), q) };
    }
    0
}

/// `wait4(2)`：等待子进程状态变化；status 为 wait 状态字。
/// M10.35：options 按 Linux 位值透传——WNOHANG(1) 非阻塞、WUNTRACED(2)
/// 报告停止态、WCONTINUED(8) 报告恢复态（WIFCONTINUED=0xFFFF）；其余
/// 位（含 glibc 内部 __WALL/__WCLONE/__WNOTHREAD）忽略，与宽松兼容层
/// 惯例一致。rusage 仍不填充（等子进程退出记账尚未实现）。
/// M10.36：WNOWAIT(0x01000000) 是 waitid 专用位，wait4 必须忽略。
/// M12：wait4 的 pid 参数与返回值都是调用者命名空间里的局部号；内核
/// task 层用全局号，因此正 pid 双向换算。0/-1/负数进程组形式不换算
/// （进程组 id 的命名空间映射尚未实现，记偏差）。
fn sys_wait4(pid: i64, status: u64, options: u64, rusage: u64) -> i64 {
    let _ = rusage;
    let mut st: i64 = 0;
    let options = options & !0x0100_0000u64;
    let kpid = if pid > 0 {
        let g = unsafe { wenkernel_ns_pid_global(pid as u64) };
        if g <= 0 {
            return -ECHILD;
        }
        g
    } else {
        pid
    };
    let r = unsafe { wenkernel_task_wait4(kpid, &mut st as *mut i64, options) };
    if r <= 0 {
        return r;
    }
    if status != 0 {
        let b = (st as i32).to_ne_bytes();
        if !unsafe { copy_to_user(status as *mut u8, b.as_ptr(), 4) } {
            return -EFAULT;
        }
    }
    let l = unsafe { wenkernel_ns_pid_local(r as u64) };
    if l > 0 { l } else { r }
}

fn sys_evdev_ioctl(fd: u64, req: u32, arg: u64) -> i64 {
    let index = unsafe { wenkernel_evdev_fd_index(fd as i64) };
    if index < 0 {
        return -ENOTTY;
    }
    let nr = req & 0xFF;
    let size = (req >> 16) & 0x3FFF;

    /* 把字符串/位图按 size 字节写给用户态，不足补零（Linux str_to_user
     * 语义）。size 是请求里编码的长度。 */
    fn push_bytes(arg: u64, src: &[u8], size: u32) -> i64 {
        if arg == 0 {
            return -EFAULT;
        }
        let n = size as usize;
        let mut tmp = [0u8; 256];
        let cap = if n > tmp.len() { tmp.len() } else { n };
        let m = if src.len() < cap { src.len() } else { cap };
        tmp[..m].copy_from_slice(&src[..m]);
        if !unsafe { copy_to_user(arg as *mut u8, tmp.as_ptr(), cap) } {
            return -EFAULT;
        }
        /* 请求长度超过 256 的极少数情况：余下补零。 */
        if n > cap {
            let zeros = [0u8; 256];
            let mut done = cap;
            while done < n {
                let chunk = core::cmp::min(zeros.len(), n - done);
                if !unsafe { copy_to_user(arg as *mut u8, zeros.as_ptr(), chunk) } {
                    return -EFAULT;
                }
                done += chunk;
            }
        }
        n as i64
    }

    /* 名字/物理路径查询：把内核侧 NUL 结尾字符串按请求长度写出。 */
    fn push_string(index: i32, arg: u64, size: u32, which: u8) -> i64 {
        if arg == 0 {
            return -EFAULT;
        }
        if size == 0 {
            return 0;
        }
        let mut name = [0u8; 256];
        let mut phys = [0u8; 256];
        let mut bustype = 0u16;
        let mut vendor = 0u16;
        let mut product = 0u16;
        let mut version = 0u16;
        let r = unsafe {
            wenkernel_evdev_info(
                index,
                name.as_mut_ptr(),
                name.len() as u32,
                phys.as_mut_ptr(),
                phys.len() as u32,
                &mut bustype,
                &mut vendor,
                &mut product,
                &mut version,
            )
        };
        if r != 0 {
            return -19; // ENODEV
        }
        let src: &[u8] = match which {
            0x06 => &name,
            0x07 => &phys,
            _ => &[], // uniq/prop 恒为空
        };
        push_bytes(arg, src, size)
    }

    /* 位图族：ev_type 由请求号决定（EVIOCGBIT(ev)），或固定族（KEY/LED）。 */
    fn push_bits(index: i32, ev_type: u32, arg: u64, size: u32) -> i64 {
        if size == 0 {
            return 0;
        }
        let mut buf = [0u8; 96];
        let cap = if (size as usize) < buf.len() {
            size as usize
        } else {
            buf.len()
        };
        unsafe { wenkernel_evdev_bits(index, ev_type, buf.as_mut_ptr(), cap as u32) };
        push_bytes(arg, &buf[..cap], size)
    }

    match nr {
        /* EVIOCGVERSION：内核 evdev 版本 1.0.1。 */
        0x01 => {
            if arg == 0 {
                return -EFAULT;
            }
            if size < 4 {
                return -EINVAL;
            }
            let v: u32 = 0x0001_0001;
            if !unsafe { copy_to_user(arg as *mut u8, v.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            0
        }
        /* EVIOCGID：struct input_id { bustype, vendor, product, version }。 */
        0x02 => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut name = [0u8; 1];
            let mut bustype = 0u16;
            let mut vendor = 0u16;
            let mut product = 0u16;
            let mut version = 0u16;
            let r = unsafe {
                wenkernel_evdev_info(
                    index,
                    name.as_mut_ptr(),
                    0,
                    name.as_mut_ptr(),
                    0,
                    &mut bustype,
                    &mut vendor,
                    &mut product,
                    &mut version,
                )
            };
            if r != 0 {
                return -19;
            }
            let mut id = [0u8; 8];
            id[0..2].copy_from_slice(&bustype.to_ne_bytes());
            id[2..4].copy_from_slice(&vendor.to_ne_bytes());
            id[4..6].copy_from_slice(&product.to_ne_bytes());
            id[6..8].copy_from_slice(&version.to_ne_bytes());
            if !unsafe { copy_to_user(arg as *mut u8, id.as_ptr(), id.len()) } {
                return -EFAULT;
            }
            0
        }
        /* EVIOCGNAME / EVIOCGPHYS / EVIOCGUNIQ / EVIOCGPROP。 */
        0x06..=0x09 => push_string(index, arg, size, nr as u8),
        /* EVIOCGMTSLOTS：无多点触控设备，回 -EINVAL。 */
        0x0a => -EINVAL,
        /* EVIOCGKEY / EVIOCGLED / EVIOCGSND / EVIOCGSW。 */
        0x18 => push_bits(index, 0x01, arg, size),
        0x19 => push_bits(index, 0x11, arg, size),
        0x1a => push_bits(index, 0x12, arg, size),
        0x1b => push_bits(index, 0x01, arg, size),
        /* EVIOCGBIT(ev_type, len)：ev_type = nr - 0x20。 */
        0x20..=0x3f => push_bits(index, nr - 0x20, arg, size),
        /* EVIOCGABS(abs)：无绝对轴设备。 */
        0x40..=0x7f => -EINVAL,
        /* EVIOCSFF / EVIOCRMFF / EVIOCGEFFECTS：无力反馈。 */
        0x80 | 0x81 => -EINVAL,
        0x84 => {
            if arg == 0 {
                return -EFAULT;
            }
            let v: i32 = 0;
            if !unsafe { copy_to_user(arg as *mut u8, v.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            0
        }
        /* EVIOCGRAB / EVIOCREVOKE / EVIOCGREP / EVIOCSREP / EVIOCGKEYCODE / EVIOCSKEYCODE / EVIOCSLED / EVIOCSABS。
         * 这些 ioctl 与既有 nr 冲突，需按 direction 区分：
         *   0x1c: EVIOCGREP (read) / EVIOCSREP (write)
         *   0x1d: EVIOCGKEYCODE (read_write)
         *   0x1e: EVIOCSKEYCODE (write)
         *   0x90: EVIOCGRAB (write, arg 是 int 值非指针)
         *   0x91: EVIOCREVOKE (write, arg 是 int 值非指针)
         *   0x40..=0x7f: EVIOCGABS (read) / EVIOCSABS (write)
         *   0x19: EVIOCGLED (read) / EVIOCSLED (write) ——与 SND 同 nr 需再分
         */
        nr => {
            let dir = (req >> 30) & 0x3; // 0=none, 1=write, 2=read, 3=read_write
            match (nr, dir) {
                /* EVIOCGREP: 读重复率 */
                (0x1c, 2) => {
                    if arg == 0 { return -EFAULT; }
                    let mut delay = 0u32;
                    let mut period = 0u32;
                    let r = unsafe { wenkernel_evdev_get_repeat(index, &mut delay, &mut period) };
                    if r != 0 { return -19; }
                    let mut out = [0u8; 8];
                    out[0..4].copy_from_slice(&delay.to_ne_bytes());
                    out[4..8].copy_from_slice(&period.to_ne_bytes());
                    if !unsafe { copy_to_user(arg as *mut u8, out.as_ptr(), 8) } { return -EFAULT; }
                    0
                }
                /* EVIOCSREP: 写重复率 */
                (0x1c, 1) => {
                    if arg == 0 { return -EFAULT; }
                    let mut in_buf = [0u8; 8];
                    if !unsafe { copy_from_user(in_buf.as_mut_ptr(), arg as *const u8, 8) } { return -EFAULT; }
                    let delay = u32::from_ne_bytes([in_buf[0], in_buf[1], in_buf[2], in_buf[3]]);
                    let period = u32::from_ne_bytes([in_buf[4], in_buf[5], in_buf[6], in_buf[7]]);
                    let r = unsafe { wenkernel_evdev_set_repeat(index, delay, period) };
                    if r != 0 { return -19; }
                    0
                }
                /* EVIOCGKEYCODE: 读键码映射（read_write，但我们只读覆盖表） */
                (0x1d, 3) | (0x1d, 2) => {
                    if arg == 0 { return -EFAULT; }
                    let mut in_buf = [0u8; 8];
                    if !unsafe { copy_from_user(in_buf.as_mut_ptr(), arg as *const u8, 8) } { return -EFAULT; }
                    let scancode = u16::from_ne_bytes([in_buf[0], in_buf[1]]);
                    let mut keycode = 0u16;
                    let r = unsafe { wenkernel_evdev_get_keycode(index, scancode, &mut keycode) };
                    if r != 0 { return -19; }
                    let mut out = [0u8; 8];
                    out[0..2].copy_from_slice(&keycode.to_ne_bytes());
                    // 余下填 0
                    if !unsafe { copy_to_user(arg as *mut u8, out.as_ptr(), 8) } { return -EFAULT; }
                    0
                }
                /* EVIOCSKEYCODE: 写键码映射 */
                (0x1e, 1) => {
                    if arg == 0 { return -EFAULT; }
                    let mut in_buf = [0u8; 8];
                    if !unsafe { copy_from_user(in_buf.as_mut_ptr(), arg as *const u8, 8) } { return -EFAULT; }
                    let scancode = u16::from_ne_bytes([in_buf[0], in_buf[1]]);
                    let keycode = u16::from_ne_bytes([in_buf[2], in_buf[3]]);
                    let r = unsafe { wenkernel_evdev_set_keycode(index, scancode, keycode) };
                    if r != 0 { return -19; }
                    0
                }
                /* EVIOCGLED: 读 LED 位图 */
                (0x19, 2) => {
                    if arg == 0 { return -EFAULT; }
                    let mask = unsafe { wenkernel_evdev_led_mask(index) };
                    let mut out = [0u8; 4];
                    out.copy_from_slice(&mask.to_ne_bytes());
                    if !unsafe { copy_to_user(arg as *mut u8, out.as_ptr(), 4) } { return -EFAULT; }
                    0
                }
                /* EVIOCSLED: 写 LED 位图 */
                (0x19, 1) => {
                    if arg == 0 { return -EFAULT; }
                    let mut in_buf = [0u8; 4];
                    if !unsafe { copy_from_user(in_buf.as_mut_ptr(), arg as *const u8, 4) } { return -EFAULT; }
                    let mask = u32::from_ne_bytes([in_buf[0], in_buf[1], in_buf[2], in_buf[3]]);
                    let r = unsafe { wenkernel_evdev_set_led(index, mask) };
                    if r != 0 { return -19; }
                    0
                }
                /* EVIOCGABS: 读 absinfo (nr = 0x40+abs, dir=read) */
                (0x40..=0x7f, 2) => {
                    if arg == 0 { return -EFAULT; }
                    let code = (nr - 0x40) as u16;
                    let mut ai = AbsInfo { value: 0, minimum: 0, maximum: 0, fuzz: 0, flat: 0, resolution: 0 };
                    let r = unsafe { wenkernel_evdev_get_absinfo(index, code, &mut ai as *mut AbsInfo as *mut u8) };
                    if r != 0 { return -19; }
                    let mut out = [0u8; 24];
                    out[0..4].copy_from_slice(&ai.value.to_ne_bytes());
                    out[4..8].copy_from_slice(&ai.minimum.to_ne_bytes());
                    out[8..12].copy_from_slice(&ai.maximum.to_ne_bytes());
                    out[12..16].copy_from_slice(&ai.fuzz.to_ne_bytes());
                    out[16..20].copy_from_slice(&ai.flat.to_ne_bytes());
                    out[20..24].copy_from_slice(&ai.resolution.to_ne_bytes());
                    if !unsafe { copy_to_user(arg as *mut u8, out.as_ptr(), 24) } { return -EFAULT; }
                    0
                }
                /* EVIOCSABS: 写 absinfo (nr = 0x40+abs, dir=write) - 不支持 */
                (0x40..=0x7f, 1) => -EINVAL,
                /* EVIOCGRAB: 抓取/释放 (Linux 语义：arg=0 释放，arg!=0 抓取，隐式绑定调用 fd)。
                 * 我们取当前 fd 对应的 token，arg=0 调用 ungrab，否则 grab。 */
                (0x90, 1) => {
                    let token = unsafe { wenkernel_vfs_file_token(fd as i64) };
                    if token == 0 {
                        return -EINVAL;
                    }
                    let r = if arg == 0 {
                        unsafe { wenkernel_evdev_ungrab(index, token) }
                    } else {
                        unsafe { wenkernel_evdev_grab(index, token) }
                    };
                    r as i64
                }
                /* EVIOCREVOKE：撤销调用方这份 client 的访问权（Linux 5.11+ 语义，
                 * 显示服务器把客户端切走时调它）。撤销后该 fd 及其 dup 的 read 返
                 * -ENODEV、poll 返 POLLERR，抓持同时释放；arg 按我们的 ABI 不承载
                 * 语义（Linux 那里也是用法约定而非取值）。 */
                (0x91, 1) => {
                    let token = unsafe { wenkernel_vfs_file_token(fd as i64) };
                    if token == 0 {
                        return -EINVAL;
                    }
                    (unsafe { wenkernel_evdev_revoke(index, token) }) as i64
                }
                _ => -ENOTTY,
            }
        }
    }
}

/// M22：pty 端的 ioctl 面。
///
/// 与 console 共享 TCGETS/TCSETS/TIOCGPGRP/TIOCSPGRP/TIOCSCTTY/TIOCGWINSZ
/// 的请求号，但状态在 pty 槽里。master 侧额外支持 TIOCGPTN/TIOCSPTLCK
/// （`ptsname()` 与 `grantpt()` 的实现基础）。
///
/// 偏差：TIOCGPTPEER 需要「打开并返回 fd」，本内核的桥没有这个能力，
/// 返回 -EOPNOTSUPP；glibc/musl 的 `openpty()` 走 ptsname+open，不受影响。
fn sys_pty_ioctl(slot: i32, is_master: bool, req: u64, arg: u64) -> i64 {
    const TCGETS: u64 = 0x5401;
    const TCSETS: u64 = 0x5402;
    const TCSETSW: u64 = 0x5403;
    const TCSETSF: u64 = 0x5404;
    const TIOCGWINSZ: u64 = 0x5413;
    const TIOCSWINSZ: u64 = 0x5414;
    const TIOCSCTTY: u64 = 0x540E;
    const TIOCNOTTY: u64 = 0x5422;
    const TIOCGPGRP: u64 = 0x540F;
    const TIOCSPGRP: u64 = 0x5410;
    const TIOCGPTN: u64 = 0x8004_5430;
    const TIOCSPTLCK: u64 = 0x4004_5431;

    match req {
        TIOCGPTN => {
            if !is_master {
                return -ENOTTY;
            }
            if arg == 0 {
                return -EFAULT;
            }
            let n = unsafe { wenkernel_pty_number(slot) } as u32;
            if !unsafe { copy_to_user(arg as *mut u8, n.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            0
        }
        TIOCSPTLCK => {
            if !is_master {
                return -ENOTTY;
            }
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 4];
            if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, 4) } {
                return -EFAULT;
            }
            let v = i32::from_ne_bytes(b);
            let rc = unsafe { wenkernel_pty_set_locked(slot, if v != 0 { 1 } else { 0 }) };
            if rc < 0 { rc as i64 } else { 0 }
        }
        TIOCSCTTY => unsafe { wenkernel_pty_set_controlling(slot) },
        TIOCNOTTY => 0,
        _ => {
            if arg == 0 {
                return -EFAULT;
            }
            match req {
                TCGETS => {
                    let mut t = [0u8; 36];
                    if unsafe { wenkernel_pty_get_termios(slot, t.as_mut_ptr(), 36) } != 0 {
                        return -EIO;
                    }
                    if !unsafe { copy_to_user(arg as *mut u8, t.as_ptr(), t.len()) } {
                        return -EFAULT;
                    }
                    0
                }
                TCSETS | TCSETSW | TCSETSF => {
                    let mut t = [0u8; 36];
                    if !unsafe { copy_from_user(t.as_mut_ptr(), arg as *const u8, t.len()) } {
                        return -EFAULT;
                    }
                    unsafe { wenkernel_pty_set_termios(slot, t.as_ptr(), 36) }
                }
                TIOCGWINSZ => {
                    /* 从 pty 槽读真实 winsize（TIOCSWINSZ 写入 / 终端模拟器设置）。 */
                    let mut ws = [0u8; 8];
                    if unsafe { wenkernel_pty_get_winsz(slot, ws.as_mut_ptr(), 8) } != 0 {
                        return -EIO;
                    }
                    if !unsafe { copy_to_user(arg as *mut u8, ws.as_ptr(), ws.len()) } {
                        return -EFAULT;
                    }
                    0
                }
                TIOCSWINSZ => {
                    let mut ws = [0u8; 8];
                    if !unsafe { copy_from_user(ws.as_mut_ptr(), arg as *const u8, ws.len()) } {
                        return -EFAULT;
                    }
                    unsafe { wenkernel_pty_set_winsz(slot, ws.as_ptr(), 8) }
                }
                TIOCGPGRP => {
                    let mut fg = unsafe { wenkernel_pty_get_pgrp(slot) } as i64;
                    if fg == 0 {
                        /* 与 console 同款护栏：回填 0 会让 busybox ash 的
                         * setjobctl 死循环。 */
                        fg = unsafe { wenkernel_task_pgid() } as i64;
                    }
                    let pid = (fg as u32).to_ne_bytes();
                    if !unsafe { copy_to_user(arg as *mut u8, pid.as_ptr(), pid.len()) } {
                        return -EFAULT;
                    }
                    0
                }
                TIOCSPGRP => {
                    let mut b = [0u8; 4];
                    if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, 4) } {
                        return -EFAULT;
                    }
                    unsafe { wenkernel_pty_set_pgrp(slot, i32::from_ne_bytes(b) as i64) }
                }
                _ => -ENOTTY,
            }
        }
    }
}

/// M24：从 fd 反查它绑定的 VT；非 tty 节点返回 None。
fn fd_vt_index_opt(fd: u64) -> Option<u32> {
    const DEVFS_MAGIC: u64 = 0x0000_1cd1; /* M36：Linux DEVTMPFS_MAGIC */
    let mut magic = 0u64;
    let mut ino = 0u64;
    if unsafe { wenkernel_vfs_fd_inode(fd as i64, &mut magic, &mut ino) } == 0
        && magic == DEVFS_MAGIC
    {
        let idx = crate::devfs::vt_index(ino);
        if idx == crate::devfs::VT_ACTIVE {
            return Some(0xFFFF);
        }
        if idx == crate::devfs::VT_CURRENT {
            return Some(unsafe { wenkernel_vt_current_index() });
        }
        if idx >= 0 {
            return Some(idx as u32);
        }
    }
    None
}

/// M24：fd → 该 fd 所属 VT。
///
/// fd 0/1/2 是 `KIND_CONSOLE` 占位对象（没有 inode，`vfs_fd_inode` 返 EBADF），
/// 这里**不能**回退到 tty1。getty 的典型流程是 `open("/dev/ttyN")` →
/// `setsid()` → `ioctl(0, TIOCSCTTY)`，第三步拿的是 fd 0；硬编码回退 0 会把
/// 刚在 open 里绑好的 VT 覆盖回 tty1，于是六个 getty 的 issue 又全部叠回
/// 第一屏、所有 termios 也全改到 tty1 上。正确回退是"本任务已经绑定的 VT"。
fn ioctl_vt_index(fd: u64) -> u32 {
    match fd_vt_index_opt(fd) {
        Some(vt) => vt,
        None => unsafe { wenkernel_vt_current_index() },
    }
}

/// M9.3：控制台 ioctl 的最小子集。TCGETS 返回兼容的 36 字节内核 termios；
/// M10.32 起 TCGETS/TCSETS 一族转发 C 层 termios 桥，写入真实改变行规程
/// （ICANON/ECHO/ISIG/OPOST+ONLCR 被消费，其余位原样存取）；
/// M24 起按 fd 分派到 tty1..tty6；TIOCGWINSZ 返回当前 VT 的实际网格。
fn cvt_put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn cvt_put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

fn cvt_get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
}

fn cvt_get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap())
}

/// Console user ABI self-test: VT/KD ioctl on /dev/tty1 and fbdev
/// ioctl/read on /dev/fb0 through the real syscall dispatcher.
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_console_selftest() -> bool {
    let _guard = KernelSelftestGuard::enter();
    let mut ok = true;

    let tty = b"/dev/tty1\0";
    let tfd = handle_linux(
        SYS_OPENAT, AT_FDCWD, tty.as_ptr() as u64, O_RDWR, 0, 0, 0,
    );
    if tfd < 0 {
        return false;
    }
    let mut openqry = 0i32;
    let r = handle_linux(
        SYS_IOCTL, tfd as u64, 0x5600, &mut openqry as *mut i32 as u64, 0, 0, 0,
    );
    ok &= r == 0 && openqry >= 1 && openqry <= 6;

    let mut st = [0u16; 3];
    let r = handle_linux(
        SYS_IOCTL, tfd as u64, 0x5603, st.as_mut_ptr() as u64, 0, 0, 0,
    );
    ok &= r == 0 && st[0] >= 1 && st[0] <= 6 && st[2] == 0x3f;

    let mut mode = [0u8; 8];
    mode[0] = 1;
    let r = handle_linux(
        SYS_IOCTL, tfd as u64, 0x5602, mode.as_ptr() as u64, 0, 0, 0,
    );
    ok &= r == 0;
    let mut mode2 = [0u8; 8];
    let r = handle_linux(
        SYS_IOCTL, tfd as u64, 0x5601, mode2.as_mut_ptr() as u64, 0, 0, 0,
    );
    ok &= r == 0 && mode2[0] == 1;

    let mut km = 0i32;
    let r = handle_linux(SYS_IOCTL, tfd as u64, 0x4B3A, 1, 0, 0, 0);
    ok &= r == 0;
    let r = handle_linux(
        SYS_IOCTL, tfd as u64, 0x4B3B, &mut km as *mut i32 as u64, 0, 0, 0,
    );
    ok &= r == 0 && km == 1;
    let r = handle_linux(SYS_IOCTL, tfd as u64, 0x4B3A, 0, 0, 0, 0);
    ok &= r == 0;
    let r = handle_linux(
        SYS_IOCTL, tfd as u64, 0x4B44, &mut km as *mut i32 as u64, 0, 0, 0,
    );
    ok &= r == 0 && km == 1;
    handle_linux(SYS_CLOSE, tfd as u64, 0, 0, 0, 0, 0);

    let fb = b"/dev/fb0\0";
    let ffd = handle_linux(
        SYS_OPENAT, AT_FDCWD, fb.as_ptr() as u64, O_RDWR, 0, 0, 0,
    );
    if ffd < 0 {
        ok = false;
    } else {
        if unsafe { wenkernel_fb_present() } != 0 {
            let mut vi = [0u8; 160];
            let r = handle_linux(
                SYS_IOCTL, ffd as u64, 0x4600, vi.as_mut_ptr() as u64, 0, 0, 0,
            );
            ok &= r == 0 && cvt_get_u32(&vi, 0) > 0 && cvt_get_u32(&vi, 4) > 0;
            let mut fi = [0u8; 80];
            let r = handle_linux(
                SYS_IOCTL, ffd as u64, 0x4602, fi.as_mut_ptr() as u64, 0, 0, 0,
            );
            ok &= r == 0 && cvt_get_u32(&fi, 48) > 0;
            let mut rd = [0u8; 8];
            let r = handle_linux(
                SYS_READ, ffd as u64, rd.as_mut_ptr() as u64, 8, 0, 0, 0,
            );
            ok &= r == 8;
            let r = handle_linux(SYS_IOCTL, ffd as u64, 0x4611, 0, 0, 0, 0);
            ok &= r == 0;
        }
        handle_linux(SYS_CLOSE, ffd as u64, 0, 0, 0, 0, 0);
    }
    ok
}

fn sys_console_ioctl(fd_vt: u32, req: u64, arg: u64) -> Option<i64> {
    const VT_OPENQRY: u64 = 0x5600;
    const VT_GETMODE: u64 = 0x5601;
    const VT_SETMODE: u64 = 0x5602;
    const VT_GETSTATE: u64 = 0x5603;
    const VT_SENDSIG: u64 = 0x5604;
    const VT_RELDISP: u64 = 0x5605;
    const VT_ACTIVATE: u64 = 0x5606;
    const VT_WAITACTIVE: u64 = 0x5607;
    const VT_DISALLOCATE: u64 = 0x5608;
    const VT_RESIZE: u64 = 0x5609;
    const VT_RESIZEX: u64 = 0x560A;
    const VT_LOCKSWITCH: u64 = 0x560B;
    const VT_UNLOCKSWITCH: u64 = 0x560C;

    const KDGETMODE: u64 = 0x4B3B;
    const KDSETMODE: u64 = 0x4B3A;
    const KDGKBMODE: u64 = 0x4B44;
    const KDSKBMODE: u64 = 0x4B45;
    const KDGKBMETA: u64 = 0x4B62;
    const KDSKBMETA: u64 = 0x4B63;
    const KDGKBLED: u64 = 0x4B64;
    const KDSKBLED: u64 = 0x4B65;
    const KDGETLED: u64 = 0x4B31;
    const KDSETLED: u64 = 0x4B32;
    const KDGKBTYPE: u64 = 0x4B33;
    const KDMKTONE: u64 = 0x4B30;
    const KIOCSOUND: u64 = 0x4B2F;
    const KDENABIO: u64 = 0x4B36;
    const KDDISABIO: u64 = 0x4B37;

    let vt = if fd_vt < 6 {
        fd_vt
    } else {
        unsafe { wenkernel_vt_active() }
    };
    let rc = match req {
        VT_OPENQRY => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let v = unsafe { wenkernel_vt_openqry() } as i32;
            let b = v.to_ne_bytes();
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return Some(-EFAULT);
            }
            0
        }
        VT_GETMODE => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let mut m = [0u8; 8];
            let r = unsafe { wenkernel_vt_get_mode_data(vt, m.as_mut_ptr()) };
            if r != 0 {
                return Some(r);
            }
            if !unsafe { copy_to_user(arg as *mut u8, m.as_ptr(), m.len()) } {
                return Some(-EFAULT);
            }
            0
        }
        VT_SETMODE => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let mut m = [0u8; 8];
            if !unsafe { copy_from_user(m.as_mut_ptr(), arg as *const u8, m.len()) } {
                return Some(-EFAULT);
            }
            unsafe { wenkernel_vt_set_mode_data(vt, m.as_ptr()) }
        }
        VT_GETSTATE => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let mut active = 0u16;
            let mut state = 0u16;
            let mut sig = 0u16;
            let r = unsafe {
                wenkernel_vt_get_state(vt, &mut active, &mut state, &mut sig)
            };
            if r != 0 {
                return Some(r);
            }
            let mut b = [0u8; 6];
            b[0..2].copy_from_slice(&active.to_ne_bytes());
            b[2..4].copy_from_slice(&sig.to_ne_bytes());
            b[4..6].copy_from_slice(&state.to_ne_bytes());
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return Some(-EFAULT);
            }
            0
        }
        VT_SENDSIG => -ENOTTY,
        VT_RELDISP => unsafe { wenkernel_vt_release_display(vt, arg as i32) },
        VT_ACTIVATE => {
            let n = arg as u32;
            if n < 1 || n > 6 {
                return Some(-EINVAL);
            }
            unsafe { wenkernel_vt_activate(n - 1) }
        }
        VT_WAITACTIVE => {
            let n = arg as u32;
            if n < 1 || n > 6 {
                return Some(-EINVAL);
            }
            unsafe { wenkernel_vt_wait_active(n - 1) }
        }
        VT_DISALLOCATE => {
            let n = arg as u32;
            if n < 1 || n > 6 {
                return Some(-EINVAL);
            }
            unsafe { wenkernel_vt_disallocate(n - 1) }
        }
        VT_RESIZE | VT_RESIZEX => 0,
        VT_LOCKSWITCH => unsafe { wenkernel_vt_lock_switch(vt, 1) },
        VT_UNLOCKSWITCH => unsafe { wenkernel_vt_lock_switch(vt, 0) },
        KDGETMODE => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let v = unsafe { wenkernel_fb_get_graphics(vt) };
            let b = v.to_ne_bytes();
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return Some(-EFAULT);
            }
            0
        }
        KDSETMODE => {
            let on = if (arg as i32) == 1 { 1 } else { 0 };
            unsafe { wenkernel_fb_set_graphics(vt, on) as i64 }
        }
        KDGKBMODE => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let v = unsafe { wenkernel_vt_get_kbd_mode(vt) } as i32;
            let b = v.to_ne_bytes();
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return Some(-EFAULT);
            }
            0
        }
        KDSKBMODE => unsafe { wenkernel_vt_set_kbd_mode(vt, arg as i32) },
        KDGKBMETA => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let v = unsafe { wenkernel_vt_get_kbd_meta(vt) } as i32;
            let b = v.to_ne_bytes();
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return Some(-EFAULT);
            }
            0
        }
        KDSKBMETA => unsafe { wenkernel_vt_set_kbd_meta(vt, arg as i32) },
        KDGKBLED | KDGETLED => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            let v = unsafe { wenkernel_vt_get_kbd_led(vt) } as i32;
            let b = v.to_ne_bytes();
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return Some(-EFAULT);
            }
            0
        }
        KDSKBLED | KDSETLED => unsafe { wenkernel_vt_set_kbd_led(vt, arg as i32) },
        KDGKBTYPE => 2, /* KB_101 */
        KDENABIO | KDDISABIO | KDMKTONE | KIOCSOUND => 0,
        _ => {
            if (req & 0xFF00) == 0x5600 || (req & 0xFF00) == 0x4B00 {
                -ENOTTY
            } else {
                return None;
            }
        }
    };
    Some(rc)
}

fn sys_fbdev_ioctl(_fd: u64, req: u64, arg: u64) -> i64 {
    const FBIOGET_VSCREENINFO: u64 = 0x4600;
    const FBIOPUT_VSCREENINFO: u64 = 0x4601;
    const FBIOGET_FSCREENINFO: u64 = 0x4602;
    const FBIOGETCMAP: u64 = 0x4604;
    const FBIOPUTCMAP: u64 = 0x4605;
    const FBIOPAN_DISPLAY: u64 = 0x4606;
    const FBIOBLANK: u64 = 0x4611;
    const FBIO_WAITFORVSYNC: u64 = 0x40044620;

    if unsafe { wenkernel_fb_present() } == 0 {
        return -ENODEV;
    }
    let mut phys = 0u64;
    let mut size = 0u64;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut pitch = 0u32;
    let mut depth = 0u32;
    let mut rpos = 0u32;
    let mut rlen = 0u32;
    let mut gpos = 0u32;
    let mut glen = 0u32;
    let mut bpos = 0u32;
    let mut blen = 0u32;
    let gr = unsafe {
        wenkernel_fb_geometry(
            &mut phys,
            &mut size,
            &mut width,
            &mut height,
            &mut pitch,
            &mut depth,
            &mut rpos,
            &mut rlen,
            &mut gpos,
            &mut glen,
            &mut bpos,
            &mut blen,
        )
    };
    if gr != 0 {
        return gr as i64;
    }
    match req {
        FBIOGET_VSCREENINFO => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 160];
            cvt_put_u32(&mut b, 0, width);
            cvt_put_u32(&mut b, 4, height);
            cvt_put_u32(&mut b, 8, width);
            cvt_put_u32(&mut b, 12, height);
            cvt_put_u32(&mut b, 24, depth);
            cvt_put_u32(&mut b, 32, rpos);
            cvt_put_u32(&mut b, 36, rlen);
            cvt_put_u32(&mut b, 44, gpos);
            cvt_put_u32(&mut b, 48, glen);
            cvt_put_u32(&mut b, 56, bpos);
            cvt_put_u32(&mut b, 60, blen);
            cvt_put_u32(&mut b, 84, 0); /* FB_ACTIVATE_NOW */
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return -EFAULT;
            }
            0
        }
        FBIOGET_FSCREENINFO => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 80];
            let id = b"wenkernel";
            b[..id.len()].copy_from_slice(id);
            cvt_put_u64(&mut b, 16, phys);
            cvt_put_u32(&mut b, 24, size as u32);
            cvt_put_u32(&mut b, 28, 0); /* FB_TYPE_PACKED_PIXELS */
            cvt_put_u32(&mut b, 36, 2); /* FB_VISUAL_TRUECOLOR */
            cvt_put_u32(&mut b, 48, pitch);
            if !unsafe { copy_to_user(arg as *mut u8, b.as_ptr(), b.len()) } {
                return -EFAULT;
            }
            0
        }
        FBIOPUT_VSCREENINFO => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 160];
            if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, b.len()) } {
                return -EFAULT;
            }
            0
        }
        FBIOGETCMAP => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 40];
            if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, b.len()) } {
                return -EFAULT;
            }
            let start = cvt_get_u32(&b, 0);
            let len = cvt_get_u32(&b, 4);
            if len == 0 {
                return 0;
            }
            if start >= 16 || len > 16 - start {
                return -EINVAL;
            }
            let rp = cvt_get_u64(&b, 8);
            let gp = cvt_get_u64(&b, 16);
            let bp = cvt_get_u64(&b, 24);
            let tp = cvt_get_u64(&b, 32);
            let mut r = [0u16; 16];
            let mut g = [0u16; 16];
            let mut bl = [0u16; 16];
            let mut t = [0u16; 16];
            let cr = unsafe {
                wenkernel_fb_cmap_get(
                    start,
                    len,
                    r.as_mut_ptr(),
                    g.as_mut_ptr(),
                    bl.as_mut_ptr(),
                    t.as_mut_ptr(),
                )
            };
            if cr != 0 {
                return cr as i64;
            }
            let n = (len * 2) as usize;
            if rp != 0 && !unsafe { copy_to_user(rp as *mut u8, r.as_ptr() as *const u8, n) } {
                return -EFAULT;
            }
            if gp != 0 && !unsafe { copy_to_user(gp as *mut u8, g.as_ptr() as *const u8, n) } {
                return -EFAULT;
            }
            if bp != 0 && !unsafe { copy_to_user(bp as *mut u8, bl.as_ptr() as *const u8, n) } {
                return -EFAULT;
            }
            if tp != 0 && !unsafe { copy_to_user(tp as *mut u8, t.as_ptr() as *const u8, n) } {
                return -EFAULT;
            }
            0
        }
        FBIOPUTCMAP => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 40];
            if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, b.len()) } {
                return -EFAULT;
            }
            let start = cvt_get_u32(&b, 0);
            let len = cvt_get_u32(&b, 4);
            if len == 0 {
                return 0;
            }
            if start >= 16 || len > 16 - start {
                return -EINVAL;
            }
            let rp = cvt_get_u64(&b, 8);
            let gp = cvt_get_u64(&b, 16);
            let bp = cvt_get_u64(&b, 24);
            let tp = cvt_get_u64(&b, 32);
            let mut r = [0u16; 16];
            let mut g = [0u16; 16];
            let mut bl = [0u16; 16];
            let mut t = [0u16; 16];
            let n = (len * 2) as usize;
            if rp != 0 && !unsafe { copy_from_user(r.as_mut_ptr() as *mut u8, rp as *const u8, n) } {
                return -EFAULT;
            }
            if gp != 0 && !unsafe { copy_from_user(g.as_mut_ptr() as *mut u8, gp as *const u8, n) } {
                return -EFAULT;
            }
            if bp != 0 && !unsafe { copy_from_user(bl.as_mut_ptr() as *mut u8, bp as *const u8, n) } {
                return -EFAULT;
            }
            if tp != 0 && !unsafe { copy_from_user(t.as_mut_ptr() as *mut u8, tp as *const u8, n) } {
                return -EFAULT;
            }
            let cr = unsafe {
                wenkernel_fb_cmap_set(
                    start,
                    len,
                    r.as_ptr(),
                    g.as_ptr(),
                    bl.as_ptr(),
                    t.as_ptr(),
                )
            };
            cr as i64
        }
        FBIOPAN_DISPLAY => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 160];
            if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, b.len()) } {
                return -EFAULT;
            }
            if cvt_get_u32(&b, 16) != 0 || cvt_get_u32(&b, 20) != 0 {
                return -EINVAL;
            }
            0
        }
        FBIOBLANK => 0,
        FBIO_WAITFORVSYNC => 0,
        _ => -ENOTTY,
    }
}

fn sys_ioctl(_fd: u64, req: u64, arg: u64) -> i64 {
    const TCGETS: u64 = 0x5401;
    const TCSETS: u64 = 0x5402;
    const TCSETSW: u64 = 0x5403;
    const TCSETSF: u64 = 0x5404;
    const TIOCGWINSZ: u64 = 0x5413;
    const TIOCSCTTY: u64 = 0x540E;
    const TIOCNOTTY: u64 = 0x5422;
    const TIOCGPGRP: u64 = 0x540F;
    const TIOCSPGRP: u64 = 0x5410;

    /* M22：pty fd 的 ioctl 面。必须排在所有其他分派之前——TCGETS 等请求
     * 号与 console 相同，但状态在 pty 槽里（master 与 slave 各自一份）。 */
    let mut pty_slot: i32 = -1;
    let mut pty_master: i32 = 0;
    if unsafe { wenkernel_vfs_fd_pty(_fd as i64, &mut pty_slot, &mut pty_master) } == 0 {
        return sys_pty_ioctl(pty_slot, pty_master != 0, req, arg);
    }

    /* M10.11：fd>=3 的 VFS tty（如 getty 打开的 /dev/ttyS0）同样走控制台
     * termios 静态子集，去掉旧的 fd>=3 -> -ENOTTY 一刀切（普通文件 fd 调
     * TCGETS 也返回该视图，属已知偏差）。TIOCSCTTY 的 arg 是 force 标志
     * 可为 0，必须放在 arg==0 的 EFAULT 预检之前；M10.33 起真实登记
     * 控制会话并认领前台组。TIOCNOTTY 仍是接受即成功的桩（无剥离语义）。 */
    /* M10.22：SIOCGIF* 一族（0x89xx）网络接口查询。仅 socket fd 可收发
     * 该族请求，其他 fd 与 Linux 一样回 -ENOTTY；写请求与未知 0x89xx 由
     * net/ifconf.cpp 统一回 -EPERM / -EOPNOTSUPP。 */
    if (req >> 8) == 0x89 {
        if unsafe { wenkernel_vfs_fd_kind(_fd as i64) } != KIND_SOCKET {
            return -ENOTTY;
        }
        return sys_net_if_ioctl(req, arg);
    }

    /* M11.2：DRM 'd' 族（type 字节 0x64，含 /dev/dri/card0 的 KMS ioctl）。
     * 整族转发 C 层 drivers/drm/drm.cpp；seq==0 表示不是 DRM fd（或句柄
     * 已过期），与 Linux 一样回 -ENOTTY。arg==0 的普遍 EFAULT 预检在其后，
     * DRM 自行做指针预检。 */
    if (req >> 8) & 0xFF == 0x64 {
        let seq = unsafe { wenkernel_vfs_drm_fd_seq(_fd as i64) };
        if seq == 0 {
            return -ENOTTY;
        }
        return unsafe { wenkernel_drm_ioctl(_fd as i32, req as u32, arg, seq) };
    }

    /* M11.7：evdev 'E' 族（type 字节 0x45）。必须在 arg==0 的 EFAULT 预检
     * 之前分派：EVIOCGRAB/EVIOCREVOKE 的 arg 是取值（0 = 释放抓取），
     * 不是用户指针。非 evdev fd 统一返 -ENOTTY。 */
    if (req >> 8) & 0xFF == 0x45 {
        return sys_evdev_ioctl(_fd, req as u32, arg);
    }

    /* M11.9：uinput 'U' 族（type 字节 0x55）。必须在 arg==0 的 EFAULT 预检
     * 之前分派：UI_DEV_CREATE / UI_DEV_DESTROY 是 _IO（无参数，arg 常为 0）。
     * 非 uinput fd 统一返 -EBADF。 */
    if (req >> 8) & 0xFF == 0x55 {
        return unsafe { wenkernel_uinput_ioctl(_fd as i32, req as u32, arg) };
    }

    /* M18：userfaultfd 'AA' 族（type 字节 0xAA）。必须在 arg==0 的 EFAULT
     * 预检之前分派：UFFDIO_API/REGISTER/COPY/... 的 arg 都是用户结构指针，
     * 由 C 层自行预检；非 userfaultfd fd 统一返 -ENOTTY（Linux 同语义）。 */
    if (req >> 8) & 0xFF == 0xAA {
        return unsafe { wenkernel_uffd_ioctl(_fd as i32, req as u32, arg) };
    }

    /* fbdev 'F' requests (type byte 0x46): handled before fdkind checks;
     * non-/dev/fb0 fds yield -ENOTTY. */
    if (req >> 8) & 0xFF == 0x46 {
        if unsafe { wenkernel_vfs_fd_is_fb(_fd as i64) } == 0 {
            return -ENOTTY;
        }
        return sys_fbdev_ioctl(_fd, req, arg);
    }

    /* 只有 console 占位 fd、devfs tty 设备或 pty（已在上方分派）接受 tty
     * ioctl；普通文件 fd 回 -ENOTTY（Linux 语义）。 */
    let fdkind = unsafe { wenkernel_vfs_fd_kind(_fd as i64) };
    if fdkind < 0 {
        return fdkind;
    }
    if fdkind != KIND_CONSOLE && fd_vt_index_opt(_fd).is_none() {
        return -ENOTTY;
    }
    let vt = ioctl_vt_index(_fd);
    /* VT_*（0x5600）与 KD*（0x4B00）控制台 ioctl；在 arg==0 统一
     * EFAULT 预检之前处理（KD 部分请求无指针参数）。 */
    if (req & 0xFF00) == 0x5600 || (req & 0xFF00) == 0x4B00 {
        if let Some(r) = sys_console_ioctl(vt, req, arg) {
            return r;
        }
    }
    match req {
        TIOCSCTTY => return unsafe { wenkernel_vt_set_controlling(vt) },
        /* M24：真正剥离会话/前台组，不再接受即成功。 */
        TIOCNOTTY => return unsafe { wenkernel_vt_release_controlling(vt) },
        /* getty/shell 的 tcsetpgrp：POSIX 形态是 `ioctl(fd, TIOCSPGRP, &pgid)`
         * ——arg 是**指向 pid_t 的指针**（musl `tcsetpgrp` 与 glibc 都传 &pid），
         * 不是 pid 值本身。M10.33 起读 4 字节 pid_t 后转发内核 tty 的前台组
         * 设置；组校验失败返回 -EINVAL（pgid<=0）/-EPERM（组不存在或不属于
         * 本 tty 的控制会话），错误码数值与 Linux 一致直接透传。
         * 旧代码把 arg 当 pid 值传给桥（当时是「接受即成功」的桩，无差别），
         * 接真桥后会把用户地址当进程组号 → 恒 -EPERM。 */
        TIOCSPGRP => {
            if arg == 0 {
                return -EFAULT;
            }
            let mut b = [0u8; 4];
            if !unsafe { copy_from_user(b.as_mut_ptr(), arg as *const u8, 4) } {
                return -EFAULT;
            }
            return unsafe { wenkernel_vt_set_pgrp(vt, i32::from_ne_bytes(b) as i64) };
        }
        _ => {}
    }

    if arg == 0 {
        return -EFAULT;
    }

    match req {
        TCGETS => {
            let mut t = [0u8; 36];
            /* M10.32：内核 tty 层的 termios 活动设置（36 字节内核布局：
             * 4×u32 标志 + c_line@16 + cc[19]@17）。 */
            if unsafe { wenkernel_vt_get_termios(vt, t.as_mut_ptr(), 36) } != 0 {
                return -EIO;
            }
            if !unsafe { copy_to_user(arg as *mut u8, t.as_ptr(), t.len()) } {
                return -EFAULT;
            }
            0
        }
        TCSETS | TCSETSW | TCSETSF => {
            let mut t = [0u8; 36];
            if !unsafe { copy_from_user(t.as_mut_ptr(), arg as *const u8, t.len()) } {
                return -EFAULT;
            }
            /* M10.32：写入真实生效（丢弃未提交行缓冲，与 Linux 一致）。
             * 输出同步直写无 TX 队列，TCSETSW 的 drain 自然成立；TCSETSF
             * 额外丢弃已提交未读的输入队列。 */
            let r = unsafe { wenkernel_vt_set_termios(vt, t.as_ptr(), 36) };
            if r == 0 && req == TCSETSF {
                return unsafe { wenkernel_vt_flush_input(vt) };
            }
            r
        }
        TIOCGWINSZ => {
            let mut rows = 24u32;
            let mut cols = 80u32;
            unsafe { wenkernel_vt_winsize(vt, &mut rows, &mut cols) };
            let mut ws = [0u8; 8];
            ws[0..2].copy_from_slice(&(rows as u16).to_ne_bytes());
            ws[2..4].copy_from_slice(&(cols as u16).to_ne_bytes());
            if !unsafe { copy_to_user(arg as *mut u8, ws.as_ptr(), ws.len()) } {
                return -EFAULT;
            }
            0
        }
        /* M10.33：tcgetpgrp——回填真实前台进程组；fg==0（尚无前台组，
         * 且尚未被读路径隐式认领）时回填调用者自身 pgid。必须非 0：
         * busybox ash setjobctl 的 while(1) 比较 tcgetpgrp(fd) ==
         * getpgrp()，回填 0 会让它永远不等、无限 killpg(SIGTTIN) 自旋
         * （用户态死循环，表现为无提示符、无读、内核仍活）。 */
        TIOCGPGRP => {
            let mut fg = unsafe { wenkernel_vt_get_pgrp(vt) } as i64;
            if fg == 0 {
                fg = unsafe { wenkernel_task_pgid() } as i64;
            }
            let pid = (fg as u32).to_ne_bytes();
            if !unsafe { copy_to_user(arg as *mut u8, pid.as_ptr(), pid.len()) } {
                return -EFAULT;
            }
            0
        }
        _ => -ENOTTY,
    }
}

/// M10.22：SIOCGIF* 网络 ioctl 查询分派。
/// 请求值与 Linux sockios.h 一致；布局见 net/ifconf.h 注释。
fn sys_net_if_ioctl(req: u64, arg: u64) -> i64 {
    const SIOCGIFCONF: u64 = 0x8912;
    const SIOCADDRT: u64 = 0x890B;
    const SIOCDELRT: u64 = 0x890C;
    const EINVAL: i64 = 22;

    /* M10.31：路由 ioctl 的 rtentry 是 120 字节且含 rt_dev 用户指针
     * （offset 88），先整体拷入内核，再按指针解引用 16 字节接口名
     * （与 Linux 一律按 IFNAMSIZ 拷贝一致），不回写 rtentry。 */
    if req == SIOCADDRT || req == SIOCDELRT {
        let mut rt = [0u8; 120];
        if arg == 0 || !unsafe { copy_from_user(rt.as_mut_ptr(), arg as *const u8, 120) } {
            return -EFAULT;
        }
        let dev_ptr = u64::from_ne_bytes([
            rt[88], rt[89], rt[90], rt[91], rt[92], rt[93], rt[94], rt[95],
        ]);
        let mut dev = [0u8; 16];
        let dev_ptr_arg: *const u8 = if dev_ptr != 0 {
            if !unsafe { copy_from_user(dev.as_mut_ptr(), dev_ptr as *const u8, 16) } {
                return -EFAULT;
            }
            dev.as_ptr()
        } else {
            core::ptr::null()
        };
        return unsafe { wenkernel_net_rt_ioctl(req as u32, rt.as_ptr(), dev_ptr_arg) };
    }

    /* SIOCGIFCONF：读 16 字节 ifconf（ifc_len + pad + ifc_buf 指针），
     * 枚举结果写回 ifc_buf 指向的区间并回写实际字节数。 */
    if req == SIOCGIFCONF {
        let mut ifc = [0u8; 16];
        if arg == 0 || !unsafe { copy_from_user(ifc.as_mut_ptr(), arg as *const u8, 16) } {
            return -EFAULT;
        }
        let want = i32::from_ne_bytes([ifc[0], ifc[1], ifc[2], ifc[3]]);
        let buf = u64::from_ne_bytes([
            ifc[8], ifc[9], ifc[10], ifc[11], ifc[12], ifc[13], ifc[14], ifc[15],
        ]) as *mut u8;
        if want < 0 {
            return -EINVAL;
        }
        if want == 0 || buf.is_null() {
            /* 容量 0：仅回写 ifc_len = 0（Linux 同）。 */
            ifc[0..4].copy_from_slice(&0i32.to_ne_bytes());
            if !unsafe { copy_to_user(arg as *mut u8, ifc.as_ptr(), 16) } {
                return -EFAULT;
            }
            return 0;
        }
        let mut entries = [0u8; 40 * 8]; /* kMaxInterfaces = 4，留余量 */
        let mut filled: u32 = 0;
        let rc = unsafe {
            wenkernel_net_if_conf(entries.as_mut_ptr(), entries.len() as u32, &mut filled)
        };
        if rc != 0 {
            return rc;
        }
        /* 容量不足整条目时截断到 40 字节整数倍（Linux 语义）。 */
        let copy = (want as u32).min(filled) / 40 * 40;
        if copy > 0 {
            if !unsafe { copy_to_user(buf, entries.as_ptr(), copy as usize) } {
                return -EFAULT;
            }
        }
        ifc[0..4].copy_from_slice(&(copy as i32).to_ne_bytes());
        if !unsafe { copy_to_user(arg as *mut u8, ifc.as_ptr(), 16) } {
            return -EFAULT;
        }
        return 0;
    }

    /* 其余查询：40 字节 ifreq 双向缓冲。 */
    let mut ifr = [0u8; 40];
    if arg == 0 || !unsafe { copy_from_user(ifr.as_mut_ptr(), arg as *const u8, 40) } {
        return -EFAULT;
    }
    let rc = unsafe { wenkernel_net_if_ioctl(req as u32, ifr.as_mut_ptr()) };
    if rc != 0 {
        return rc; /* -EPERM / -ENODEV / -EOPNOTSUPP 等，直接透传 */
    }
    if !unsafe { copy_to_user(arg as *mut u8, ifr.as_ptr(), 40) } {
        return -EFAULT;
    }
    0
}

fn sys_ok3(_a1: u64, _a2: u64, _a3: u64) -> i64 {
    0
}

/* ---- M8.8 信号 syscall（Linux x86_64 ABI） ---- */

const SIGSET_SIZE: u64 = 8; /* _NSIG/8：Linux x86_64 为 64 位信号集 */
const EINTR: i64 = 4;

/// `rt_sigaction(2)`：act/oldact 为 32 字节内核布局（handler/flags/restorer/mask）。
fn sys_rt_sigaction(sig: u64, act: u64, oldact: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != SIGSET_SIZE {
        return -EINVAL;
    }
    let mut abuf = [0u8; 32];
    let mut obuf = [0u8; 32];
    let actp = if act != 0 {
        if !unsafe { copy_from_user(abuf.as_mut_ptr(), act as *const u8, 32) } {
            return -EFAULT;
        }
        abuf.as_ptr()
    } else {
        ptr::null()
    };
    let r = unsafe {
        wenkernel_signal_action(
            sig as i64,
            actp,
            if oldact != 0 { obuf.as_mut_ptr() } else { ptr::null_mut() },
        )
    };
    if r == 0 && oldact != 0 && !unsafe { copy_to_user(oldact as *mut u8, obuf.as_ptr(), 32) } {
        return -EFAULT;
    }
    r
}

/// `rt_sigprocmask(2)`：set/oldset 为 8 字节信号集。
fn sys_rt_sigprocmask(how: u64, set: u64, oldset: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != SIGSET_SIZE {
        return -EINVAL;
    }
    let mut sbuf = [0u64; 1];
    let mut obuf = [0u64; 1];
    let setp = if set != 0 {
        if !unsafe { copy_from_user(sbuf.as_mut_ptr() as *mut u8, set as *const u8, 8) } {
            return -EFAULT;
        }
        sbuf.as_ptr()
    } else {
        ptr::null()
    };
    let r = unsafe {
        wenkernel_signal_procmask(
            how as i64,
            setp,
            if oldset != 0 { obuf.as_mut_ptr() } else { ptr::null_mut() },
        )
    };
    if r == 0 && oldset != 0 && !unsafe {
        copy_to_user(oldset as *mut u8, obuf.as_ptr() as *const u8, 8)
    } {
        return -EFAULT;
    }
    r
}

/// `pause(2)`：阻塞直到出现可递送信号，返回 -EINTR（递送在返回路径完成）。
fn sys_pause() -> i64 {
    unsafe { wenkernel_signal_wait_interruptible() };
    -EINTR
}

fn sys_kill(pid: u64, sig: u64) -> i64 {
    /* M12：正 pid 是局部号，换算成内核全局号；0/-1/负数进程组原样透传
     * （进程组 id 尚无命名空间映射，记偏差）。 */
    let p = if (pid as i64) > 0 {
        let g = unsafe { wenkernel_ns_pid_global(pid) };
        if g <= 0 {
            return -ESRCH;
        }
        g
    } else {
        pid as i64
    };
    unsafe { wenkernel_signal_kill(p, sig as i64) }
}

fn sys_tkill(tid: u64, sig: u64) -> i64 {
    let g = unsafe { wenkernel_ns_pid_global(tid) };
    if g <= 0 {
        return -ESRCH;
    }
    unsafe { wenkernel_signal_tkill(g, sig as i64) }
}

fn sys_tgkill(tgid: u64, tid: u64, sig: u64) -> i64 {
    let gt = unsafe { wenkernel_ns_pid_global(tgid) };
    let gi = unsafe { wenkernel_ns_pid_global(tid) };
    if gt <= 0 || gi <= 0 {
        return -ESRCH;
    }
    unsafe { wenkernel_signal_tgkill(gt, gi, sig as i64) }
}

/// `rt_sigpending(2)`：写出当前已阻塞的待决信号集（pending & blocked）。
fn sys_rt_sigpending(set: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != SIGSET_SIZE {
        return -EINVAL;
    }
    let v = unsafe { wenkernel_signal_pending() };
    if !unsafe { copy_to_user(set as *mut u8, &v as *const u64 as *const u8, 8) } {
        return -EFAULT;
    }
    0
}

/// `rt_sigtimedwait(2)`：取走 set 中一个待决信号（不递送），可选超时。
fn sys_rt_sigtimedwait(set: u64, info: u64, timeout: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != SIGSET_SIZE {
        return -EINVAL;
    }
    let mut sbuf = [0u64; 1];
    if !unsafe { copy_from_user(sbuf.as_mut_ptr() as *mut u8, set as *const u8, 8) } {
        return -EFAULT;
    }
    let freq = unsafe { wenkernel_timer_frequency() } as u128;
    if freq == 0 {
        return -ENOSYS;
    }
    let mut end_ns: Option<u128> = None;
    if timeout != 0 {
        let sec = unsafe { ptr::read_volatile(timeout as *const i64) };
        let nsec = unsafe { ptr::read_volatile((timeout + 8) as *const i64) };
        if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
            return -EINVAL;
        }
        let now = (unsafe { wenkernel_uptime_ticks() } as u128) * 1_000_000_000u128 / freq;
        end_ns = Some(now + (sec as u128) * 1_000_000_000u128 + nsec as u128);
    }
    loop {
        let sig = unsafe { wenkernel_signal_take(sbuf[0]) };
        if sig > 0 {
            if info != 0 {
                let mut buf = [0u8; 128];
                buf[0..4].copy_from_slice(&(sig as u32).to_ne_bytes());
                /* si_code：SI_USER=0（内核桥仅记录来源 pid，不细分） */
                if !unsafe { copy_to_user(info as *mut u8, buf.as_ptr(), 128) } {
                    return -EFAULT;
                }
            }
            return sig;
        }
        if let Some(end) = end_ns {
            let now = (unsafe { wenkernel_uptime_ticks() } as u128) * 1_000_000_000u128 / freq;
            if now >= end {
                return -11; /* -EAGAIN */
            }
        }
        /* 存在其它可递送信号：让返回路径先递送（本调用以 -EINTR 结束）。 */
        if unsafe { wenkernel_signal_deliverable() } != 0 {
            return -EINTR;
        }
        /* 真睡眠 1 tick 后复查。不能用 sched_yield：busybox init 在这里
         * （syscall 入口，IF 已清）忙轮询时 schedule() 走「只有自己可运行」
         * 的短路分支，既不改栈也不恢复 IF → 时钟中断再也投不进来，
         * 系统看起来彻底冻结。 */
        unsafe { wenkernel_task_sleep_ticks(1) };
    }
}

/// `rt_sigsuspend(2)`：临时替换掩码并等待信号，返回 -EINTR 并恢复旧掩码。
fn sys_rt_sigsuspend(set: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != SIGSET_SIZE {
        return -EINVAL;
    }
    let mut sbuf = [0u64; 1];
    if !unsafe { copy_from_user(sbuf.as_mut_ptr() as *mut u8, set as *const u8, 8) } {
        return -EFAULT;
    }
    let old = unsafe { wenkernel_signal_mask_set(sbuf[0]) };
    unsafe { wenkernel_signal_wait_interruptible() };
    unsafe { wenkernel_signal_mask_restore(old) };
    -EINTR
}

/// `sigaltstack(2)`：ss/old_ss 为 24 字节 stack_t。
fn sys_sigaltstack(ss: u64, old_ss: u64) -> i64 {
    let mut sbuf = [0u8; 24];
    let mut obuf = [0u8; 24];
    let ssp = if ss != 0 {
        if !unsafe { copy_from_user(sbuf.as_mut_ptr(), ss as *const u8, 24) } {
            return -EFAULT;
        }
        sbuf.as_ptr()
    } else {
        ptr::null()
    };
    let r = unsafe {
        wenkernel_signal_altstack(
            ssp,
            if old_ss != 0 { obuf.as_mut_ptr() } else { ptr::null_mut() },
        )
    };
    if r == 0 && old_ss != 0 && !unsafe { copy_to_user(old_ss as *mut u8, obuf.as_ptr(), 24) } {
        return -EFAULT;
    }
    r
}

fn sys_set_tid_address(tidptr: u64) -> i64 {
    let pid = unsafe { wenkernel_current_pid() } as i64;
    /* Linux 语义：只登记退出时要清零并 futex 唤醒的地址，不立即写值。
     * 旧实现把 pid 写进 tidptr，而 musl 传的是 &__thread_list_lock，
     * 直接毒化线程链表锁（见 kernel/sched/task.cpp 的同名桥注释）。 */
    unsafe { wenkernel_task_set_clear_child_tid(tidptr) };
    pid
}

fn sys_gettid() -> i64 {
    unsafe { wenkernel_current_pid() as i64 }
}

/// futex 超时参数（`struct timespec`，16 字节）→ 绝对到期 tick。
/// `absolute`：FUTEX_WAIT_BITSET 为绝对时间（默认 CLOCK_MONOTONIC），其余为相对。
/// 返回 Ok(0) = 无限；Err(errno) = 参数非法。
fn futex_deadline(timeout: u64, absolute: bool) -> Result<u64, i64> {
    if timeout == 0 {
        return Ok(0);
    }
    let mut ts = [0u8; 16];
    if !unsafe { copy_from_user(ts.as_mut_ptr(), timeout as *const u8, ts.len()) } { return Err(-EFAULT); }
    let sec = i64::from_ne_bytes(ts[0..8].try_into().unwrap());
    let nsec = i64::from_ne_bytes(ts[8..16].try_into().unwrap());
    if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
        return Err(-EINVAL);
    }
    let freq = unsafe { wenkernel_timer_frequency() };
    if freq == 0 {
        return Err(-ENOSYS);
    }
    let now_ticks = unsafe { wenkernel_uptime_ticks() };
    let target_ns =
        (sec as u128) * 1_000_000_000u128 + (nsec as u128);
    let delta_ns: i128 = if absolute {
        let now_ns =
            ((now_ticks as u128) * 1_000_000_000u128 / (freq as u128)) as i128;
        target_ns as i128 - now_ns
    } else {
        target_ns as i128
    };
    if delta_ns <= 0 {
        return Ok(1); /* 已过期：用最早 tick 触发超时 */
    }
    let delta_ticks =
        ((delta_ns as u128) * (freq as u128) + 999_999_999u128) / 1_000_000_000u128;
    let dl = now_ticks.wrapping_add(delta_ticks as u64);
    Ok(if dl == 0 { 1 } else { dl })
}

/// `futex(2)`：WAIT/WAIT_BITSET/WAKE/WAKE_BITSET/REQUEUE/CMP_REQUEUE 子集。
/// FUTEX_PRIVATE_FLAG / FUTEX_CLOCK_REALTIME 被忽略（本实现均按进程内 + 单调钟处理）。
fn sys_futex(uaddr: u64, op: u64, val: u64, timeout: u64, uaddr2: u64, val3: u64) -> i64 {
    let cmd = op & FUTEX_CMD_MASK;
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT_BITSET {
                if val3 == 0 {
                    return -EINVAL;
                }
                val3 as u32
            } else {
                FUTEX_ANY
            };
            let dl = match futex_deadline(timeout, cmd == FUTEX_WAIT_BITSET) {
                Ok(d) => d,
                Err(e) => return e,
            };
            unsafe { wenkernel_futex_wait(uaddr, val as u32, bitset, dl) }
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE_BITSET {
                if val3 == 0 {
                    return -EINVAL;
                }
                val3 as u32
            } else {
                FUTEX_ANY
            };
            unsafe { wenkernel_futex_wake(uaddr, val as u32, bitset) }
        }
        FUTEX_REQUEUE => {
            /* 参数复用：timeout 槽为 requeue 数量。 */
            unsafe { wenkernel_futex_requeue(uaddr, uaddr2, val as u32, timeout as u32, 0) }
        }
        FUTEX_CMP_REQUEUE => {
            unsafe { wenkernel_futex_requeue(uaddr, uaddr2, val as u32, timeout as u32, val3) }
        }
        _ => -ENOSYS,
    }
}

/// 系统调用 ABI。Linux 与 WenKernel 原生 ABI 共用 CPU 入口，但不共用号表、
/// 参数预检或错误码语义。
#[derive(Clone, Copy, PartialEq, Eq)]
enum SyscallAbi {
    Linux,
    WenKernelNative,
}

/// 唯一的 ABI 边界：小于 WN_SYSCALL_BASE 的号属于 Linux，
/// 基址及以上属于 WenKernel 原生 ABI（未知号也由对应 ABI 返回自己的 ENOSYS）。
fn classify_syscall_abi(number: u64) -> SyscallAbi {
    if number >= native::WN_SYSCALL_BASE {
        SyscallAbi::WenKernelNative
    } else {
        SyscallAbi::Linux
    }
}

/// 未实现系统调用 trace 的一次性发票位：512 个号 × 1 bit（16 × u32）。
/// 去重是必要的——用户程序如果在循环里调未实现号，逐次打印会把串口刷满，
/// 而这条 trace 的本意只是「让真实缺口露一次头」。
static UNHANDLED_SEEN: [AtomicU32; 16] = [const { AtomicU32::new(0) }; 16];
/// 内核自测故意探测非法号时置位，避免启动日志出现看起来像故障的
/// `[linux-sys] unhandled syscall ...`（`[syscall] self-test` 会断言 -ENOSYS）。
static UNHANDLED_QUIET: AtomicBool = AtomicBool::new(false);

/// 该未实现号是否需要打 trace（每个号只放行第一次；静默窗口内一律不打）。
fn unhandled_should_trace(number: u64) -> bool {
    if UNHANDLED_QUIET.load(Ordering::Relaxed) {
        return false;
    }
    if number >= 512 {
        /* 超出位宽的号（不是任何真实 ABI 号）不参与去重，照打以便定位。 */
        return true;
    }
    let word = (number / 32) as usize;
    let bit = 1u32 << (number % 32);
    UNHANDLED_SEEN[word].fetch_or(bit, Ordering::Relaxed) & bit == 0
}

/* ===== M36 诊断：用户态 syscall trace + 定时器看门狗快照 =====
 * 背景：`iret to Ring3` 之后完全静默（无异常打印、无 unhandled syscall），
 * 需要区分「ld.so/systemd 在用户态死循环」「卡在某个 syscall」「内核在
 * 系统调用里死循环/关中断」。做法：
 *  - `uspace_enter()` 在 iretq 前调用 `wenkernel_usys_trace_enable()`；
 *  - 每次经 `syscall_dispatch` 进入的 syscall 记录号/前三个参数/返回 RIP，
 *    前 128 条逐条打印（带路径的调用附带路径），之后只计数；
 *  - 定时器 tick 每约 1 秒调用 `wenkernel_usys_diag_print()` 打印被中断帧
 *    （cs/rip/rsp/rax）与最近一次 syscall，最多 12 次。若在用户态自旋，cs=0x23
 *    且 rip 基本不变；若卡在内核，cs 为内核段且给出内核 RIP；若关中断卡死
 *    则完全无 [diag] 输出。 */
/* M36：逐条 syscall trace 的上限。6000 条会把启动日志刷到数 MB；800 条足够
 * 覆盖 ld.so/PID1 早期启动，之后只保留非噪声失败（见 usys_trace_ret）。 */
const USYS_TRACE_LIMIT: u64 = 800;
static USYS_TRACE_ON: AtomicBool = AtomicBool::new(false);
static USYS_COUNT: AtomicU64 = AtomicU64::new(0);
static USYS_LAST_SEQ: AtomicU64 = AtomicU64::new(0);
static USYS_LAST_NR: AtomicU64 = AtomicU64::new(0);
static USYS_LAST_A1: AtomicU64 = AtomicU64::new(0);
static USYS_LAST_A2: AtomicU64 = AtomicU64::new(0);
static USYS_LAST_A3: AtomicU64 = AtomicU64::new(0);
static USYS_LAST_A4: AtomicU64 = AtomicU64::new(0);
static USYS_LAST_RIP: AtomicU64 = AtomicU64::new(0);
static EP_LOG_BUDGET: AtomicU64 = AtomicU64::new(24);
/// 最近 16 次 syscall 的环形快照（诊断用）：入口写 nr/a1/a2/a3，返回时写 ret。
static USYS_RING_NR: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static USYS_RING_A1: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static USYS_RING_A2: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static USYS_RING_A3: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static USYS_RING_RET: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// 由 `uspace_enter()` 在 iretq 前调用：打开用户 syscall trace。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_usys_trace_enable() {
    USYS_COUNT.store(0, Ordering::Relaxed);
    USYS_TRACE_ON.store(true, Ordering::Release);
}

/// 看门狗是否已启用（未进入用户态前不打印，避免刷启动日志）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_usys_trace_active() -> u64 {
    if USYS_TRACE_ON.load(Ordering::Acquire) { 1 } else { 0 }
}

fn fmt_hex_into(buf: &mut [u8], pos: &mut usize, v: u64) {
    if *pos + 18 > buf.len() {
        return;
    }
    buf[*pos] = b'0';
    buf[*pos + 1] = b'x';
    *pos += 2;
    let mut started = false;
    let mut i = 16i32;
    while i > 0 {
        i -= 1;
        let d = ((v >> (i * 4)) & 0xF) as u8;
        if d != 0 || started || i == 0 {
            buf[*pos] = b"0123456789abcdef"[d as usize];
            *pos += 1;
            started = true;
        }
    }
}

fn fmt_dec_into(buf: &mut [u8], pos: &mut usize, v: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    let mut x = v;
    loop {
        tmp[n] = b'0' + (x % 10) as u8;
        n += 1;
        x /= 10;
        if x == 0 {
            break;
        }
    }
    if *pos + n > buf.len() {
        return;
    }
    for k in (0..n).rev() {
        buf[*pos] = tmp[k];
        *pos += 1;
    }
}

fn fmt_str_into(buf: &mut [u8], pos: &mut usize, s: &[u8]) {
    for &b in s {
        if *pos >= buf.len() {
            return;
        }
        buf[*pos] = b;
        *pos += 1;
    }
}

fn usys_trace(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, rip: u64) {
    if !USYS_TRACE_ON.load(Ordering::Relaxed) || KERNEL_SELFTEST.load(Ordering::Relaxed) {
        return;
    }
    let seq = USYS_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    USYS_LAST_SEQ.store(seq, Ordering::Relaxed);
    USYS_LAST_NR.store(number, Ordering::Relaxed);
    USYS_LAST_A1.store(a1, Ordering::Relaxed);
    USYS_LAST_A2.store(a2, Ordering::Relaxed);
    USYS_LAST_A3.store(a3, Ordering::Relaxed);
    USYS_LAST_A4.store(a4, Ordering::Relaxed);
    USYS_LAST_RIP.store(rip, Ordering::Relaxed);
    let slot = (seq & 15) as usize;
    USYS_RING_NR[slot].store(number, Ordering::Relaxed);
    USYS_RING_A1[slot].store(a1, Ordering::Relaxed);
    USYS_RING_A2[slot].store(a2, Ordering::Relaxed);
    USYS_RING_A3[slot].store(a3, Ordering::Relaxed);
    USYS_RING_RET[slot].store(u64::MAX, Ordering::Relaxed);
    if seq > USYS_TRACE_LIMIT {
        if seq == USYS_TRACE_LIMIT + 1 {
            let msg = b"[usys] trace limit reached (further syscalls counted only)\r\n";
            unsafe { serial_write(msg.as_ptr(), msg.len()) };
        }
        return;
    }
    let mut buf = [0u8; 320];
    let mut p = 0usize;
    fmt_str_into(&mut buf, &mut p, b"[usys] #");
    fmt_dec_into(&mut buf, &mut p, seq);
    fmt_str_into(&mut buf, &mut p, b" n=");
    fmt_dec_into(&mut buf, &mut p, number);
    fmt_str_into(&mut buf, &mut p, b" a1=");
    fmt_hex_into(&mut buf, &mut p, a1);
    fmt_str_into(&mut buf, &mut p, b" a2=");
    fmt_hex_into(&mut buf, &mut p, a2);
    fmt_str_into(&mut buf, &mut p, b" a3=");
    fmt_hex_into(&mut buf, &mut p, a3);
    fmt_str_into(&mut buf, &mut p, b" a4=");
    fmt_hex_into(&mut buf, &mut p, a4);
    fmt_str_into(&mut buf, &mut p, b" rip=");
    fmt_hex_into(&mut buf, &mut p, rip);
    /* 带路径的调用附带路径串，便于直接对号（open/openat/stat 族/readlink 族）。 */
    let path_ptr = match number {
        83 => Some(a1),
        258 => Some(a2),
        2 | 4 | 6 | 21 | 89 | 166 | 155 | 161 => Some(a1),
        257 | 262 | 267 | 322 | 439 | 303 | 332 => Some(a2),
        _ => None,
    };
    if let Some(pp) = path_ptr {
        let mut pbuf = [0u8; 96];
        if pp != 0 && unsafe { copy_user_cstr_paged(pp, &mut pbuf) } {
            fmt_str_into(&mut buf, &mut p, b" path=");
            let end = pbuf.iter().position(|&b| b == 0).unwrap_or(pbuf.len());
            fmt_str_into(&mut buf, &mut p, &pbuf[..end]);
        }
    }
    /* M36 诊断：mount(165) 附 source/target/fstype；mount 失败时能直接对出挂载点。 */
    if number == 165 {
        for (label, ptr) in [(b" src=".as_slice(), a1), (b" tgt=".as_slice(), a2), (b" fs=".as_slice(), a3)] {
            let mut pbuf = [0u8; 64];
            if ptr != 0 && unsafe { copy_user_cstr_paged(ptr, &mut pbuf) } {
                fmt_str_into(&mut buf, &mut p, label);
                let end = pbuf.iter().position(|&b| b == 0).unwrap_or(pbuf.len());
                fmt_str_into(&mut buf, &mut p, &pbuf[..end]);
            }
        }
    }
    fmt_str_into(&mut buf, &mut p, b"\r\n");
    unsafe { serial_write(buf.as_ptr(), p) };
}

/// 定时器 tick 看门狗调用：打印被中断帧 + 最近一次 syscall 状态。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_usys_diag_print(cs: u64, rip: u64, rsp: u64, rax: u64) {
    if !USYS_TRACE_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut buf = [0u8; 256];
    let mut p = 0usize;
    fmt_str_into(&mut buf, &mut p, b"[diag] cs=");
    fmt_hex_into(&mut buf, &mut p, cs);
    fmt_str_into(&mut buf, &mut p, b" rip=");
    fmt_hex_into(&mut buf, &mut p, rip);
    fmt_str_into(&mut buf, &mut p, b" rsp=");
    fmt_hex_into(&mut buf, &mut p, rsp);
    fmt_str_into(&mut buf, &mut p, b" rax=");
    fmt_hex_into(&mut buf, &mut p, rax);
    fmt_str_into(&mut buf, &mut p, b" | syscalls=");
    fmt_dec_into(&mut buf, &mut p, USYS_COUNT.load(Ordering::Relaxed));
    fmt_str_into(&mut buf, &mut p, b" last_nr=");
    fmt_dec_into(&mut buf, &mut p, USYS_LAST_NR.load(Ordering::Relaxed));
    fmt_str_into(&mut buf, &mut p, b" last_a1=");
    fmt_hex_into(&mut buf, &mut p, USYS_LAST_A1.load(Ordering::Relaxed));
    fmt_str_into(&mut buf, &mut p, b" last_a2=");
    fmt_hex_into(&mut buf, &mut p, USYS_LAST_A2.load(Ordering::Relaxed));
    fmt_str_into(&mut buf, &mut p, b" last_a3=");
    fmt_hex_into(&mut buf, &mut p, USYS_LAST_A3.load(Ordering::Relaxed));
    fmt_str_into(&mut buf, &mut p, b" last_rip=");
    fmt_hex_into(&mut buf, &mut p, USYS_LAST_RIP.load(Ordering::Relaxed));
    fmt_str_into(&mut buf, &mut p, b"\r\n");
    unsafe { serial_write(buf.as_ptr(), p) };
    /* 最近 8 次 syscall 快照（含成功的调用），用于判断用户态在 spin 前是否
     * 还在反复读写某个 fd。 */
    let last = USYS_LAST_SEQ.load(Ordering::Relaxed);
    let first = last.saturating_sub(7).max(1);
    let mut s = first;
    while s <= last {
        let slot = (s & 15) as usize;
        let nr = USYS_RING_NR[slot].load(Ordering::Relaxed);
        let a1 = USYS_RING_A1[slot].load(Ordering::Relaxed);
        let a2 = USYS_RING_A2[slot].load(Ordering::Relaxed);
        let a3 = USYS_RING_A3[slot].load(Ordering::Relaxed);
        let r = USYS_RING_RET[slot].load(Ordering::Relaxed);
        let mut b = [0u8; 192];
        let mut q = 0usize;
        fmt_str_into(&mut b, &mut q, b"[ring] #");
        fmt_dec_into(&mut b, &mut q, s);
        fmt_str_into(&mut b, &mut q, b" n=");
        fmt_dec_into(&mut b, &mut q, nr);
        fmt_str_into(&mut b, &mut q, b" a1=");
        fmt_hex_into(&mut b, &mut q, a1);
        fmt_str_into(&mut b, &mut q, b" a2=");
        fmt_hex_into(&mut b, &mut q, a2);
        fmt_str_into(&mut b, &mut q, b" a3=");
        fmt_hex_into(&mut b, &mut q, a3);
        if r == u64::MAX {
            fmt_str_into(&mut b, &mut q, b" ret=<in-kernel>\r\n");
        } else {
            let signed = r as i64;
            if signed < 0 {
                fmt_str_into(&mut b, &mut q, b" ret=-");
                fmt_dec_into(&mut b, &mut q, (-signed) as u64);
            } else {
                fmt_str_into(&mut b, &mut q, b" ret=");
                fmt_dec_into(&mut b, &mut q, r);
            }
            fmt_str_into(&mut b, &mut q, b"\r\n");
        }
        unsafe { serial_write(b.as_ptr(), q) };
        s += 1;
    }
}

/// Linux 号表分发（纯 Linux ABI：原生号段已由 `syscall_dispatch` 提前分流到
/// `native::native_handle`，本函数不含任何原生号处理）。入口参数校验由
/// `syscall_dispatch` 的 Linux 分支完成；内核自测等直接调用的测试路径不走预检。
fn handle_linux(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    match number {
        SYS_READ => sys_read(a1, a2, a3),
        SYS_WRITE => sys_write(a1, a2, a3),
        SYS_WRITEV => sys_writev(a1, a2, a3),
        SYS_READV => sys_readv(a1, a2, a3),
        SYS_CLOSE => sys_close(a1),
        SYS_FSTAT => sys_fstat(a1, a2),
        SYS_LSEEK => sys_lseek(a1, a2, a3),
        SYS_MMAP => sys_mmap(a1, a2, a3, a4, a5, a6),
        SYS_PREAD64 => sys_pread64(a1, a2, a3, a4),
        SYS_MPROTECT => sys_mprotect(a1, a2, a3),
        SYS_MUNMAP => sys_munmap(a1, a2),
        SYS_MREMAP => sys_mremap(a1, a2, a3, a4),
        SYS_BRK => sys_brk(a1),
        SYS_ARCH_PRCTL => sys_arch_prctl(a1, a2),
        SYS_EXIT => sys_exit(a1),
        SYS_EXIT_GROUP => unsafe { wenkernel_task_exit_group(a1 as i64) },
        SYS_DUP => sys_dup(a1),
        SYS_DUP2 => sys_dup2(a1, a2),
        SYS_DUP3 => sys_dup3(a1, a2, a3),
        SYS_PIPE => sys_pipe(a1),
        SYS_PIPE2 => sys_pipe2(a1, a2),
        SYS_WAIT4 => sys_wait4(a1 as i64, a2, a3, a4),
        SYS_GETPPID => unsafe { wenkernel_ns_ppid() as i64 },
        SYS_SETSID => sys_setsid(),
        SYS_GETPGID => sys_getpgid(a1),
        SYS_SETPGID => sys_setpgid(a1, a2),
        SYS_FSYNC => sys_fsync(a1),
        SYS_FDATASYNC => sys_fsync(a1),
        SYS_GETRUSAGE => sys_getrusage(a1 as i64, a2),
        SYS_SYSINFO => sys_sysinfo(a1),
        SYS_SETREUID => sys_setres_ids(a1, a2, u64::MAX, true, false),
        SYS_SETREGID => sys_setres_ids(a1, a2, u64::MAX, false, false),
        SYS_SETRESUID => sys_setres_ids(a1, a2, a3, true, true),
        SYS_SETRESGID => sys_setres_ids(a1, a2, a3, false, true),
        SYS_GETRESUID => sys_getres(a1, a2, a3, true),
        SYS_GETRESGID => sys_getres(a1, a2, a3, false),
        SYS_PERSONALITY => 0,
        SYS_GETPRIORITY => sys_getpriority(a1, a2),
        SYS_SETPRIORITY => sys_setpriority(a1, a2, a3),
        SYS_PRCTL => sys_prctl3(a1, a2, a3),
        SYS_SETRLIMIT => 0,
        SYS_CHROOT => sys_chroot(a1),
        SYS_PIVOT_ROOT => sys_pivot_root(a1, a2),
        SYS_SCHED_SETAFFINITY => 0,
        SYS_SCHED_GETAFFINITY => sys_sched_getaffinity(a1, a2),
        SYS_GETCPU => sys_getcpu(a1, a2),
        SYS_MEMBARRIER => 0,
        SYS_REBOOT => sys_reboot(a1, a2, a3, a4),
        SYS_MOUNT => sys_mount(a1, a2, a3, a4, a5),
        SYS_UMOUNT2 => sys_umount2(a1, a2),
        /* M11.8：swapon(2)/swapoff(2)。第一个参数是块设备路径，第二个参数
         * 在 Linux 上是 flags（SWAP_FLAG_PREFER 等），本项目只接受 0。 */
        SYS_SWAPON => sys_swapon(a1, a2),
        SYS_SWAPOFF => sys_swapoff(a1),
        SYS_GETDENTS64 => sys_getdents64(a1, a2, a3),
        SYS_OPEN => sys_open(a1, a2, a3),
        SYS_OPENAT => sys_openat(a1, a2, a3, a4),
        SYS_NEWFSTATAT => sys_newfstatat(a1, a2, a3, a4),
        SYS_GETPID => unsafe { wenkernel_ns_self_pid() as i64 },
        /* M10.11→M10.26：ITIMER_REAL 真实现。setitimer 的 new 值是 32 字节
         * struct itimerval（value{sec,usec}+interval{sec,usec}），换算成
         * 绝对 ticks（value=0 表示取消）；which 只认 ITIMER_REAL(0)。
         * alarm = 单次 itimer。getitimer 回填真实剩余时间。 */
        SYS_SETITIMER => sys_setitimer(a1, a2, a3),
        SYS_GETITIMER => sys_getitimer(a1, a2),
        SYS_ALARM => sys_alarm(a1),
        SYS_GETTID => sys_gettid(),
        SYS_SCHED_YIELD => {
            unsafe { wenkernel_sched_yield() };
            0
        }
        SYS_FUTEX => sys_futex(a1, a2, a3, a4, a5, a6),
        SYS_NANOSLEEP => sys_nanosleep(a1),
        SYS_CLOCK_NANOSLEEP => sys_clock_nanosleep(a1, a2, a3),
        SYS_ACCESS => sys_access(a1, a2),
        SYS_UMASK => sys_umask(a1),
        SYS_FLOCK => sys_flock(a1, a2),
        SYS_FSTATFS => sys_fstatfs(a1, a2),
        SYS_STATFS => sys_statfs(a1, a2),
        SYS_SYNC => sys_sync(),
        SYS_GETGROUPS => sys_getgroups(a1, a2),
        SYS_SETGROUPS => 0, /* setgroups：无补充组模型，接受空组（login 传 0）。 */
        /* M13/M32：扩展属性。tmpfs（Node.xattrs）与 ext2 后端已实现；
         * devfs/procfs 无 xattr ops，返回 -EOPNOTSUPP。 */
        SYS_SETXATTR => sys_setxattr(a1, a2, a3, a4, true),
        SYS_LSETXATTR => sys_setxattr(a1, a2, a3, a4, false),
        SYS_FSETXATTR => sys_fsetxattr(a1, a2, a3, a4, a5),
        SYS_GETXATTR => sys_getxattr(a1, a2, a3, a4, true),
        SYS_LGETXATTR => sys_getxattr(a1, a2, a3, a4, false),
        SYS_FGETXATTR => sys_fgetxattr(a1, a2, a3, a4),
        SYS_LISTXATTR => sys_listxattr(a1, a2, a3, true),
        SYS_LLISTXATTR => sys_listxattr(a1, a2, a3, false),
        SYS_FLISTXATTR => sys_flistxattr(a1, a2, a3),
        SYS_REMOVEXATTR => sys_removexattr(a1, a2, true),
        SYS_LREMOVEXATTR => sys_removexattr(a1, a2, false),
        SYS_FREMOVEXATTR => sys_fremovexattr(a1, a2),
        /* faccessat(269)：musl/glibc 只传 3 个参数（dirfd/path/mode），r10 是
         * 调用现场残值；Linux 内核的 269 号也忽略 flags。必须传 0，否则
         * 垃圾 flags 会在 sys_faccessat 里被判 -EINVAL——apk 的
         * apk_make_dirs 正是这样把已存在的 lib/apk/exec 判成“不存在”，
         * 紧跟 mkdirat 拿 -EEXIST → trigger "File exists"。 */
        SYS_FACCESSAT => sys_faccessat(a1, a2, a3, 0),
        SYS_FACCESSAT2 => sys_faccessat(a1, a2, a3, a4),
        SYS_IOCTL => sys_ioctl(a1, a2, a3),
        SYS_FCNTL => sys_fcntl(a1, a2, a3),
        SYS_MADVISE => sys_madvise(a1, a2, a3),
        SYS_RT_SIGACTION => sys_rt_sigaction(a1, a2, a3, a4),
        SYS_RT_SIGPROCMASK => sys_rt_sigprocmask(a1, a2, a3, a4),
        SYS_RT_SIGRETURN => -ENOSYS, /* dispatch 内特判（需要原始帧） */
        SYS_PAUSE => sys_pause(),
        SYS_KILL => sys_kill(a1, a2),
        SYS_TKILL => sys_tkill(a1, a2),
        SYS_TGKILL => sys_tgkill(a1, a2, a3),
        SYS_POLL => sys_poll(a1, a2, a3 as i64),
        SYS_PPOLL => sys_ppoll(a1, a2, a3),
        SYS_SELECT => sys_select(a1, a2, a3, a4, a5),
        SYS_SOCKET => sys_socket(a1, a2, a3),
        SYS_BIND => sys_bind(a1, a2, a3),
        SYS_CONNECT => sys_connect(a1, a2, a3),
        SYS_LISTEN => sys_listen(a1, a2),
        SYS_ACCEPT => sys_accept(a1, a2, a3),
        SYS_ACCEPT4 => sys_accept4(a1, a2, a3, a4),
        SYS_SENDTO => sys_sendto(a1, a2, a3, a4, a5, a6),
        SYS_RECVFROM => sys_recvfrom(a1, a2, a3, a4, a5, a6),
        SYS_SHUTDOWN => sys_shutdown(a1, a2),
        SYS_GETSOCKNAME => sys_getsockname(a1, a2, a3),
        SYS_GETPEERNAME => sys_getpeername(a1, a2, a3),
        SYS_SETSOCKOPT => sys_setsockopt(a1, a2, a3, a4, a5),
        SYS_GETSOCKOPT => sys_getsockopt(a1, a2, a3, a4, a5),
        SYS_SENDMSG => sys_sendmsg(a1, a2, a3),
        SYS_RECVMSG => sys_recvmsg(a1, a2, a3),
        SYS_SOCKETPAIR => sys_socketpair(a1, a2, a3, a4),
        SYS_RT_SIGPENDING => sys_rt_sigpending(a1, a2),
        SYS_RT_SIGTIMEDWAIT => sys_rt_sigtimedwait(a1, a2, a3, a4),
        SYS_RT_SIGSUSPEND => sys_rt_sigsuspend(a1, a2),
        SYS_SIGALTSTACK => sys_sigaltstack(a1, a2),
        SYS_SET_TID_ADDRESS => sys_set_tid_address(a1),
        SYS_SET_ROBUST_LIST => sys_ok3(a1, a2, a3),
        SYS_STAT => sys_stat(a1, a2),
        SYS_LSTAT => sys_lstat(a1, a2),
        SYS_GETTIMEOFDAY => sys_gettimeofday(a1, a2),
        SYS_GETRLIMIT => sys_getrlimit(a1, a2),
        SYS_PRLIMIT64 => sys_prlimit64(a1, a2, a3, a4),
        /* M10.16：现代工具链面（statx/sendfile/copy_file_range/fallocate）。 */
        SYS_SENDFILE => sys_sendfile(a1, a2, a3, a4),
        SYS_COPY_FILE_RANGE => sys_copy_file_range(a1, a2, a3, a4, a5, a6),
        SYS_STATX => sys_statx(a1, a2, a3, a4, a5),
        SYS_FALLOCATE => sys_fallocate(a1, a2, a3, a4),
        SYS_SYNCFS => sys_syncfs(a1),
        SYS_SYNC_FILE_RANGE => sys_sync_file_range(a1, a2, a3, a4),
        SYS_FCHMODAT2 => sys_fchmodat2(a1, a2, a3, a4),
        /* eventfd 族：eventfd 只有 initval，eventfd2 才读 flags。 */
        SYS_EVENTFD => sys_eventfd(a1, 0),
        SYS_EVENTFD2 => sys_eventfd(a1, a2),
        /* 明确的「暂不支持」：显式返回 -ENOSYS，与未知号 trace 区分。 */
        SYS_RSEQ => -ENOSYS,
        SYS_TIME => sys_time(a1),
        SYS_READLINK => sys_readlink(a1, a2, a3),
        SYS_SYMLINK => sys_symlink(a1, a2),
        SYS_SYMLINKAT => sys_symlinkat(a1, a2, a3),
        SYS_READLINKAT => sys_readlinkat(a1, a2, a3, a4),
        SYS_MKDIR => sys_mkdir(a1, a2),
        SYS_MKDIRAT => sys_mkdirat(a1, a2, a3),
        SYS_RMDIR => sys_rmdir(a1),
        SYS_LINK => sys_link(a1, a2),
        SYS_LINKAT => sys_linkat(a1, a2, a3, a4, a5),
        SYS_UNLINK => sys_unlink(a1),
        SYS_UNLINKAT => sys_unlinkat(a1, a2, a3),
        SYS_RENAME => sys_rename(a1, a2),
        SYS_RENAMEAT => sys_renameat(a1, a2, a3, a4),
        SYS_RENAMEAT2 => sys_renameat2(a1, a2, a3, a4, a5),
        SYS_GETCWD => sys_getcwd(a1, a2),
        SYS_CHDIR => sys_chdir(a1),
        SYS_FCHDIR => sys_fchdir(a1),
        /* M10.4：元数据修改面（truncate/chmod/chown/utimensat 十号） */
        SYS_FTRUNCATE => sys_ftruncate(a1, a2 as i64),
        SYS_TRUNCATE => sys_truncate(a1, a2 as i64),
        SYS_CHMOD => sys_chmod(a1, a2),
        SYS_FCHMOD => sys_fchmod(a1, a2),
        SYS_FCHMODAT => sys_fchmodat(a1, a2, a3, a4),
        SYS_CHOWN => sys_chown(a1, a2, a3),
        SYS_FCHOWN => sys_fchown(a1, a2, a3),
        SYS_LCHOWN => sys_lchown(a1, a2, a3),
        SYS_FCHOWNAT => sys_fchownat(a1, a2, a3, a4, a5),
        SYS_UTIMENSAT => sys_utimensat(a1, a2, a3, a4),
        SYS_UTIMES => sys_utimes(a1, a2),
        SYS_GETRANDOM => sys_getrandom(a1, a2, a3),
        /* M10.12：credentials */
        SYS_GETUID => {
            (unsafe { wenkernel_ns_id_to_outside(0, wenkernel_task_get_uid()) }) as i64
        }
        SYS_GETGID => {
            (unsafe { wenkernel_ns_id_to_outside(1, wenkernel_task_get_gid()) }) as i64
        }
        SYS_GETEUID => {
            (unsafe { wenkernel_ns_id_to_outside(0, wenkernel_task_get_euid()) }) as i64
        }
        SYS_GETEGID => {
            (unsafe { wenkernel_ns_id_to_outside(1, wenkernel_task_get_egid()) }) as i64
        }
        SYS_SETUID => sys_setuid(a1),
        SYS_SETGID => sys_setgid(a1),
        /* M10.12：mknod */
        SYS_MKNOD => sys_mknod(a1, a2, a3),
        SYS_MKNODAT => sys_mknodat(a1, a2, a3, a4),
        /* M10.12：epoll */
        SYS_EPOLL_CREATE => sys_epoll_create(0),
        SYS_EPOLL_CREATE1 => sys_epoll_create(a1),
        SYS_EPOLL_CTL => sys_epoll_ctl(a1, a2, a3, a4),
        SYS_EPOLL_WAIT => sys_epoll_wait(a1, a2, a3, a4 as i64),
        SYS_EPOLL_PWAIT => sys_epoll_wait(a1, a2, a3, a4 as i64),
        SYS_CLOCK_GETTIME => sys_clock_gettime(a1, a2),
        SYS_UNAME => sys_uname(a1),
        /* ---- M10.23：真实实现 ---- */
        SYS_PWRITE64 => sys_pwrite64(a1, a2, a3, a4),
        SYS_MINCORE => sys_mincore(a1, a2, a3),
        SYS_CREAT => sys_creat(a1, a2),
        SYS_TIMES => sys_times(a1),
        SYS_GETPGRP => sys_getpgrp(),
        SYS_GETSID => sys_getsid(a1),
        SYS_SETFSUID => sys_setfsuid(a1),
        SYS_SETFSGID => sys_setfsgid(a1),
        SYS_RT_SIGQUEUEINFO => sys_rt_sigqueueinfo(a1, a2, a3),
        SYS_RT_TGSIGQUEUEINFO => sys_rt_tgsigqueueinfo(a1, a2, a3, a4),
        SYS_UTIME => sys_utime(a1, a2),
        SYS_CLOCK_GETRES => sys_clock_getres(a1, a2),
        SYS_WAITID => sys_waitid(a1, a2, a3, a4),
        SYS_FUTIMESAT => sys_futimesat(a1, a2, a3),
        SYS_PSELECT6 => sys_pselect6(a1, a2, a3, a4, a5, a6),
        SYS_GET_ROBUST_LIST => sys_get_robust_list(a1, a2, a3),
        SYS_PREADV => sys_preadv_pwritev(a1, a2, a3, a4, false),
        SYS_PWRITEV => sys_preadv_pwritev(a1, a2, a3, a4, true),
        /* preadv2/pwritev2：flags（RWF_*，第 5 参 a5）被忽略（记偏差，
         * RWF_APPEND 等语义不生效），其余与 preadv/pwritev 完全一致。 */
        SYS_PREADV2 => sys_preadv_pwritev(a1, a2, a3, a4, false),
        SYS_PWRITEV2 => sys_preadv_pwritev(a1, a2, a3, a4, true),
        /* 无 PKU/pkey 硬件模型：与 Linux 无 PKU 机器一致返回 -EINVAL。 */
        SYS_PKEY_ALLOC | SYS_PKEY_FREE => -EINVAL,
        SYS_RECVMMSG => sys_recvmmsg(a1, a2, a3, a4),
        SYS_SENDMMSG => sys_sendmmsg(a1, a2, a3, a4),
        SYS_MEMFD_CREATE => sys_memfd_create(a1, a2),
        SYS_PROCESS_VM_READV => sys_process_vm(a1, a2, a3, a4, a5, a6, false),
        SYS_PROCESS_VM_WRITEV => sys_process_vm(a1, a2, a3, a4, a5, a6, true),
        SYS_PKEY_MPROTECT => sys_pkey_mprotect(a1, a2, a3, a4),
        SYS_CLOSE_RANGE => sys_close_range(a1, a2, a3),
        SYS_OPENAT2 => sys_openat2(a1, a2, a3, a4),
        SYS_EPOLL_PWAIT2 => sys_epoll_pwait2(a1, a2, a3, a4, a5),
        /* ---- M10.23：接受即成功的忽略桩（记偏差，见常量区注释） ---- */
        SYS_MSYNC => sys_msync(a1, a2, a3),
        SYS_READAHEAD => sys_readahead(a1, a2, a3),
        SYS_FADVISE64 => sys_fadvise64(a1, a2, a3, a4),
        SYS_MLOCK => sys_mlock(a1, a2),
        SYS_MUNLOCK => sys_munlock(a1, a2),
        SYS_MLOCKALL => sys_mlockall(a1),
        SYS_MUNLOCKALL => sys_munlockall(),
        SYS_MLOCK2 => sys_mlock2(a1, a2, a3),
        SYS_IOPRIO_GET => sys_ioprio_get(a1, a2),
        SYS_IOPRIO_SET => sys_ioprio_set(a1, a2, a3),
        /* M15：sched_* 族接真实策略（任务侧 sched_policy/sched_priority/nice，
         * EEVDF 权重按 nice 重算）。SCHED_DEADLINE(6) 与 sched_attr 的
         * SCHED_FLAG_* 位没有对应实现，按 Linux "不支持的策略" 报错。 */
        SYS_SCHED_SETPARAM => sys_sched_setparam(a1, a2),
        SYS_SCHED_GETPARAM => sys_sched_getparam(a1, a2),
        SYS_SCHED_SETSCHEDULER => sys_sched_setscheduler(a1, a2, a3),
        SYS_SCHED_GETSCHEDULER => sys_sched_getscheduler(a1),
        SYS_SCHED_GET_PRIORITY_MAX => sys_sched_priority_max(a1),
        SYS_SCHED_GET_PRIORITY_MIN => sys_sched_priority_min(a1),
        SYS_SCHED_RR_GET_INTERVAL => sys_sched_rr_get_interval(a1, a2),
        SYS_SCHED_SETATTR => sys_sched_setattr(a1, a2, a3),
        SYS_SCHED_GETATTR => sys_sched_getattr(a1, a2, a3, a4),
        SYS_UNSHARE => {
            /* M12：flags==0 是合法 no-op，其余位限缩到 8 种命名空间。 */
            unsafe { wenkernel_ns_unshare(a1) }
        }
        SYS_SETNS => {
            /* M12：setns(fd, nstype)。fd 必须是 /proc/<pid>/ns 下魔链打开
             * 出来的 KIND_NSFS 句柄（由 vfs_open 拦截生成）；nstype 非 0
             * 时必须与 fd 的归属一致，否则按 Linux 语义返回 -EINVAL。 */
            let mut kind: i32 = 0;
            let mut id: u64 = 0;
            if unsafe { wenkernel_vfs_fd_ns_info(a1 as i64, &mut kind, &mut id) } < 0 {
                return -EINVAL;
            }
            if a2 != 0 && a2 as i32 != kind {
                return -EINVAL;
            }
            unsafe { wenkernel_ns_setns(kind, id) }
        }
        SYS_SETHOSTNAME | SYS_SETDOMAINNAME => {
            /* M12：UTS 命名空间写入口，参数为 (const char* name, int len)。
             * 长度上限 64（与 ns::kNameMax 一致），超限同 Linux 返 -EINVAL；
             * 空串与桥内一致的 1..64 约束冲突，按 -EINVAL 处理。 */
            if a2 == 0 || a2 > 64 {
                return -EINVAL;
            }
            let mut name = [0u8; 64];
            if !unsafe { copy_from_user(name.as_mut_ptr(), a1 as *const u8, a2 as usize) } {
                return -EFAULT;
            }
            if number == SYS_SETHOSTNAME {
                unsafe { wenkernel_ns_sethostname(name.as_ptr(), a2) }
            } else {
                unsafe { wenkernel_ns_setdomainname(name.as_ptr(), a2) }
            }
        }
        SYS_CAPGET => sys_capget(a1, a2),
        SYS_CAPSET => sys_capset(a1, a2),
        /* ---- M10.23：-EPERM 桩（特权面拒绝） ---- */
        /* M15 第五批：syslog(2) 转真实现（读内核环形日志；写方向仍未开放）。 */
        SYS_SYSLOG => sys_syslog(a1, a2, a3),
        /* M15 batch 10: ptrace(101) is real now (stop reporting, registers,
         * cross-address-space peek/poke). Remaining privileged stubs below. */
        SYS_PTRACE => sys_ptrace(a1, a2, a3, a4),
        SYS_VHANGUP => sys_vhangup(),
        SYS_ADJTIMEX | SYS_SETTIMEOFDAY | SYS_CLOCK_SETTIME => -EPERM,
        /* M15 第九批：密钥环族（add_key/request_key/keyctl）转真实现。 */
        SYS_ADD_KEY => sys_add_key(a1, a2, a3, a4, a5),
        SYS_REQUEST_KEY => sys_request_key(a1, a2, a3, a4),
        SYS_KEYCTL => sys_keyctl(a1, a2, a3, a4, a5),
        /* ---- M10.23：-ENOSYS 大臂（无基础设施的子系统，见常量区注释） ---- */
        SYS_GETDENTS => -ENOSYS, /* 旧布局；musl/glibc 均用 64 号 */
        /* M15：SysV IPC。内核侧在 kernel/ipc/sysvipc.cpp，用户指针拷贝与
         * "阻塞即轮转重试"在这一层完成（C++ 侧从不睡眠）。 */
        SYS_SHMGET => sys_shmget(a1, a2, a3),
        SYS_SHMAT => sys_shmat(a1, a2, a3),
        SYS_SHMCTL => sys_shmctl(a1, a2, a3),
        SYS_SEMGET => sys_semget(a1, a2, a3),
        SYS_SEMOP => sys_semop(a1, a2, a3),
        SYS_SEMCTL => sys_semctl(a1, a2, a3, a4),
        SYS_SHMDT => sys_shmdt(a1),
        SYS_MSGGET => sys_msgget(a1, a2),
        SYS_MSGSND => sys_msgsnd(a1, a2, a3, a4),
        SYS_MSGRCV => sys_msgrcv(a1, a2, a3, a4, a5),
        SYS_MSGCTL => sys_msgctl(a1, a2, a3),
        SYS_SEMTIMEDOP => sys_semtimedop(a1, a2, a3, a4),
        /* M15：timerfd / signalfd 转真实现（原来与 222-226 一起返 -ENOSYS）。 */
        SYS_TIMERFD_CREATE => sys_timerfd_create(a1, a2),
        SYS_TIMERFD_SETTIME => sys_timerfd_settime(a1, a2, a3, a4),
        SYS_TIMERFD_GETTIME => sys_timerfd_gettime(a1, a2),
        SYS_SIGNALFD => sys_signalfd(a1, a2, a3, 0),
        SYS_SIGNALFD4 => sys_signalfd(a1, a2, a3, a4),
        /* M15 第二批：inotify 族转真实现（原来返 -ENOSYS）。 */
        SYS_INOTIFY_INIT => sys_inotify_init(a1),
        SYS_INOTIFY_ADD_WATCH => sys_inotify_add_watch(a1, a2, a3),
        SYS_INOTIFY_RM_WATCH => sys_inotify_rm_watch(a1, a2),
        SYS_INOTIFY_INIT1 => sys_inotify_init1(a1),
        /* M15 第六批：POSIX 消息队列转真实现（见 kernel/ipc/mqueue.cpp）。 */
        SYS_MQ_OPEN => sys_mq_open(a1, a2, a3, a4),
        SYS_MQ_UNLINK => sys_mq_unlink(a1),
        SYS_MQ_TIMEDSEND => sys_mq_timedsend(a1, a2, a3, a4, a5),
        SYS_MQ_TIMEDRECEIVE => sys_mq_timedreceive(a1, a2, a3, a4, a5),
        SYS_MQ_NOTIFY => sys_mq_notify(a1, a2),
        SYS_MQ_GETSETATTR => sys_mq_getsetattr(a1, a2, a3),
        /* M15 第六批：POSIX per-process 定时器转真实现（见 kernel/time/postimer.cpp）。 */
        SYS_TIMER_CREATE => sys_timer_create(a1, a2, a3),
        SYS_TIMER_SETTIME => sys_timer_settime(a1, a2, a3, a4),
        SYS_TIMER_GETTIME => sys_timer_gettime(a1, a2),
        SYS_TIMER_GETOVERRUN => sys_timer_getoverrun(a1),
        SYS_TIMER_DELETE => sys_timer_delete(a1),
        205 | 211 /* get/set_thread_area */ => -ENOSYS,
        214 | 215 | 216 => -ENOSYS,
        219 /* restart_syscall */ => -ENOSYS,
        236 | 237 | 238 | 239 /* vserver/mbind/set_mempolicy/get_mempolicy */ => -ENOSYS,
        246 /* kexec_load */ => -ENOSYS,
        /* M15 第八批：splice/tee/vmsplice 转真实现（4 KiB bounce，非零拷贝）。 */
        SYS_SPLICE => sys_splice(a1, a2, a3, a4, a5, a6),
        SYS_TEE => sys_tee(a1, a2, a3, a4),
        SYS_VMSPLICE => sys_vmsplice(a1, a2, a3, a4),
        /* M15 第十六批：move_pages 做真实查询（单节点），迁移 flag 回不支持。 */
        SYS_MOVE_PAGES => sys_move_pages(a1, a2, a3, a4, a5, a6),
        298 => -ENOSYS, /* perf_event_open */
        /* M15 第十二批：fanotify 只做 fd 模式；name_to_handle_at/open_by_handle_at
     * 仍是 -ENOSYS（file handle 需要后端 inode 序列化，留单独一批）。 */
    SYS_FANOTIFY_INIT => sys_fanotify_init(a1, a2),
    SYS_FANOTIFY_MARK => sys_fanotify_mark(a1, a2, a3, a4, a5),
    SYS_NAME_TO_HANDLE_AT => sys_name_to_handle_at(a1, a2, a3, a4, a5),
    SYS_OPEN_BY_HANDLE_AT => sys_open_by_handle_at(a1, a2, a3),
        /* M15 第十一批：kcmp(312) 与 finit_module(313) 转真实现。 */
        SYS_KCMP => sys_kcmp(a1, a2, a3, a4, a5),
        313 => sys_finit_module(a1, a2, a3),
        SYS_SECCOMP => sys_seccomp(a1, a2, a3),
        320 => -ENOSYS,                 /* kexec_file_load */
        SYS_BPF => sys_bpf(a1, a2, a3), /* M13：bpf(2) 最小面（见 kernel/security/bpf.cpp） */
        SYS_USERFAULTFD => sys_userfaultfd(a1), /* M18：userfaultfd(2) */
        335 => -ENOSYS, /* uretprobe */
        /* M15 第十一批：legacy 号里 179 olduname 与本内核 uname 布局相同，
         * 直接复用；134 uselib / 136 ustat / 139 sysfs / 156 _sysctl 在
         * Linux 5.x+ 已被移除、同样返 -ENOSYS（语义一致，不是桩）。
         * M19：163 acct 转真实现（kernel/sched/acct.cpp）。 */
        134 | 136 | 139 | 156 => -ENOSYS, /* legacy 杂号（与现版 Linux 一致） */
        SYS_ACCT => sys_acct(a1), /* M19：进程记账 */
        179 => sys_uname(a1), /* olduname：布局与新 uname 相同（6 × 65 字节） */
        /* module 族：175 init_module / 176 delete_module 转真实现（走
         * rust/wenkernel-sys/src/module.rs 的加载器），其余号在现版 Linux 里
         * 同样是 -ENOSYS（create_module/get_kernel_syms/query_module/
         * nfsservctl/getpmsg/putpmsg/afs_syscall/tuxcall/security 均已移除）。 */
        175 => sys_init_module(a1, a2, a3),
        176 => sys_delete_module(a1, a2),
        174 | 177 | 178 | 180 | 181 | 182 | 183 | 184 | 185 => -ENOSYS, /* module 族（Linux 同语义） */
        /* M15 第四批：pidfd 族转真实现（424/434/438）。 */
        SYS_PIDFD_SEND_SIGNAL => sys_pidfd_send_signal(a1, a2, a3, a4),
        SYS_PIDFD_OPEN => sys_pidfd_open(a1, a2),
        SYS_PIDFD_GETFD => sys_pidfd_getfd(a1, a2, a3),
        /* M15 第十五批：io_uring 最小可用面（425-427）转真实现。
         * 没有内核异步执行上下文：enter 在调用者上下文里同步跑完 SQ 里的
         * 请求并回填 CQE，因此「提交即完成」；register 一律 -EOPNOTSUPP。 */
        SYS_IO_URING_SETUP => sys_io_uring_setup(a1, a2),
        SYS_IO_URING_ENTER => sys_io_uring_enter(a1, a2, a3, a4),
        SYS_IO_URING_REGISTER => sys_io_uring_register(a1, a2, a3, a4),
        /* M15 第十七批：Linux AIO（206-210）与 io_pgetevents(333) 转真实现。
         * aio_context_t 不是 fd；没有内核异步执行上下文，submit 在调用者
         * 上下文里同步做完并压完成环（详见 kernel/fs/aio.h 的偏差清单）。 */
        SYS_IO_SETUP => sys_io_setup(a1, a2),
        SYS_IO_DESTROY => sys_io_destroy(a1),
        SYS_IO_SUBMIT => sys_io_submit(a1, a2, a3),
        SYS_IO_CANCEL => sys_io_cancel(a1, a2, a3),
        SYS_IO_GETEVENTS => sys_io_getevents(a1, a2, a3, a4, a5),
        SYS_IO_PGETEVENTS => sys_io_pgetevents(a1, a2, a3, a4, a5, a6),
        SYS_OPEN_TREE => sys_open_tree(a1, a2, a3),
        SYS_MOVE_MOUNT => sys_move_mount(a1, a2, a3, a4),
        SYS_FSOPEN => sys_fsopen(a1, a2),
        SYS_FSCONFIG => sys_fsconfig(a1, a2, a3, a4, a5),
        SYS_FSMOUNT => sys_fsmount(a1, a2, a3),
        SYS_FSPICK => sys_fspick(a1, a2, a3),
        /* M13：landlock（444..446 已实装，447..471 仍 ENOSYS）。 */
        SYS_LANDLOCK_CREATE_RULESET => sys_landlock_create_ruleset(a1, a2, a3),
        SYS_LANDLOCK_ADD_RULE => sys_landlock_add_rule(a1, a2, a3, a4),
        SYS_LANDLOCK_RESTRICT_SELF => sys_landlock_restrict_self(a1, a2),
        SYS_MOUNT_SETATTR => sys_mount_setattr(a1, a2, a3, a4, a5),
        /* M15 第十六批：process_madvise 真施加到目标 mm；quotactl_fd 无配额子系统，
         * 先校验 fd 再回 -EOPNOTSUPP（与 Linux 对无配额 fs 的回答一致）。 */
        SYS_PROCESS_MADVISE => sys_process_madvise(a1, a2, a3, a4, a5),
        SYS_QUOTACTL_FD => sys_quotactl_fd(a1, a2, a3, a4),
        447..=471 => -ENOSYS,             /* landlock_restrict_net鈥attrat/new */
        _ => {
            /* 未实现号：每个号只打一次串口 trace 便于定位真实程序缺口
             * （去重见 unhandled_should_trace；自测探测窗口内静默）。 */
            if !unhandled_should_trace(number) {
                return -ENOSYS;
            }
            let mut msg = *b"[linux-sys] unhandled syscall n=0x0000000000000000\r\n";
            let mut h = number;
            for idx in (0..16).rev() {
                msg[34 + idx] = b"0123456789abcdef"[(h & 0xF) as usize];
                h >>= 4;
            }
            unsafe { serial_write(msg.as_ptr(), msg.len()) };
            -ENOSYS
        }
    }
}

/// 解析用户态 `sockaddr_in`（16 字节）。返回 host 序 IPv4 与端口。
unsafe fn copy_sockaddr_in(addr: u64, len: u64) -> Result<(u32, u16), i64> {
    if addr == 0 {
        return Err(-EFAULT);
    }
    if len < 16 {
        return Err(-EINVAL);
    }
    let mut raw = [0u8; 16];
    if !copy_from_user(raw.as_mut_ptr(), addr as *const u8, raw.len()) {
        return Err(-EFAULT);
    }
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    if family != AF_INET as u16 {
        return Err(-EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    Ok((ip, port))
}

/// 写入用户态 `sockaddr_in` 与 `socklen_t`。两个指针必须同时为空或同时有效。
unsafe fn write_sockaddr_in(
    addr: u64,
    len_ptr: u64,
    ip: u32,
    port: u16,
) -> Result<(), i64> {
    if addr == 0 && len_ptr == 0 {
        return Ok(());
    }
    if addr == 0 || len_ptr == 0 {
        return Err(-EFAULT);
    }
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip.to_be_bytes());
    if !copy_to_user(addr as *mut u8, raw.as_ptr(), raw.len()) {
        return Err(-EFAULT);
    }
    let slen = 16u32;
    if !copy_to_user(len_ptr as *mut u8, slen.to_ne_bytes().as_ptr(), 4) {
        return Err(-EFAULT);
    }
    Ok(())
}

/// 解析用户态 `sockaddr_in6`（28 字节）。返回网络序 16 字节地址、端口、scope_id。
unsafe fn copy_sockaddr_in6(addr: u64, len: u64) -> Result<([u8; 16], u16, u32), i64> {
    if addr == 0 {
        return Err(-EFAULT);
    }
    if len < 28 {
        return Err(-EINVAL);
    }
    let mut raw = [0u8; 28];
    if !copy_from_user(raw.as_mut_ptr(), addr as *const u8, raw.len()) {
        return Err(-EFAULT);
    }
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    if family != AF_INET6 as u16 {
        return Err(-EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let mut address = [0u8; 16];
    address.copy_from_slice(&raw[8..24]);
    let scope = u32::from_ne_bytes([raw[24], raw[25], raw[26], raw[27]]);
    Ok((address, port, scope))
}

/// 写入用户态 `sockaddr_in6` 与 `socklen_t`。两个指针必须同时为空或同时有效。
unsafe fn write_sockaddr_in6(
    addr: u64,
    len_ptr: u64,
    address: &[u8; 16],
    port: u16,
    scope: u32,
) -> Result<(), i64> {
    if addr == 0 && len_ptr == 0 {
        return Ok(());
    }
    if addr == 0 || len_ptr == 0 {
        return Err(-EFAULT);
    }
    let mut raw = [0u8; 28];
    raw[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    /* flowinfo 保持 0（内核不支持流标签）。 */
    raw[8..24].copy_from_slice(address);
    raw[24..28].copy_from_slice(&scope.to_ne_bytes());
    if !copy_to_user(addr as *mut u8, raw.as_ptr(), raw.len()) {
        return Err(-EFAULT);
    }
    let slen = 28u32;
    if !copy_to_user(len_ptr as *mut u8, slen.to_ne_bytes().as_ptr(), 4) {
        return Err(-EFAULT);
    }
    Ok(())
}

const SUN_PATH_MAX: usize = 108; /* Linux sockaddr_un.sun_path 上限 */

/* M10.8：从用户空间解析 sockaddr_un，返回 sun_path 的原始字节与长度。
 *
 * addrlen 必须 >= 2（family）；path_len = min(addrlen - 2, 108)。
 * 首字节为 0 是抽象命名空间，长度含内部 NUL、按 addrlen 原样保留；否则是
 * 普通路径名，与 Linux 一致在第一个 NUL 处截断且长度不含 NUL。
 * family 不是 AF_UNIX 返回 -EAFNOSUPPORT；有效长度为 0 返回 -EINVAL。 */
unsafe fn copy_sockaddr_un(addr: u64, len: u64) -> Result<([u8; SUN_PATH_MAX], usize), i64> {
    if addr == 0 {
        return Err(-EFAULT);
    }
    if len < 2 {
        return Err(-EINVAL);
    }
    let mut raw = [0u8; 2 + SUN_PATH_MAX];
    let take = (len as usize).min(raw.len());
    if !copy_from_user(raw.as_mut_ptr(), addr as *const u8, take) {
        return Err(-EFAULT);
    }
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    if family as u64 != AF_UNIX {
        return Err(-EAFNOSUPPORT);
    }
    let mut path = [0u8; SUN_PATH_MAX];
    let mut path_len = take.saturating_sub(2);
    path[..path_len].copy_from_slice(&raw[2..2 + path_len]);
    if path_len > 0 && path[0] != 0 {
        /* 路径名：截到第一个 NUL。 */
        let mut n = 0;
        while n < path_len && path[n] != 0 {
            n += 1;
        }
        path_len = n;
    }
    if path_len == 0 {
        return Err(-EINVAL);
    }
    Ok((path, path_len))
}

/* M10.8：把 sun_path 原始字节写成 sockaddr_un 并回填 *addrlen。
 *
 * 路径名形态（首字节非 0）额外补一个 NUL 且 addrlen 计入该 NUL，抽象名与
 * 未命名（path_len == 0）不加；这与 Linux getsockname/getpeername 的返回一致。
 * *addrlen 入参是用户缓冲容量：容量不足时按容量截断写入，但仍回填真实长度。
 * addr/len_ptr 为 0 时静默跳过（调用方已按 Linux 语义决定是否要求非空）。 */
unsafe fn write_sockaddr_un_path(
    addr: u64,
    len_ptr: u64,
    path: &[u8],
    path_len: usize,
) -> Result<(), i64> {
    if addr == 0 || len_ptr == 0 {
        return Ok(());
    }
    let n = path_len.min(SUN_PATH_MAX);
    let with_nul = n > 0 && path[0] != 0;
    let mut raw = [0u8; 2 + SUN_PATH_MAX];
    raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    raw[2..2 + n].copy_from_slice(&path[..n]);
    let total = 2 + n + if with_nul { 1 } else { 0 };

    let mut cap = 0u32;
    if !copy_from_user(
        (&mut cap as *mut u32) as *mut u8,
        len_ptr as *const u8,
        4,
    ) {
        return Err(-EFAULT);
    }
    let write_len = total.min(cap as usize);
    if write_len >= 2 && !copy_to_user(addr as *mut u8, raw.as_ptr(), write_len) {
        return Err(-EFAULT);
    }
    if !copy_to_user(
        len_ptr as *mut u8,
        (total as u32).to_ne_bytes().as_ptr(),
        4,
    ) {
        return Err(-EFAULT);
    }
    Ok(())
}

/* M10.8：按 socket 句柄取本地名（peer=false）或对端名（peer=true）写成
 * sockaddr_un。未绑定 / 未命名时写空 sun_path、addrlen=2；未连接的对端名
 * 由 C 层返回 -ENOTCONN，与 Linux 一致。 */
unsafe fn write_sockaddr_un_from_id(
    id: i64,
    addr: u64,
    len_ptr: u64,
    peer: bool,
) -> Result<(), i64> {
    let mut path = [0u8; SUN_PATH_MAX];
    let mut plen = 0u32;
    let r = if peer {
        wenkernel_net_unix_getpeername(id, path.as_mut_ptr(), &mut plen)
    } else {
        wenkernel_net_unix_getsockname(id, path.as_mut_ptr(), &mut plen)
    };
    if r < 0 {
        return Err(r);
    }
    let n = (plen as usize).min(SUN_PATH_MAX);
    write_sockaddr_un_path(addr, len_ptr, &path[..n], n)
}

/* M10.19：sockaddr_nl 定长 12 字节（u16 family、u16 pad、u32 pid、u32 groups）。
 * netlink 不落路径名，bind 只关心 pid/groups；family 不是 AF_NETLINK 时与
 * Linux 一致返回 -EINVAL，长度不足 12 同样 -EINVAL。 */
const SOCKADDR_NL_LEN: usize = 12;

unsafe fn copy_sockaddr_nl(addr: u64, len: u64) -> Result<(u32, u32), i64> {
    if addr == 0 {
        return Err(-EFAULT);
    }
    if (len as usize) < SOCKADDR_NL_LEN {
        return Err(-EINVAL);
    }
    let mut raw = [0u8; SOCKADDR_NL_LEN];
    if !copy_from_user(raw.as_mut_ptr(), addr as *const u8, raw.len()) {
        return Err(-EFAULT);
    }
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    if family as u64 != AF_NETLINK {
        return Err(-EINVAL);
    }
    Ok((
        u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]),
        u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]),
    ))
}

/* 回填 sockaddr_nl。*addrlen 入参是用户缓冲容量：容量不足时按容量截断写入，
 * 但仍回填真实长度 12（Linux getsockname 惯例）。addr/len_ptr 为 0 时静默
 * 跳过，调用方自行决定是否要求非空。 */
unsafe fn write_sockaddr_nl(addr: u64, len_ptr: u64, pid: u32, groups: u32) -> Result<(), i64> {
    if addr == 0 || len_ptr == 0 {
        return Ok(());
    }
    let mut raw = [0u8; SOCKADDR_NL_LEN];
    raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    raw[4..8].copy_from_slice(&pid.to_ne_bytes());
    raw[8..12].copy_from_slice(&groups.to_ne_bytes());

    let mut cap = 0u32;
    if !copy_from_user(
        (&mut cap as *mut u32) as *mut u8,
        len_ptr as *const u8,
        4,
    ) {
        return Err(-EFAULT);
    }
    let write_len = SOCKADDR_NL_LEN.min(cap as usize);
    if write_len != 0 && !copy_to_user(addr as *mut u8, raw.as_ptr(), write_len) {
        return Err(-EFAULT);
    }
    if !copy_to_user(
        len_ptr as *mut u8,
        (SOCKADDR_NL_LEN as u32).to_ne_bytes().as_ptr(),
        4,
    ) {
        return Err(-EFAULT);
    }
    Ok(())
}

fn socket_id_from_fd(fd: u64) -> Result<i64, i64> {
    let id = unsafe { wenkernel_vfs_socket_id(fd as i64) };
    if id < 0 {
        Err(id)
    } else {
        Ok(id)
    }
}

fn sys_socket(domain: u64, typ: u64, protocol: u64) -> i64 {
    /* M10.8：AF_INET 与 AF_UNIX 双族；M10.19 加 AF_NETLINK。 */
    if domain != AF_INET && domain != AF_INET6 && domain != AF_UNIX && domain != AF_NETLINK {
        return -EAFNOSUPPORT;
    }
    let base_type = typ & SOCK_TYPE_MASK;
    let is_nl = domain == AF_NETLINK;
    if is_nl {
        /* Linux 的 NETLINK_ROUTE 用 SOCK_RAW 或 SOCK_DGRAM 创建等价。 */
        if base_type != SOCK_RAW && base_type != SOCK_DGRAM {
            return -EPROTONOSUPPORT;
        }
        if protocol != NETLINK_ROUTE && protocol != NETLINK_KOBJECT_UEVENT {
            return -EPROTONOSUPPORT;
        }
    } else if domain == AF_INET6 {
        /* M35：IPv6 只实现 UDP6 与 raw ICMPv6；流式套接字（TCP over IPv6）
         * 尚未实现，按 Linux 的“协议不支持”返回 -EPROTONOSUPPORT。 */
        if base_type == SOCK_RAW {
            if protocol != 58 {
                return -EPROTONOSUPPORT;
            }
        } else if base_type == SOCK_DGRAM {
            if protocol != 0 && protocol != 17 {
                return -EPROTONOSUPPORT;
            }
        } else {
            return -EPROTONOSUPPORT;
        }
    } else if domain == AF_UNIX {
        /* AF_UNIX 支持 STREAM/DGRAM，以及 udev 控制通道需要的 SEQPACKET。 */
        if base_type != SOCK_STREAM && base_type != SOCK_DGRAM
            && base_type != SOCK_SEQPACKET
        {
            return -EPROTONOSUPPORT;
        }
    } else if base_type != SOCK_STREAM && base_type != SOCK_DGRAM {
        /* M10.24：AF_INET 的 SOCK_RAW 只认 IPPROTO_ICMP(1)（ping）。 */
        if base_type != SOCK_RAW || protocol != 1 {
            return -EPROTONOSUPPORT;
        }
    }
    /* 低 4 位是类型本身（SOCK_STREAM=1/SOCK_DGRAM=2），必须一起放行；
     * 只有这 4 位之外的 SOCK_NONBLOCK/SOCK_CLOEXEC 才是合法标志。 */
    if typ & !(SOCK_TYPE_MASK | SOCK_ACCEPT_FLAGS) != 0 {
        return -EINVAL;
    }
    /* AF_UNIX 没有子协议，Linux 只认 0。 */
    if domain == AF_UNIX && protocol != 0 {
        return -EPROTONOSUPPORT;
    }
    let id = unsafe { wenkernel_net_socket(domain as i64, base_type as i64, protocol as i64) };
    if id < 0 {
        return id;
    }
    /* vfs_socket_alloc 失败时会通过 fileobj_put 关闭 socket。 */
    let fd = unsafe { wenkernel_vfs_socket_alloc(id) };
    if fd >= 0 {
        if typ & SOCK_NONBLOCK != 0 {
            unsafe { wenkernel_vfs_setfl(fd, SOCK_NONBLOCK) };
        }
        if typ & SOCK_CLOEXEC != 0 {
            let rc = unsafe { wenkernel_vfs_fd_set_cloexec(fd, 1) };
            if rc < 0 {
                unsafe { wenkernel_vfs_close(fd) };
                return rc;
            }
        }
    }
    fd
}

/* AF_UNIX 匿名 socketpair：M10.6。地址族只认 AF_UNIX（AF_INET 按内核惯例
 * 返回 -EOPNOTSUPP）；类型校验与 socket() 一致；protocol 只认 0。 */
fn sys_socketpair(domain: u64, typ: u64, protocol: u64, sv: u64) -> i64 {
    /* AF_INET 等其余族：Linux 对 socketpair 不支持的族回 EOPNOTSUPP。 */
    if domain != AF_UNIX {
        if domain == AF_INET || domain == AF_INET6 {
            return -EOPNOTSUPP;
        }
        return -EAFNOSUPPORT;
    }
    let base_type = typ & SOCK_TYPE_MASK;
    if base_type != SOCK_STREAM && base_type != SOCK_DGRAM
        && base_type != SOCK_SEQPACKET
    {
        return -EPROTONOSUPPORT;
    }
    if typ & !(SOCK_TYPE_MASK | SOCK_ACCEPT_FLAGS) != 0 {
        return -EINVAL;
    }
    if protocol != 0 {
        return -EPROTONOSUPPORT;
    }
    let mut id0: i64 = -1;
    let mut id1: i64 = -1;
    let rc = unsafe { wenkernel_net_socketpair(base_type as i64, &mut id0, &mut id1) };
    if rc != 0 {
        return rc;
    }
    let fd0 = unsafe { wenkernel_vfs_socket_alloc(id0) };
    if fd0 < 0 {
        /* vfs_socket_alloc 失败时已关闭 id0；id1 仍挂着，补一次 close。 */
        unsafe { wenkernel_net_close(id1) };
        return fd0;
    }
    let fd1 = unsafe { wenkernel_vfs_socket_alloc(id1) };
    if fd1 < 0 {
        unsafe { wenkernel_net_close(id1) };
        unsafe { wenkernel_vfs_close(fd0) };
        return fd1;
    }
    let mut pair = [fd0 as i32, fd1 as i32];
    if !unsafe { copy_to_user(sv as *mut u8, pair.as_mut_ptr() as *const u8, 8) } {
        unsafe { wenkernel_vfs_close(fd1) };
        unsafe { wenkernel_vfs_close(fd0) };
        return -EFAULT;
    }
    if typ & SOCK_NONBLOCK != 0 {
        unsafe { wenkernel_vfs_setfl(fd0, SOCK_NONBLOCK) };
        unsafe { wenkernel_vfs_setfl(fd1, SOCK_NONBLOCK) };
    }
    if typ & SOCK_CLOEXEC != 0 {
        unsafe { wenkernel_vfs_fd_set_cloexec(fd0, 1) };
        unsafe { wenkernel_vfs_fd_set_cloexec(fd1, 1) };
    }
    0
}

fn sys_bind(fd: u64, addr: u64, len: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if id_is_netlink(id) {
        /* M10.19：netlink 的 bind 只登记 pid/groups，与路径/地址无关。 */
        let (pid, groups) = match unsafe { copy_sockaddr_nl(addr, len) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        return unsafe { wenkernel_net_nl_bind(id, pid, groups) };
    }
    if id_is_unix(id) {
        let (path, plen) = match unsafe { copy_sockaddr_un(addr, len) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        return unsafe { wenkernel_net_unix_bind(id, path.as_ptr(), plen as i64) };
    }
    if id_is_ipv6(id) {
        let (address, port, scope) = match unsafe { copy_sockaddr_in6(addr, len) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        return unsafe { wenkernel_net_bind6(id, address.as_ptr(), port, scope) };
    }
    let (ip, port) = match unsafe { copy_sockaddr_in(addr, len) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    unsafe { wenkernel_net_bind(id, ip, port) }
}

fn sys_connect(fd: u64, addr: u64, len: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if id_is_netlink(id) {
        /* M10.19：netlink 面向无连接，Linux 对 connect 返 -EOPNOTSUPP。 */
        return -EOPNOTSUPP;
    }
    if id_is_unix(id) {
        let (path, plen) = match unsafe { copy_sockaddr_un(addr, len) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        return unsafe { wenkernel_net_unix_connect(id, path.as_ptr(), plen as i64) };
    }
    if id_is_ipv6(id) {
        let (address, port, scope) = match unsafe { copy_sockaddr_in6(addr, len) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        /* UDP6/raw6 的 connect 只记录对端，立即返回。 */
        return unsafe {
            wenkernel_net_connect6(id, address.as_ptr(), port, scope, socket_timeout(fd))
        };
    }
    let (ip, port) = match unsafe { copy_sockaddr_in(addr, len) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    /* M10.29：阻塞 connect 走可中断等待：每轮单次试探（C 层 probe 重入
     * 不重发 SYN）→ 检查信号（-EINTR）→ sched_yield 让出（SYN-ACK 在
     * 让出处由 net::poll 递送、tick 恢复推进）。UDP connect 立即返回，
     * 永不 -EAGAIN，不受包裹影响；非阻塞 timeout=0 时 recv_wait_poll
     * 只调一次 try_once，probe=1 仍返 -EAGAIN，与旧语义一致。 */
    recv_wait_poll(socket_timeout(fd), || unsafe {
        wenkernel_net_connect(id, ip, port, 1)
    })
}

fn sys_listen(fd: u64, backlog: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if id_is_netlink(id) {
        return -EOPNOTSUPP;
    }
    unsafe { wenkernel_net_listen(id, backlog as i64) }
}

fn sys_accept(fd: u64, addr: u64, len_ptr: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if id_is_netlink(id) {
        return -EOPNOTSUPP;
    }
    if id_is_unix(id) {
        /* M10.8：AF_UNIX accept 额外取客户端名字（socketpair 语义下客户端
         * 通常未绑定，此时写空 sun_path、addrlen=2）。
         * M10.28：accept 走可中断等待（单次试探 + yield，客户端 connect
         * 在让出处运行后 pending 才可能非空），见 recv_wait_poll 注释。 */
        let mut peer_path = [0u8; SUN_PATH_MAX];
        let mut peer_len = 0u32;
        let child = recv_wait_poll(socket_timeout(fd), || unsafe {
            wenkernel_net_unix_accept(id, 1, peer_path.as_mut_ptr(), &mut peer_len)
        });
        if child < 0 {
            return child;
        }
        let newfd = unsafe { wenkernel_vfs_socket_alloc(child) };
        if newfd < 0 {
            /* vfs_socket_alloc 已关闭 child。 */
            return newfd;
        }
        let n = (peer_len as usize).min(SUN_PATH_MAX);
        if let Err(e) =
            unsafe { write_sockaddr_un_path(addr, len_ptr, &peer_path[..n], n) }
        {
            unsafe { wenkernel_vfs_close(newfd) };
            return e;
        }
        return newfd;
    }
    /* M10.28：INET accept 同样走可中断等待（单次试探 + yield），
     * 见 recv_wait_poll 注释。 */
    let child = recv_wait_poll(socket_timeout(fd), || unsafe {
        wenkernel_net_accept(id, 1)
    });
    if child < 0 {
        return child;
    }
    let newfd = unsafe { wenkernel_vfs_socket_alloc(child) };
    if newfd < 0 {
        /* vfs_socket_alloc 已关闭 child。 */
        return newfd;
    }
    if addr != 0 || len_ptr != 0 {
        let mut ip = 0u32;
        let mut port = 0u16;
        let r = unsafe { wenkernel_net_getpeername(child, &mut ip, &mut port) };
        if r < 0 {
            unsafe { wenkernel_vfs_close(newfd) };
            return r;
        }
        if let Err(e) = unsafe { write_sockaddr_in(addr, len_ptr, ip, port) } {
            unsafe { wenkernel_vfs_close(newfd) };
            return e;
        }
    }
    newfd
}

fn sys_accept4(fd: u64, addr: u64, len_ptr: u64, flags: u64) -> i64 {
    if flags & !SOCK_ACCEPT_FLAGS != 0 {
        return -EINVAL;
    }
    let newfd = sys_accept(fd, addr, len_ptr);
    if newfd >= 0 {
        if flags & SOCK_NONBLOCK != 0 {
            unsafe { wenkernel_vfs_setfl(newfd, SOCK_NONBLOCK) };
        }
        if flags & SOCK_CLOEXEC != 0 {
            let rc = unsafe { wenkernel_vfs_fd_set_cloexec(newfd, 1) };
            if rc < 0 {
                unsafe { wenkernel_vfs_close(newfd) };
                return rc;
            }
        }
    }
    newfd
}

const MSG_DONTWAIT: u64 = 0x40;
const MSGHDR_LEN: usize = 56;
/* M28：sendmsg/recvmsg 辅助数据。cmsghdr 在 x86_64 上是
 * { size_t cmsg_len; int cmsg_level; int cmsg_type; } = 16 字节头，
 * 数据按 8 字节对齐（CMSG_ALIGN）。 */
const SCM_RIGHTS: u64 = 1;
const SCM_CREDENTIALS: u64 = 2;
const MSG_CTRUNC: u32 = 0x20;
const SCM_MAX_FD: usize = 8;
const CMSG_ALIGN: usize = 8;
/* Linux UIO_MAXIOV = 1024。原来写 16，scatter/gather 稍多就被 -EMSGSIZE 拒掉。 */
const IOV_MAX: usize = 1024;
/* UDP 单数据报理论上限（Linux 允许 recvmsg 的用户容量到 65535）。 */
const UDP_MAX_PAYLOAD: usize = 65535;

fn read_msghdr(msg: u64) -> Result<(u64, u32, u64, usize, u64, usize), i64> {
    let mut raw = [0u8; MSGHDR_LEN];
    if !unsafe { copy_from_user(raw.as_mut_ptr(), msg as *const u8, raw.len()) } {
        return Err(-EFAULT);
    }
    let name = u64::from_ne_bytes(raw[0..8].try_into().unwrap());
    let namelen = u32::from_ne_bytes(raw[8..12].try_into().unwrap());
    let iov = u64::from_ne_bytes(raw[16..24].try_into().unwrap());
    /* msg_iovlen 是 offset 24 的 32 位 int，28..32 是结构体填充（内容未定义）。
     * 原来按 u64 读 24..32：填充非零时 iovlen 变成天文数字 → -EMSGSIZE，
     * 于是 musl res_msend 的每次 recvmsg 都在预检被拒，DNS 应答永远躺在
     * UDP 队列里（apk update 表现为 poll+recvmsg+clock_gettime 无限自旋）。 */
    let iovlen = u32::from_ne_bytes(raw[24..28].try_into().unwrap()) as u64;
    if iovlen > IOV_MAX as u64 {
        return Err(-EMSGSIZE);
    }
    /* M28：msg_control/msg_controllen 用于 SCM_RIGHTS/SCM_CREDENTIALS。 */
    let control = u64::from_ne_bytes(raw[32..40].try_into().unwrap());
    let controllen = u64::from_ne_bytes(raw[40..48].try_into().unwrap()) as usize;
    Ok((name, namelen, iov, iovlen as usize, control, controllen))
}

fn read_iovec(iov: u64, index: usize) -> Result<(u64, u64), i64> {
    let addr = match iov.checked_add((index * 16) as u64) {
        Some(v) => v,
        None => return Err(-EFAULT),
    };
    let mut raw = [0u8; 16];
    if !unsafe { copy_from_user(raw.as_mut_ptr(), addr as *const u8, raw.len()) } {
        return Err(-EFAULT);
    }
    Ok((
        u64::from_ne_bytes(raw[0..8].try_into().unwrap()),
        u64::from_ne_bytes(raw[8..16].try_into().unwrap()),
    ))
}

/* M28：sendmsg 的辅助数据。 */
#[derive(Clone, Copy)]
struct ScmOut {
    fds: [i32; SCM_MAX_FD],
    nfds: usize,
    has_cred: bool,
    pid: u32,
    uid: u32,
    gid: u32,
}

impl Default for ScmOut {
    fn default() -> Self {
        ScmOut {
            fds: [0; SCM_MAX_FD],
            nfds: 0,
            has_cred: false,
            pid: 0,
            uid: 0,
            gid: 0,
        }
    }
}

fn parse_send_cmsg(control: u64, controllen: usize) -> Result<ScmOut, i64> {
    let mut out = ScmOut::default();
    if control == 0 || controllen == 0 {
        return Ok(out);
    }
    /* 控制消息在 Linux 上很小；限制拷贝量避免把大块用户内存拉进内核栈。 */
    let cap = controllen.min(256);
    let mut raw = [0u8; 256];
    if !unsafe { copy_from_user(raw.as_mut_ptr(), control as *const u8, cap) } {
        return Err(-EFAULT);
    }
    let mut off = 0usize;
    while off + 16 <= cap {
        let len = usize::from_ne_bytes(raw[off..off + 8].try_into().unwrap());
        let level = i32::from_ne_bytes(raw[off + 8..off + 12].try_into().unwrap());
        let typ = i32::from_ne_bytes(raw[off + 12..off + 16].try_into().unwrap());
        if len < 16 || off + len > cap {
            return Err(-EINVAL);
        }
        if level as u64 == SOL_SOCKET {
            if typ as u64 == SCM_RIGHTS {
                let n = (len - 16) / 4;
                for k in 0..n {
                    if out.nfds >= SCM_MAX_FD {
                        return Err(-EINVAL);
                    }
                    let p = off + 16 + k * 4;
                    out.fds[out.nfds] =
                        i32::from_ne_bytes(raw[p..p + 4].try_into().unwrap());
                    out.nfds += 1;
                }
            } else if typ as u64 == SCM_CREDENTIALS && len >= 28 {
                /* struct ucred { pid_t pid; uid_t uid; gid_t gid; } */
                out.has_cred = true;
                out.pid = u32::from_ne_bytes(raw[off + 16..off + 20].try_into().unwrap());
                out.uid = u32::from_ne_bytes(raw[off + 20..off + 24].try_into().unwrap());
                out.gid = u32::from_ne_bytes(raw[off + 24..off + 28].try_into().unwrap());
            }
        }
        off += (len + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1);
    }
    Ok(out)
}

fn sys_sendmsg(fd: u64, msg: u64, flags: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (name, namelen, iov, iovlen, control, controllen) = match read_msghdr(msg) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut tmp = [0u8; 4096];
    let mut total = 0usize;
    for i in 0..iovlen {
        let (base, len) = match read_iovec(iov, i) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if len > (4096 - total) as u64 {
            return -EMSGSIZE;
        }
        if len != 0 && !unsafe { copy_from_user(tmp[total..].as_mut_ptr(), base as *const u8, len as usize) } {
            return -EFAULT;
        }
        total += len as usize;
    }
    /* M28：解析 SCM_RIGHTS/SCM_CREDENTIALS，并把 fd 钉成文件对象引用。
     * 句柄只在 send 成功时转移给 unix 层，失败路径由这里 unref。 */
    let mut scm = ScmOut::default();
    let mut handles = [core::ptr::null_mut(); SCM_MAX_FD];
    let mut nhandles = 0usize;
    if id_is_unix(id) && control != 0 && controllen != 0 {
        scm = match parse_send_cmsg(control, controllen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        for i in 0..scm.nfds {
            let h = unsafe { wenkernel_vfs_fileobj_ref(scm.fds[i] as i64) };
            if h.is_null() {
                for j in 0..nhandles {
                    unsafe { wenkernel_vfs_fileobj_unref(handles[j]) };
                }
                return -EBADF;
            }
            handles[nhandles] = h;
            nhandles += 1;
        }
    }
    let with_scm = nhandles != 0 || scm.has_cred;
    let timeout = if (flags & MSG_DONTWAIT) != 0 {
        0
    } else {
        socket_timeout(fd)
    };
    if id_is_netlink(id) {
        /* M10.19：netlink 面向无连接，忽略 msghdr 里的目的地址。 */
        return unsafe { wenkernel_net_nl_send(id, tmp.as_ptr(), total as u32, timeout) };
    }
    if name != 0 && id_is_unix(id) {
        /* M10.8：AF_UNIX 目的地址是 sockaddr_un；已连接端点由 C 层忽略它。 */
        let (path, plen) = match unsafe { copy_sockaddr_un(name, namelen as u64) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        /* M10.29：unix sendto 也走可中断等待（C 层 M10.28 起单次试探即
         * 返 -EAGAIN，全有或全无无部分写，重试安全）；缓冲满时进度靠
         * 让出处的对端消费，不再忙自旋。 */
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            if with_scm {
                wenkernel_net_unix_sendto_scm(
                    id,
                    path.as_ptr(),
                    plen as i64,
                    tmp.as_ptr(),
                    total as u32,
                    handles.as_ptr(),
                    nhandles as u32,
                    scm.has_cred as i32,
                    scm.pid,
                    scm.uid,
                    scm.gid,
                    probe,
                )
            } else {
                wenkernel_net_unix_sendto(
                    id,
                    path.as_ptr(),
                    plen as i64,
                    tmp.as_ptr(),
                    total as u32,
                    probe,
                )
            }
        });
        if r < 0 {
            for i in 0..nhandles {
                unsafe { wenkernel_vfs_fileobj_unref(handles[i]) };
            }
        }
        tcp_send_cancel_on_abort(id, r);
        r
    } else if name != 0 && id_is_ipv6(id) {
        /* M35：IPv6 目的地址是 sockaddr_in6。 */
        let (address, port, scope) = match unsafe { copy_sockaddr_in6(name, namelen as u64) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        let probe = timeout.min(1);
        recv_wait_poll(timeout, || unsafe {
            wenkernel_net_sendto6(
                id,
                address.as_ptr(),
                port,
                scope,
                tmp.as_ptr(),
                total as u32,
                probe,
            )
        })
    } else if name != 0 {
        let (ip, port) = match unsafe { copy_sockaddr_in(name, namelen as u64) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        /* M10.29：TCP 停等发送接入可中断等待；C 层 probe 模式（1）以
         * send_resume 续传、单轮试探返 -EAGAIN。UDP/raw send 不阻塞
         * （忽略 timeout），包裹无副作用。中止时清续传游标。 */
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            wenkernel_net_sendto(id, ip, port, tmp.as_ptr(), total as u32, probe)
        });
        tcp_send_cancel_on_abort(id, r);
        r
    } else if id_is_unix(id) && with_scm {
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            wenkernel_net_unix_send_scm(
                id,
                tmp.as_ptr(),
                total as u32,
                handles.as_ptr(),
                nhandles as u32,
                scm.has_cred as i32,
                scm.pid,
                scm.uid,
                scm.gid,
                probe,
            )
        });
        if r < 0 {
            for i in 0..nhandles {
                unsafe { wenkernel_vfs_fileobj_unref(handles[i]) };
            }
        }
        tcp_send_cancel_on_abort(id, r);
        r
    } else {
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            wenkernel_net_send(id, tmp.as_ptr(), total as u32, probe)
        });
        tcp_send_cancel_on_abort(id, r);
        r
    }
}

fn sys_recvmsg(fd: u64, msg: u64, flags: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (name, namelen, iov, iovlen, control, controllen) = match read_msghdr(msg) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut capacity = 0usize;
    for i in 0..iovlen {
        let (_, len) = match read_iovec(iov, i) {
            Ok(v) => v,
            Err(e) => return e,
        };
        /* 用户 iovec 总容量上限按 Linux：UDP 单数据报最大 65535 字节。
         * 原来写死 4096，musl 的 DNS 接收缓冲是 4800 字节（res_msend），
         * 于是每次 recvmsg 都在这里 -EMSGSIZE，apk update 永远拿不到应答。 */
        if len > (UDP_MAX_PAYLOAD - capacity) as u64 {
            return -EMSGSIZE;
        }
        capacity += len as usize;
    }
    /* M28：iov 为空但控制缓冲非空时仍要允许接收（零字节 SCM_RIGHTS 消息）。 */
    if capacity == 0 && (control == 0 || controllen == 0) {
        return 0;
    }
    let timeout = if (flags & MSG_DONTWAIT) != 0 {
        0
    } else {
        socket_timeout(fd)
    };
    /* 内核栈只有 16 KiB，tmp 固定 4096；用户容量可以更大（musl DNS 用 4800），
     * 但实际只读取 min(容量, tmp)。超出部分按 Linux 无 MSG_TRUNC 的截断语义丢弃。 */
    let mut tmp = [0u8; 4096];
    let want = capacity.min(tmp.len());
    let mut out_len = 0u32;
    let mut ip = 0u32;
    let mut port = 0u16;
    let mut src_path = [0u8; SUN_PATH_MAX];
    let mut src_len = 0u32;
    let mut ip6 = [0u8; 16];
    let mut scope6 = 0u32;
    /* M28：SCM 接收缓冲。 */
    let mut out_fds = [core::ptr::null_mut(); SCM_MAX_FD];
    let mut out_nfds = 0u32;
    let mut cred_has = 0i32;
    let mut cred_pid = 0u32;
    let mut cred_uid = 0u32;
    let mut cred_gid = 0u32;
    let r = if id_is_netlink(id) {
        /* M10.19：netlink 不回报源地址（nl_pid 恒 0）。 */
        unsafe {
            wenkernel_net_nl_recv(id, tmp.as_mut_ptr(), want as u32, &mut out_len, timeout)
        }
    } else if id_is_unix(id) {
        /* M10.8：AF_UNIX 一律走 unix 通道；dgram 记录里带源名，stream 恒为空。
         * M10.28：unix 收包同样走可中断等待（单次试探 + yield），
         * 见 recv_wait_poll 注释。M28：同时取回 SCM 附属数据。 */
        recv_wait_poll(timeout, || unsafe {
            wenkernel_net_unix_recv_scm(
                id,
                tmp.as_mut_ptr(),
                want as u32,
                &mut out_len,
                out_fds.as_mut_ptr(),
                SCM_MAX_FD as u32,
                &mut out_nfds,
                &mut cred_has,
                &mut cred_pid,
                &mut cred_uid,
                &mut cred_gid,
                1,
                src_path.as_mut_ptr(),
                &mut src_len,
            )
        })
    } else if id_is_ipv6(id) {
        /* M35：IPv6 收包；name 为空表示调用方不需要源地址。 */
        recv_wait_poll(timeout, || unsafe {
            if name != 0 {
                wenkernel_net_recvfrom6(
                    id,
                    ip6.as_mut_ptr(),
                    &mut port,
                    &mut scope6,
                    tmp.as_mut_ptr(),
                    want as u32,
                    &mut out_len,
                    1,
                )
            } else {
                wenkernel_net_recv(id, tmp.as_mut_ptr(), want as u32, &mut out_len, 1)
            }
        })
    } else {
        /* M10.27：INET 收包走可中断等待（单次试探 + yield），
         * 见 recv_wait_poll 注释。 */
        recv_wait_poll(timeout, || unsafe {
            if name != 0 {
                wenkernel_net_recvfrom(
                    id, &mut ip, &mut port, tmp.as_mut_ptr(), want as u32,
                    &mut out_len, 1,
                )
            } else {
                wenkernel_net_recv(
                    id, tmp.as_mut_ptr(), want as u32, &mut out_len, 1,
                )
            }
        })
    };
    if r < 0 {
        return r;
    }
    let n = (out_len as usize).min(want);
    let mut copied = 0usize;
    for i in 0..iovlen {
        if copied >= n {
            break;
        }
        let (base, len) = match read_iovec(iov, i) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let take = (len as usize).min(n - copied);
        if take != 0 && !unsafe { copy_to_user(base as *mut u8, tmp[copied..].as_ptr(), take) } {
            return -EFAULT;
        }
        copied += take;
    }
    if name != 0 && !id_is_netlink(id) {
        if id_is_unix(id) {
            /* M10.8：源名取 dgram 记录内的快照；未绑定发送端为空 sun_path。 */
            let sn = (src_len as usize).min(SUN_PATH_MAX);
            if let Err(e) = unsafe {
                write_sockaddr_un_path(name, msg + 8, &src_path[..sn], sn)
            } {
                return e;
            }
        } else if id_is_ipv6(id) {
            if namelen >= 28 {
                let mut raw = [0u8; 28];
                raw[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
                raw[2..4].copy_from_slice(&port.to_be_bytes());
                raw[8..24].copy_from_slice(&ip6);
                raw[24..28].copy_from_slice(&scope6.to_ne_bytes());
                if !unsafe { copy_to_user(name as *mut u8, raw.as_ptr(), raw.len()) } {
                    return -EFAULT;
                }
                let actual = 28u32;
                if !unsafe {
                    copy_to_user((msg + 8) as *mut u8, actual.to_ne_bytes().as_ptr(), 4)
                } {
                    return -EFAULT;
                }
            }
        } else if namelen >= 16 {
            let mut raw = [0u8; 16];
            raw[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            raw[2..4].copy_from_slice(&port.to_be_bytes());
            raw[4..8].copy_from_slice(&ip.to_be_bytes());
            if !unsafe { copy_to_user(name as *mut u8, raw.as_ptr(), raw.len()) } {
                return -EFAULT;
            }
            let actual = 16u32;
            if !unsafe { copy_to_user((msg + 8) as *mut u8, actual.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
        }
    }
    let mut msg_flags = 0u32;
    /* M28：把 SCM 附属数据写回用户控制缓冲；容量不足时丢弃 fd 并置
     * MSG_CTRUNC（Linux 语义）。 */
    if id_is_unix(id) {
        let mut ctrl = [0u8; 256];
        let mut clen = 0usize;
        let mut trunc = false;
        if out_nfds != 0 {
            let need = 16 + (out_nfds as usize) * 4;
            let aligned = (need + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1);
            if control != 0 && controllen >= aligned && aligned <= ctrl.len() {
                for i in 0..out_nfds as usize {
                    let nfd = unsafe { wenkernel_vfs_fileobj_install(out_fds[i]) };
                    if nfd < 0 {
                        for j in (i + 1)..(out_nfds as usize) {
                            unsafe { wenkernel_vfs_fileobj_unref(out_fds[j]) };
                        }
                        return nfd;
                    }
                    let p = clen + 16 + i * 4;
                    ctrl[p..p + 4].copy_from_slice(&(nfd as i32).to_ne_bytes());
                }
                ctrl[clen..clen + 8].copy_from_slice(&(need as u64).to_ne_bytes());
                ctrl[clen + 8..clen + 12]
                    .copy_from_slice(&(SOL_SOCKET as i32).to_ne_bytes());
                ctrl[clen + 12..clen + 16]
                    .copy_from_slice(&(SCM_RIGHTS as i32).to_ne_bytes());
                clen += aligned;
            } else {
                trunc = true;
                for i in 0..out_nfds as usize {
                    unsafe { wenkernel_vfs_fileobj_unref(out_fds[i]) };
                }
            }
        }
        if cred_has != 0 {
            let need = 16 + 12;
            let aligned = (need + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1);
            if control != 0 && controllen >= clen + aligned && clen + aligned <= ctrl.len() {
                ctrl[clen..clen + 8].copy_from_slice(&(need as u64).to_ne_bytes());
                ctrl[clen + 8..clen + 12]
                    .copy_from_slice(&(SOL_SOCKET as i32).to_ne_bytes());
                ctrl[clen + 12..clen + 16]
                    .copy_from_slice(&(SCM_CREDENTIALS as i32).to_ne_bytes());
                ctrl[clen + 16..clen + 20].copy_from_slice(&cred_pid.to_ne_bytes());
                ctrl[clen + 20..clen + 24].copy_from_slice(&cred_uid.to_ne_bytes());
                ctrl[clen + 24..clen + 28].copy_from_slice(&cred_gid.to_ne_bytes());
                clen += aligned;
            } else {
                trunc = true;
            }
        }
        if clen != 0 && control != 0 {
            let copy_n = clen.min(controllen);
            if !unsafe { copy_to_user(control as *mut u8, ctrl.as_ptr(), copy_n) } {
                return -EFAULT;
            }
        }
        let written = if control == 0 { 0usize } else { clen.min(controllen) };
        if !unsafe {
            copy_to_user((msg + 40) as *mut u8, (written as u64).to_ne_bytes().as_ptr(), 8)
        } {
            return -EFAULT;
        }
        if trunc {
            msg_flags |= MSG_CTRUNC;
        }
    }
    if !unsafe { copy_to_user((msg + 48) as *mut u8, msg_flags.to_ne_bytes().as_ptr(), 4) } {
        return -EFAULT;
    }
    n as i64
}

fn sys_sendto(
    fd: u64,
    buf: u64,
    len: u64,
    _flags: u64,
    addr: u64,
    addrlen: u64,
) -> i64 {
    if len > 4096 {
        return -EMSGSIZE;
    }
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut tmp = [0u8; 4096];
    if len != 0 && !unsafe { copy_from_user(tmp.as_mut_ptr(), buf as *const u8, len as usize) } {
        return -EFAULT;
    }
    if id_is_netlink(id) {
        /* M10.19：netlink 面向无连接，忽略 sendto 的目的地址；内核按请求类型
         * 分派并直接把响应写进该句柄的接收环形。 */
        let timeout = socket_timeout(fd);
        return unsafe { wenkernel_net_nl_send(id, tmp.as_ptr(), len as u32, timeout) };
    }
    if addr != 0 && id_is_unix(id) {
        /* M10.8：AF_UNIX 目的地址是 sockaddr_un；已连接端点由 C 层忽略它。 */
        let (path, plen) = match unsafe { copy_sockaddr_un(addr, addrlen) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        let timeout = socket_timeout(fd);
        /* M10.29：unix sendto 走可中断等待（C 层 M10.28 起单次试探即返
         * -EAGAIN，全有或全无无部分写，重试安全）。 */
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            wenkernel_net_unix_sendto(
                id, path.as_ptr(), plen as i64, tmp.as_ptr(), len as u32, probe,
            )
        });
        tcp_send_cancel_on_abort(id, r);
        r
    } else if addr != 0 && id_is_ipv6(id) {
        /* M35：IPv6 目的地址是 sockaddr_in6；地址零表示“用 connect 记录的对端”。 */
        let (address, port, scope) = match unsafe { copy_sockaddr_in6(addr, addrlen) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        let timeout = socket_timeout(fd);
        let probe = timeout.min(1);
        recv_wait_poll(timeout, || unsafe {
            wenkernel_net_sendto6(
                id,
                address.as_ptr(),
                port,
                scope,
                tmp.as_ptr(),
                len as u32,
                probe,
            )
        })
    } else if addr != 0 {
        let (ip, port) = match unsafe { copy_sockaddr_in(addr, addrlen) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        let timeout = socket_timeout(fd);
        /* M10.29：TCP 停等发送接入可中断等待；C 层 probe 模式（1）以
         * send_resume 续传、单轮试探返 -EAGAIN。UDP/raw send 不阻塞
         * （忽略 timeout），包裹无副作用。中止时清续传游标。 */
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            wenkernel_net_sendto(id, ip, port, tmp.as_ptr(), len as u32, probe)
        });
        tcp_send_cancel_on_abort(id, r);
        r
    } else {
        let timeout = socket_timeout(fd);
        let probe = timeout.min(1);
        let r = recv_wait_poll(timeout, || unsafe {
            wenkernel_net_send(id, tmp.as_ptr(), len as u32, probe)
        });
        tcp_send_cancel_on_abort(id, r);
        r
    }
}

fn sys_recvfrom(
    fd: u64,
    buf: u64,
    len: u64,
    _flags: u64,
    addr: u64,
    addrlen: u64,
) -> i64 {
    let capacity = len.min(4096) as usize;
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut tmp = [0u8; 4096];
    let mut out_len = 0u32;
    let mut ip = 0u32;
    let mut port = 0u16;
    let mut src_path = [0u8; SUN_PATH_MAX];
    let mut src_len = 0u32;
    let mut ip6 = [0u8; 16];
    let mut scope6 = 0u32;
    let timeout = socket_timeout(fd);
    let r = if id_is_netlink(id) {
        /* M10.19：netlink 不回报源地址（nl_pid 恒 0），addr/addrlen 保持不动。 */
        unsafe {
            wenkernel_net_nl_recv(id, tmp.as_mut_ptr(), capacity as u32, &mut out_len, timeout)
        }
    } else if id_is_unix(id) {
        /* M10.8：AF_UNIX 一律走 unix 通道；dgram 记录里带源名，stream 恒为空。
         * M10.28：unix 收包同样走可中断等待（单次试探 + yield，对端任务
         * 在让出处运行后队列才可能非空），见 recv_wait_poll 注释。 */
        recv_wait_poll(timeout, || unsafe {
            wenkernel_net_unix_recvfrom(
                id, src_path.as_mut_ptr(), &mut src_len, tmp.as_mut_ptr(),
                capacity as u32, &mut out_len, 1,
            )
        })
    } else if id_is_ipv6(id) {
        /* M35：IPv6 收包；addr 为空表示调用方不需要源地址。 */
        recv_wait_poll(timeout, || unsafe {
            if addr != 0 {
                wenkernel_net_recvfrom6(
                    id,
                    ip6.as_mut_ptr(),
                    &mut port,
                    &mut scope6,
                    tmp.as_mut_ptr(),
                    capacity as u32,
                    &mut out_len,
                    1,
                )
            } else {
                wenkernel_net_recv(id, tmp.as_mut_ptr(), capacity as u32, &mut out_len, 1)
            }
        })
    } else {
        /* M10.27：INET 收包走可中断等待（单次试探 + yield），
         * 见 recv_wait_poll 注释。 */
        recv_wait_poll(timeout, || unsafe {
            if addr != 0 {
                wenkernel_net_recvfrom(
                    id,
                    &mut ip,
                    &mut port,
                    tmp.as_mut_ptr(),
                    capacity as u32,
                    &mut out_len,
                    1,
                )
            } else {
                wenkernel_net_recv(
                    id,
                    tmp.as_mut_ptr(),
                    capacity as u32,
                    &mut out_len,
                    1,
                )
            }
        })
    };
    if r < 0 {
        return r;
    }
    let n = (out_len as usize).min(capacity);
    if n != 0 && !unsafe { copy_to_user(buf as *mut u8, tmp.as_ptr(), n) } {
        return -EFAULT;
    }
    if addr != 0 && !id_is_netlink(id) {
        if id_is_unix(id) {
            let sn = (src_len as usize).min(SUN_PATH_MAX);
            if let Err(e) = unsafe {
                write_sockaddr_un_path(addr, addrlen, &src_path[..sn], sn)
            } {
                return e;
            }
        } else if id_is_ipv6(id) {
            if let Err(e) = unsafe { write_sockaddr_in6(addr, addrlen, &ip6, port, scope6) } {
                return e;
            }
        } else if let Err(e) = unsafe { write_sockaddr_in(addr, addrlen, ip, port) } {
            return e;
        }
    }
    n as i64
}

fn sys_shutdown(fd: u64, how: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if id_is_netlink(id) {
        /* M10.19：netlink 无连接态，没有半关闭可言。 */
        return -EOPNOTSUPP;
    }
    unsafe { wenkernel_net_shutdown(id, how as i64) }
}

fn sys_getsockname(fd: u64, addr: u64, len_ptr: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if id_is_netlink(id) {
        /* M10.19：netlink 本地名就是 nl_pid/nl_groups，由 C 层维护。 */
        let mut pid = 0u32;
        let mut groups = 0u32;
        let r = unsafe { wenkernel_net_nl_getsockname(id, &mut pid, &mut groups) };
        if r < 0 {
            return r;
        }
        return match unsafe { write_sockaddr_nl(addr, len_ptr, pid, groups) } {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    if id_is_unix(id) {
        if addr == 0 || len_ptr == 0 {
            return 0;
        }
        return match unsafe { write_sockaddr_un_from_id(id, addr, len_ptr, false) } {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    if id_is_ipv6(id) {
        let mut address = [0u8; 16];
        let mut port = 0u16;
        let mut scope = 0u32;
        let r = unsafe {
            wenkernel_net_getsockname6(id, address.as_mut_ptr(), &mut port, &mut scope)
        };
        if r < 0 {
            return r;
        }
        return match unsafe { write_sockaddr_in6(addr, len_ptr, &address, port, scope) } {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    let mut ip = 0u32;
    let mut port = 0u16;
    let r = unsafe { wenkernel_net_getsockname(id, &mut ip, &mut port) };
    if r < 0 {
        return r;
    }
    match unsafe { write_sockaddr_in(addr, len_ptr, ip, port) } {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn sys_getpeername(fd: u64, addr: u64, len_ptr: u64) -> i64 {
    let id = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if id_is_netlink(id) {
        /* M10.19：netlink 面向无连接，没有对端（Linux 同样返 -ENOTCONN）。 */
        return -ENOTCONN;
    }
    if id_is_unix(id) {
        if addr == 0 || len_ptr == 0 {
            return 0;
        }
        return match unsafe { write_sockaddr_un_from_id(id, addr, len_ptr, true) } {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    if id_is_ipv6(id) {
        let mut address = [0u8; 16];
        let mut port = 0u16;
        let mut scope = 0u32;
        let r = unsafe {
            wenkernel_net_getpeername6(id, address.as_mut_ptr(), &mut port, &mut scope)
        };
        if r < 0 {
            return r;
        }
        return match unsafe { write_sockaddr_in6(addr, len_ptr, &address, port, scope) } {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    let mut ip = 0u32;
    let mut port = 0u16;
    let r = unsafe { wenkernel_net_getpeername(id, &mut ip, &mut port) };
    if r < 0 {
        return r;
    }
    match unsafe { write_sockaddr_in(addr, len_ptr, ip, port) } {
        Ok(()) => 0,
        Err(e) => e,
    }
}

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLNVAL: i16 = 0x020;
const POLL_FDS_MAX: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

fn poll_one(fd: i32, events: i16) -> i16 {
    poll_one_depth(fd, events, 0)
}

/// 嵌套 epoll：内层 epoll fd 就绪当且仅当内层存在未消费的可交付事件。
/// `depth` 防环（Linux 也限制嵌套深度）；只读状态，不消费内层 ET 边沿。
fn epoll_slot_pending(slot: usize, depth: u32) -> bool {
    if depth > 8 || slot >= EPOLL_SLOTS {
        return false;
    }
    let base = unsafe { core::ptr::addr_of!(EPOLLS[slot]) as *const EpollItem };
    for i in 0..EPOLL_ITEMS_PER_SLOT {
        let it = unsafe { *base.add(i) };
        if !it.used {
            continue;
        }
        let interest = (it.events & (POLLIN as u32 | EPOLLOUT_MASK)) as i16;
        let revents = poll_one_depth(it.fd, interest, depth + 1);
        let ev = if revents & POLLNVAL != 0 {
            EPOLLERR_MASK | EPOLLHUP_MASK
        } else if revents != 0 {
            (revents as u32) & (it.events | EPOLLERR_MASK | EPOLLHUP_MASK)
        } else {
            0
        };
        if ev == 0 {
            continue;
        }
        if it.events & EPOLLET_MASK != 0 && it.et_ready {
            continue;
        }
        return true;
    }
    false
}

fn poll_one_depth(fd: i32, events: i16, depth: u32) -> i16 {
    if fd < 0 {
        return 0;
    }
    /* epoll fd 自身在 poll/嵌套 epoll 中不能走 vfs_poll 的普通文件默认分支
     * （那会恒报 POLLIN），按内层是否存在可交付事件递归判定。 */
    if unsafe { wenkernel_vfs_fd_kind(fd as i64) } == 5 {
        if depth >= 8 {
            return 0;
        }
        let slot = match epoll_slot_of(fd as u64) {
            Ok(s) => s,
            Err(_) => return POLLNVAL,
        };
        if epoll_slot_pending(slot, depth + 1) {
            let mut out = (events as u16 & POLLIN as u16) as i16;
            if out == 0 {
                out = POLLIN;
            }
            return out;
        }
        return 0;
    }
    /* VFS 负责普通 fd 的就绪查询；socket 由网络层按 POLL* 位计算。 */
    let rc = unsafe { wenkernel_vfs_poll(fd as i64, events as u32) };
    if rc == -ENOTSOCK {
        let sid = unsafe { wenkernel_vfs_socket_id(fd as i64) };
        if sid < 0 {
            return POLLNVAL;
        }
        return unsafe { wenkernel_net_socket_poll(sid, events as u32) } as i16;
    }
    if rc < 0 {
        return POLLNVAL;
    }
    rc as i16
}

fn poll_wait(fds: &mut [PollFd], timeout_ms: i64) -> i64 {
    let start = unsafe { wenkernel_uptime_ticks() };
    let freq = unsafe { wenkernel_timer_frequency() }.max(1);
    loop {
        let mut ready = 0i64;
        for p in fds.iter_mut() {
            p.revents = poll_one(p.fd, p.events);
            if p.revents != 0 {
                ready += 1;
            }
        }
        if ready != 0 {
            return ready;
        }
        if timeout_ms == 0 {
            return 0;
        }
        if timeout_ms > 0 {
            let elapsed = unsafe { wenkernel_uptime_ticks() }.wrapping_sub(start);
            if elapsed.saturating_mul(1000)
                >= (timeout_ms as u64).saturating_mul(freq)
            {
                return 0;
            }
        }
        unsafe {
            wenkernel_net_poll_once();
            wenkernel_task_sleep_ticks(1);
        }
    }
}

fn sys_poll(fds_ptr: u64, nfds: u64, timeout_ms: i64) -> i64 {
    if nfds > POLL_FDS_MAX as u64 {
        return -EINVAL;
    }
    let mut fds = [PollFd { fd: 0, events: 0, revents: 0 }; POLL_FDS_MAX];
    let count = nfds as usize;
    for i in 0..count {
        let mut raw = [0u8; 8];
        let addr = match fds_ptr.checked_add((i * 8) as u64) {
            Some(v) => v,
            None => return -EFAULT,
        };
        if !unsafe { copy_from_user(raw.as_mut_ptr(), addr as *const u8, 8) } {
            return -EFAULT;
        }
        fds[i].fd = i32::from_ne_bytes(raw[0..4].try_into().unwrap());
        fds[i].events = i16::from_ne_bytes(raw[4..6].try_into().unwrap());
    }
    let ready = poll_wait(&mut fds[..count], timeout_ms);
    if ready < 0 {
        return ready;
    }
    for i in 0..count {
        let addr = match fds_ptr.checked_add((i * 8 + 6) as u64) {
            Some(v) => v,
            None => return -EFAULT,
        };
        let raw = fds[i].revents.to_ne_bytes();
        if !unsafe { copy_to_user(addr as *mut u8, raw.as_ptr(), 2) } {
            return -EFAULT;
        }
    }
    ready
}

fn sys_ppoll(fds_ptr: u64, nfds: u64, timeout_ptr: u64) -> i64 {
    let mut timeout_ms = -1i64;
    if timeout_ptr != 0 {
        let mut raw = [0u8; 16];
        if !unsafe { copy_from_user(raw.as_mut_ptr(), timeout_ptr as *const u8, 16) } {
            return -EFAULT;
        }
        let sec = i64::from_ne_bytes(raw[0..8].try_into().unwrap());
        let nsec = i64::from_ne_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
            return -EINVAL;
        }
        timeout_ms = sec.saturating_mul(1000).saturating_add(nsec / 1_000_000);
    }
    sys_poll(fds_ptr, nfds, timeout_ms)
}

/* select 语义：返回时把剩余时间写回用户 timeval（timeout 为 NULL 表示无限等待）。 */
fn write_select_timeout(ptr: u64, start: u64, freq: u64, timeout_ms: i64) {
    if ptr == 0 || timeout_ms < 0 {
        return;
    }
    let elapsed = unsafe { wenkernel_uptime_ticks() }.wrapping_sub(start);
    let elapsed_ms = elapsed.saturating_mul(1000) / freq;
    let left_ms = if elapsed_ms >= timeout_ms as u64 {
        0u64
    } else {
        (timeout_ms as u64) - elapsed_ms
    };
    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&((left_ms / 1000) as i64).to_ne_bytes());
    raw[8..16].copy_from_slice(&(((left_ms % 1000) * 1000) as i64).to_ne_bytes());
    unsafe { copy_to_user(ptr as *mut u8, raw.as_ptr(), raw.len()) };
}

fn sys_select(
    nfds: u64,
    readfds: u64,
    writefds: u64,
    exceptfds: u64,
    timeout_ptr: u64,
) -> i64 {
    let mut timeout_ms = -1i64;
    if timeout_ptr != 0 {
        let mut raw = [0u8; 16];
        if !unsafe { copy_from_user(raw.as_mut_ptr(), timeout_ptr as *const u8, 16) } {
            return -EFAULT;
        }
        let sec = i64::from_ne_bytes(raw[0..8].try_into().unwrap());
        let usec = i64::from_ne_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || usec < 0 || usec >= 1_000_000 {
            return -EINVAL;
        }
        timeout_ms = sec.saturating_mul(1000).saturating_add(usec / 1000);
    }
    select_common(nfds, readfds, writefds, exceptfds, timeout_ms, timeout_ptr, true)
}

fn select_common(
    nfds: u64,
    readfds: u64,
    writefds: u64,
    exceptfds: u64,
    timeout_ms: i64,
    timeout_ptr: u64,
    write_timeout: bool,
) -> i64 {
    if nfds > POLL_FDS_MAX as u64 {
        return -EINVAL;
    }
    let count = nfds as usize;
    let bytes = (count + 7) / 8;
    let mut rset = [0u8; POLL_FDS_MAX / 8];
    let mut wset = [0u8; POLL_FDS_MAX / 8];
    let mut eset = [0u8; POLL_FDS_MAX / 8];
    unsafe {
        if readfds != 0 && bytes != 0 &&
            !copy_from_user(rset.as_mut_ptr(), readfds as *const u8, bytes) {
            return -EFAULT;
        }
        if writefds != 0 && bytes != 0 &&
            !copy_from_user(wset.as_mut_ptr(), writefds as *const u8, bytes) {
            return -EFAULT;
        }
        if exceptfds != 0 && bytes != 0 &&
            !copy_from_user(eset.as_mut_ptr(), exceptfds as *const u8, bytes) {
            return -EFAULT;
        }
    }
    let mut fds = [PollFd { fd: 0, events: 0, revents: 0 }; POLL_FDS_MAX];
    let mut map = [0i32; POLL_FDS_MAX];
    let mut n = 0usize;
    for fd in 0..count {
        let bit = (fd / 8, 1u8 << (fd % 8));
        let mut events = 0i16;
        if readfds != 0 && (rset[bit.0] & bit.1) != 0 {
            events |= POLLIN;
        }
        if writefds != 0 && (wset[bit.0] & bit.1) != 0 {
            events |= POLLOUT;
        }
        if exceptfds != 0 && (eset[bit.0] & bit.1) != 0 {
            events |= 0x002; /* POLLPRI；当前网络层不使用。 */
        }
        if events != 0 {
            fds[n].fd = fd as i32;
            fds[n].events = events;
            map[n] = fd as i32;
            n += 1;
        }
    }
    let start = unsafe { wenkernel_uptime_ticks() };
    let freq = unsafe { wenkernel_timer_frequency() }.max(1);
    if n == 0 {
        /* 没有可监视的 fd：退化为定时睡眠，仍要把剩余时间写回用户 timeval。 */
        if timeout_ms != 0 {
            loop {
                if timeout_ms > 0 {
                    let elapsed = unsafe { wenkernel_uptime_ticks() }.wrapping_sub(start);
                    if elapsed.saturating_mul(1000)
                        >= (timeout_ms as u64).saturating_mul(freq)
                    {
                        break;
                    }
                }
                unsafe { wenkernel_task_sleep_ticks(1) };
            }
        }
        if write_timeout {
            write_select_timeout(timeout_ptr, start, freq, timeout_ms);
        }
        return 0;
    }
    let ready = poll_wait(&mut fds[..n], timeout_ms);
    if ready < 0 {
        return ready;
    }
    if write_timeout {
        write_select_timeout(timeout_ptr, start, freq, timeout_ms);
    }
    let mut rout = [0u8; POLL_FDS_MAX / 8];
    let mut wout = [0u8; POLL_FDS_MAX / 8];
    let mut eout = [0u8; POLL_FDS_MAX / 8];
    let mut count_ready = 0i64;
    for i in 0..n {
        let fd = map[i] as usize;
        let revents = fds[i].revents;
        let mut any = false;
        if revents & (POLLIN | 0x008 | 0x010) != 0 {
            rout[fd / 8] |= 1u8 << (fd % 8);
            any = true;
        }
        if revents & (POLLOUT | 0x008) != 0 {
            wout[fd / 8] |= 1u8 << (fd % 8);
            any = true;
        }
        if revents & 0x002 != 0 {
            eout[fd / 8] |= 1u8 << (fd % 8);
            any = true;
        }
        if any {
            count_ready += 1;
        }
    }
    if bytes != 0 {
        unsafe {
            if readfds != 0 && !copy_to_user(readfds as *mut u8, rout.as_ptr(), bytes) {
                return -EFAULT;
            }
            if writefds != 0 && !copy_to_user(writefds as *mut u8, wout.as_ptr(), bytes) {
                return -EFAULT;
            }
            if exceptfds != 0 && !copy_to_user(exceptfds as *mut u8, eout.as_ptr(), bytes) {
                return -EFAULT;
            }
        }
    }
    count_ready
}

fn sys_setsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    const SOL_NETLINK: u64 = 270;
    const NETLINK_DROP_MEMBERSHIP: u64 = 0;
    const NETLINK_ADD_MEMBERSHIP: u64 = 1;
    let sid = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    /* M23：NETLINK_{ADD,DROP}_MEMBERSHIP —— udev/mdev 守护进程靠它订阅
     * KOBJECT_UEVENT 组。必须放在 SOL_SOCKET 检查之前（SOL_NETLINK=270）。 */
    if level == SOL_NETLINK &&
       (optname == NETLINK_ADD_MEMBERSHIP || optname == NETLINK_DROP_MEMBERSHIP) {
        if optval == 0 || optlen < 4 {
            return -EINVAL;
        }
        let mut b = [0u8; 4];
        if !unsafe { copy_from_user(b.as_mut_ptr(), optval as *const u8, 4) } {
            return -EFAULT;
        }
        let group = u32::from_ne_bytes(b);
        return unsafe {
            wenkernel_net_nl_add_membership(sid, group,
                if optname == NETLINK_ADD_MEMBERSHIP { 1 } else { 0 })
        };
    }
    if level != SOL_SOCKET {
        return -ENOPROTOOPT;
    }
    if optval == 0 || optlen < 4 {
        return -EINVAL;
    }
    /* M28：SO_PASSCRED（16）——journald 靠它接收发送者 pid/uid/gid。 */
    if optname == 16 && id_is_unix(sid) {
        let mut b = [0u8; 4];
        if !unsafe { copy_from_user(b.as_mut_ptr(), optval as *const u8, 4) } {
            return -EFAULT;
        }
        let on = i32::from_ne_bytes(b);
        return unsafe { wenkernel_net_unix_set_passcred(sid, if on != 0 { 1 } else { 0 }) };
    }
    0
}

fn sys_getsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    let sid = match socket_id_from_fd(fd) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if level != SOL_SOCKET {
        return -ENOPROTOOPT;
    }
    if optval == 0 || optlen == 0 {
        return -EINVAL;
    }
    if id_is_unix(sid) {
        /* SO_PEERCRED=17：struct ucred { pid, uid, gid }。 */
        if optname == 17 {
            let mut pid = 0u32;
            let mut uid = 0u32;
            let mut gid = 0u32;
            let r = unsafe { wenkernel_net_unix_peercred(sid, &mut pid, &mut uid, &mut gid) };
            if r < 0 {
                return r;
            }
            let mut raw = [0u8; 12];
            raw[0..4].copy_from_slice(&pid.to_ne_bytes());
            raw[4..8].copy_from_slice(&uid.to_ne_bytes());
            raw[8..12].copy_from_slice(&gid.to_ne_bytes());
            let n = 12u32.min(optlen as u32);
            if !unsafe { copy_to_user(optval as *mut u8, raw.as_ptr(), n as usize) } {
                return -EFAULT;
            }
            if !unsafe { copy_to_user(optlen as *mut u8, n.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            return 0;
        }
        /* SO_TYPE=3：SOCK_STREAM=1 / SOCK_DGRAM=2。 */
        if optname == 3 {
            let t = unsafe { wenkernel_net_unix_type(sid) };
            if t < 0 {
                return t;
            }
            let mut b = [0u8; 4];
            b.copy_from_slice(&(t as u32).to_ne_bytes());
            if !unsafe { copy_to_user(optval as *mut u8, b.as_ptr(), 4) } {
                return -EFAULT;
            }
            let four = 4u32;
            if !unsafe { copy_to_user(optlen as *mut u8, four.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            return 0;
        }
        /* M36：SO_ACCEPTCONN=30。systemd 的 sd_is_socket_unix() 靠它判断
         * socket activation 传入的 fd 是不是监听 socket；旧实现落到下面
         * 恒回 0，journald 因此把 stdout socket 当未知 fd 关掉，再自行
         * bind(/run/systemd/journal/stdout) 撞 EADDRINUSE。 */
        if optname == 30 {
            let l = unsafe { wenkernel_net_unix_listening(sid) };
            if l < 0 {
                return l;
            }
            let v = (l as u32).to_ne_bytes();
            if !unsafe { copy_to_user(optval as *mut u8, v.as_ptr(), 4) } {
                return -EFAULT;
            }
            let four = 4u32;
            if !unsafe { copy_to_user(optlen as *mut u8, four.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            return 0;
        }
        /* SO_DOMAIN=39 / SO_PROTOCOL=38：AF_UNIX 的固定值。 */
        if optname == 39 || optname == 38 {
            let v = if optname == 39 { AF_UNIX as u32 } else { 0u32 };
            if !unsafe { copy_to_user(optval as *mut u8, v.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            let four = 4u32;
            if !unsafe { copy_to_user(optlen as *mut u8, four.to_ne_bytes().as_ptr(), 4) } {
                return -EFAULT;
            }
            return 0;
        }
    }
    /* SO_ERROR=4 恒 0；其余选项按 0 回报（原行为）。 */
    let zero = 0u32;
    if !unsafe { copy_to_user(optval as *mut u8, zero.to_ne_bytes().as_ptr(), 4) } {
        return -EFAULT;
    }
    let four = 4u32;
    if !unsafe { copy_to_user(optlen as *mut u8, four.to_ne_bytes().as_ptr(), 4) } {
        return -EFAULT;
    }
    0
}

fn sys_stat(path: u64, buf: u64) -> i64 {
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    let mut a = attr_zero();
    let r = unsafe { wenkernel_vfs_stat(pb.as_ptr(), &mut a) };
    if r != 0 {
        return r as i64;
    }
    if !unsafe { fill_stat(buf, &a) } { return -EFAULT; }
    0
}

/// RLIMIT_NOFILE：不能报 `RLIM_INFINITY`。glibc `getdtablesize()` 把它截成
/// `int`，`(int)0x7fffffffffffffff == -1`，systemd
/// `sd_varlink_server_connections_max()` 的 `assert_se(dts > 0)` 直接 abort
/// （实测 `sd-varlink.c:4023`）。Linux 默认软限 1024、硬限 1048576。
const RLIMIT_NOFILE: u64 = 7;
const NOFILE_SOFT: u64 = 1024;
const NOFILE_HARD: u64 = 1048576;

/// 把 (cur, max) 写到用户态 `struct rlimit`（两个 u64）。
fn write_rlimit(buf: u64, resource: u64) -> i64 {
    if buf == 0 {
        return -EFAULT;
    }
    const RLIM_INFINITY: u64 = (1u64 << 63) - 1;
    let (cur, max) = if resource == RLIMIT_NOFILE {
        (NOFILE_SOFT, NOFILE_HARD)
    } else {
        (RLIM_INFINITY, RLIM_INFINITY)
    };
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&cur.to_ne_bytes());
    bytes[8..16].copy_from_slice(&max.to_ne_bytes());
    if unsafe { copy_to_user(buf as *mut u8, bytes.as_ptr(), bytes.len()) } { 0 } else { -EFAULT }
}

fn sys_getrlimit(resource: u64, buf: u64) -> i64 {
    write_rlimit(buf, resource)
}

/// `gettimeofday(2)`：真实 Unix 时间 = RTC 启动时刻 epoch + 单调时钟，
/// 与 `clock_gettime(CLOCK_REALTIME)`/`time(2)`/文件属性时间戳同一基准。
/// 无 RTC（`wenkernel_rtc_boot_epoch` 为 0）时退化为单调秒（1970 起）。
/// M26：微秒位来自 TSC 标定后的纳秒钟，不再被 10 ms 滴答量化。
fn sys_gettimeofday(tv: u64, tz: u64) -> i64 {
    if unsafe { wenkernel_timer_frequency() } == 0 {
        return -ENOSYS;
    }
    let (sec, nsec) = crate::time::unix_now();
    if tv != 0 {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&sec.to_ne_bytes());
        bytes[8..16].copy_from_slice(&((nsec / 1000) as i64).to_ne_bytes());
        if !unsafe { copy_to_user(tv as *mut u8, bytes.as_ptr(), bytes.len()) } { return -EFAULT; }
    }
    if tz != 0 {
        let bytes = [0u8; 8];
        if !unsafe { copy_to_user(tz as *mut u8, bytes.as_ptr(), bytes.len()) } { return -EFAULT; }
    }
    0
}

/// `prlimit64(2)`：单进程场景——仅支持查询自身限制（pid=0 或自身、new=NULL 语义）。
fn sys_prlimit64(pid: u64, res: u64, newlim: u64, oldlim: u64) -> i64 {
    let self_pid = unsafe { wenkernel_current_pid() } as u64;
    if pid != 0 && pid != self_pid {
        return -ESRCH;
    }
    /* 不真正收紧/放宽限制，避免把程序自身锁死（newlim != 0 时仅报告成功）。 */
    let _ = newlim;
    if oldlim != 0 {
        return write_rlimit(oldlim, res);
    }
    0
}

/// `time(2)`：真实 Unix 时间 = RTC 启动时刻 epoch + 单调秒；
/// 无 RTC（rtc_init 失败）时退化为单调秒近似（旧占位行为）。
fn sys_time(tloc: u64) -> i64 {
    let sec = crate::time::unix_now().0;
    if tloc != 0 {
        let bytes = sec.to_ne_bytes();
        if !unsafe { copy_to_user(tloc as *mut u8, bytes.as_ptr(), bytes.len()) } { return -EFAULT; }
    }
    sec
}

/// `readlink(2)`/`readlinkat(2)` 公共实现：dirfd 支持 `AT_FDCWD` 与目录 fd。
unsafe fn do_readlink(dirfd: u64, path: u64, buf: u64, bufsiz: u64) -> i64 {
    let mut ap = [0u8; AT_PATH_MAX];
    let r = at_resolve(dirfd, path, &mut ap);
    if r != 0 {
        return r;
    }
    let mut tb = [0u8; 256];
    let n = wenkernel_vfs_readlink(ap.as_ptr(), tb.as_mut_ptr(), 256);
    if n <= 0 {
        return n;
    }
    let n = (n as u64).min(bufsiz) as usize;
    if !copy_to_user(buf as *mut u8, tb.as_ptr(), n) {
        return -EFAULT;
    }
    n as i64
}

/// `readlink(2)`（89）：musl 的 readlink() 发这个号。
fn sys_readlink(path: u64, buf: u64, bufsiz: u64) -> i64 {
    unsafe { do_readlink(AT_FDCWD, path, buf, bufsiz) }
}

/// `readlinkat(2)`（267）：glibc 走这个号。
fn sys_readlinkat(dirfd: u64, path: u64, buf: u64, bufsiz: u64) -> i64 {
    unsafe { do_readlink(dirfd, path, buf, bufsiz) }
}

/// `symlink(2)`/`symlinkat(2)`：在 linkpath 处建指向 target 的链接。
/// 注意 Linux 的参数顺序是 (target, dirfd, linkpath)，与 openat 的
/// (dirfd, path) 不同。target 原样存储（允许悬空），linkpath 的父目录
/// 必须已存在；linkpath 的 dirfd 支持 `AT_FDCWD` 与目录 fd。
fn sys_symlinkat(target: u64, dirfd: u64, linkpath: u64) -> i64 {
    let mut tb = [0u8; 256];
    if !unsafe { copy_path(target, &mut tb) } {
        return -EFAULT;
    }
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, linkpath, &mut ap) };
    if r != 0 {
        return r;
    }
    let r = unsafe { wenkernel_vfs_symlink(tb.as_ptr(), ap.as_ptr()) };
    r as i64
}

/// `symlink(2)`（88）。
fn sys_symlink(target: u64, linkpath: u64) -> i64 {
    sys_symlinkat(target, AT_FDCWD, linkpath)
}

/// `mkdir(2)`/`mkdirat(2)` 公共实现。mode 忽略（tmpfs 目录固定 0o755），
/// 父目录必须已存在——不做 mkdir -p 式的逐级创建，与 Linux 一致。
/// 名字已存在时后端返回 -EEXIST。dirfd 支持 `AT_FDCWD` 与目录 fd。
/// mkdir(2)/mkdirat(2) 公共实现。mode 经 umask 掩码后传给 VFS 落盘
///（Linux 语义：mkdir 的 mode 不含类型位，umask 生效）；VFS 侧对已
/// 存在路径返回 -EEXIST，父目录必须已存在——不做 mkdir -p 式逐级创建。
/// dirfd 支持 `AT_FDCWD` 与目录 fd。
unsafe fn do_mkdir(dirfd: u64, path: u64, mode: u64) -> i64 {
    let mut ap = [0u8; AT_PATH_MAX];
    let r = at_resolve(dirfd, path, &mut ap);
    if r != 0 {
        return r;
    }
    /* umask：mkdir/open(O_CREAT) 的 mode 都要按当前进程 umask 掩码
     *（Linux 语义）。umask(2) 已把它作为进程属性维护。 */
    let masked = (mode & 0o777 & !(current_umask() as u64)) as u32;
    wenkernel_vfs_mkdir_mode(ap.as_ptr(), masked) as i64
}

/// `mkdir(2)`（83）。
fn sys_mkdir(path: u64, mode: u64) -> i64 {
    unsafe { do_mkdir(AT_FDCWD, path, mode) }
}

/// `mkdirat(2)`（258）。
fn sys_mkdirat(dirfd: u64, path: u64, mode: u64) -> i64 {
    unsafe { do_mkdir(dirfd, path, mode) }
}

/// `unlink(2)`（87）：删除非目录节点；末段是符号链接时删链接本身（不跟随），
/// 目标是目录时 VFS 返回 -EISDIR。已打开的 fd 不受影响（惰性删除）。
fn sys_unlink(path: u64) -> i64 {
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    let r = unsafe { wenkernel_vfs_unlink(pb.as_ptr()) };
    r as i64
}

/// `unlinkat(2)`（263）：dirfd 支持 `AT_FDCWD` 与目录 fd。带 `AT_REMOVEDIR`
///（0x200）时等价 rmdir（busybox 的 `rm -r` 走这条路），其他标志位返回 -EINVAL。
fn sys_unlinkat(dirfd: u64, path: u64, flags: u64) -> i64 {
    if flags & !AT_REMOVEDIR != 0 {
        return -EINVAL;
    }
    if flags & AT_REMOVEDIR != 0 {
        return sys_rmdir_at(dirfd, path);
    }
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    let r = unsafe { wenkernel_vfs_unlink(ap.as_ptr()) };
    r as i64
}

/// `rmdir(2)`（84）：只删空目录；非空 -ENOTEMPTY，非目录 -ENOTDIR，
/// 挂载点 -EBUSY。
fn sys_rmdir(path: u64) -> i64 {
    sys_rmdir_at(AT_FDCWD, path)
}

/// rmdir 公共实现（rmdir 与 unlinkat(AT_REMOVEDIR) 共用），dirfd 同上。
fn sys_rmdir_at(dirfd: u64, path: u64) -> i64 {
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    let r = unsafe { wenkernel_vfs_rmdir(ap.as_ptr()) };
    r as i64
}

/// rename 系公共实现：两个路径都经 at_resolve（支持 AT_FDCWD、目录 fd 与
/// cwd 相对路径），再交给 VFS。flags 只透传 RENAME_NOREPLACE，其余位拒绝。
fn do_rename(oldfd: u64, oldpath: u64, newfd: u64, newpath: u64, flags: u64) -> i64 {
    if flags & !RENAME_NOREPLACE != 0 {
        return -EINVAL;
    }
    let mut ob = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(oldfd, oldpath, &mut ob) };
    if r != 0 {
        return r;
    }
    let mut nb = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(newfd, newpath, &mut nb) };
    if r != 0 {
        return r;
    }
    let r = unsafe { wenkernel_vfs_rename(ob.as_ptr(), nb.as_ptr(), flags as u32) };
    r as i64
}

/// `rename(2)`（82）：目标已存在时原子替换。
fn sys_rename(oldpath: u64, newpath: u64) -> i64 {
    do_rename(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0)
}

/// `renameat(2)`（264）：参数顺序是 (olddirfd, oldpath, newdirfd, newpath)，
/// 与 openat 一族不同；两个 dirfd 都按 at_resolve 处理。
fn sys_renameat(oldfd: u64, oldpath: u64, newfd: u64, newpath: u64) -> i64 {
    do_rename(oldfd, oldpath, newfd, newpath, 0)
}

/// `renameat2(2)`（316）：flags 只认 RENAME_NOREPLACE（目标存在返 -EEXIST）。
fn sys_renameat2(oldfd: u64, oldpath: u64, newfd: u64, newpath: u64, flags: u64) -> i64 {
    do_rename(oldfd, oldpath, newfd, newpath, flags)
}
/// `link(2)`（86）/`linkat(2)`（265）：给已存在的节点再挂一个硬链接名字。
/// oldpath 默认不跟随末段符号链接（linkat 语义）；`link(2)` 走
/// `AT_SYMLINK_FOLLOW` 的 linkat。目录与 "."/".." 返回 -EPERM，跨文件系统
/// 返回 -EXDEV，同名冲突返回 -EEXIST。oldfd/newfd 支持 `AT_FDCWD` 与目录 fd。
fn sys_linkat(oldfd: u64, oldpath: u64, newfd: u64, newpath: u64, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_FOLLOW) != 0 {
        // AT_EMPTY_PATH（/proc/self/fd 复用 fd 名）未实现。
        return -EINVAL;
    }
    let mut ob = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(oldfd, oldpath, &mut ob) };
    if r != 0 {
        return r;
    }
    let mut nb = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(newfd, newpath, &mut nb) };
    if r != 0 {
        return r;
    }
    let follow = if flags & AT_SYMLINK_FOLLOW != 0 { 1u64 } else { 0 };
    let r = unsafe { wenkernel_vfs_linkat(ob.as_ptr(), nb.as_ptr(), follow) };
    r as i64
}

fn sys_link(oldpath: u64, newpath: u64) -> i64 {
    sys_linkat(AT_FDCWD, oldpath, AT_FDCWD, newpath, AT_SYMLINK_FOLLOW)
}

/// `chdir(2)`（80）：路径先规范化为绝对路径，目标必须是已存在的目录；
/// 失败时 cwd 保持原值。
fn sys_chdir(path: u64) -> i64 {
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    let r = unsafe { wenkernel_vfs_chdir(pb.as_ptr()) };
    r as i64
}

/// `getcwd(2)`（79）：返回长度含结尾 0；缓冲不足由 VFS 报 -ERANGE。
/// 用户请求超过 CWD_BUF_MAX 时截断——cwd 本身不可能比它更长，不会误报。
fn sys_getcwd(buf: u64, size: u64) -> i64 {
    if buf == 0 || size == 0 {
        return -EINVAL;
    }
    let mut tmp = [0u8; CWD_BUF_MAX];
    let n = size.min(CWD_BUF_MAX as u64);
    let r = unsafe { wenkernel_vfs_getcwd(tmp.as_mut_ptr(), n) };
    if r <= 0 {
        return r;
    }
    if !unsafe { copy_to_user(buf as *mut u8, tmp.as_ptr(), r as usize) } {
        return -EFAULT;
    }
    r
}

/// `fchdir(2)`（81）：fd 必须是 vfs_open 打开的目录；失败时 cwd 保持原值。
fn sys_fchdir(fd: u64) -> i64 {
    if fd > i32::MAX as u64 {
        return -EBADF;
    }
    unsafe { wenkernel_vfs_fchdir(fd as u32) as i64 }
}

/// `chroot(2)`（161）：把进程根切到已存在的目录。需要 root（euid 0）；
/// 内核没有完整的 capability 检查，沿用凭证模型。
fn sys_chroot(path: u64) -> i64 {
    if unsafe { wenkernel_task_get_euid() } != 0 {
        return -EPERM;
    }
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    unsafe { wenkernel_vfs_chroot(pb.as_ptr()) as i64 }
}

/// `pivot_root(2)`（155）：new_root 必须是挂载点，put_old 在 new_root 下且
/// 本身不是挂载点；旧根 bind 到 put_old 后进程根切到 new_root。
fn sys_pivot_root(new_root: u64, put_old: u64) -> i64 {
    if unsafe { wenkernel_task_get_euid() } != 0 {
        return -EPERM;
    }
    let mut nb = [0u8; 256];
    let mut ob = [0u8; 256];
    if !unsafe { copy_path(new_root, &mut nb) } || !unsafe { copy_path(put_old, &mut ob) } {
        return -EFAULT;
    }
    unsafe { wenkernel_vfs_pivot_root(nb.as_ptr(), ob.as_ptr()) as i64 }
}

/* ------------------------------------------------------------------ *
 * M10.4：元数据修改面
 *
 * truncate/ftruncate、chmod/fchmod/fchmodat、chown/fchown/lchown/
 * fchownat、utimensat（兼 futimens/utimes）。全部收敛到一条 VFS 通道
 * `wenkernel_vfs_setattr`（按路径）与 `wenkernel_vfs_fsetattr`（按 fd），由
 * `Setattr.valid` 位掩码说明本次改哪些字段；只读后端（procfs/devfs）
 * 的 setattr 回调为 NULL，VFS 统一报 -EROFS。
 * ------------------------------------------------------------------ */

use crate::fsabi::{Setattr, ATTR_ATIME, ATTR_GID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE, ATTR_UID};

/// `utimensat(2)` 的哨兵值（与 Linux 一致），tv_sec 或 tv_nsec 任一命中即可。
const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;
/// chown 家族里 `(uid_t)-1` / `(gid_t)-1` 表示这一项不改。
const ID_NO_CHANGE: u32 = 0xFFFF_FFFF;

fn setattr_zero() -> Setattr {
    Setattr {
        valid: 0,
        mode: 0,
        uid: 0,
        gid: 0,
        size: 0,
        atime_sec: 0,
        atime_nsec: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
        rdev: 0,
    }
}

/// `truncate(2)`（76）。负长度 Linux 报 -EINVAL；目录由 VFS 报 -EISDIR；
/// 超过后端上限（tmpfs 单文件 8 MiB 减 64 KiB，见 `FILE_SIZE_MAX`）报 -EFBIG。
/// 末段符号链接跟随。
fn sys_truncate(path: u64, length: i64) -> i64 {
    if length < 0 {
        return -EINVAL;
    }
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    let mut req = setattr_zero();
    req.valid = ATTR_SIZE;
    req.size = length as u64;
    unsafe { wenkernel_vfs_setattr(pb.as_ptr(), &req, 1) as i64 }
}

/// `ftruncate(2)`（77）。目录 fd 由 VFS 报 -EINVAL（Linux 同）；非文件 fd
/// （socket/pipe/console）带 SIZE 位同样 -EINVAL。
fn sys_ftruncate(fd: u64, length: i64) -> i64 {
    if length < 0 {
        return -EINVAL;
    }
    let mut req = setattr_zero();
    req.valid = ATTR_SIZE;
    req.size = length as u64;
    unsafe { wenkernel_vfs_fsetattr(fd as i64, &req) as i64 }
}

/// `fchmodat(2)`（268）：`chmod(2)` 就是 `fchmodat(AT_FDCWD, path, mode, 0)`。
/// 只认 `AT_SYMLINK_NOFOLLOW`（置位时不跟随末段链接，目标若是符号链接，
/// 后端按 Linux 语义报 -EOPNOTSUPP），`AT_EMPTY_PATH` 等其余标志 -EINVAL。
/// mode 取低 12 位（含 setuid/setgid/sticky），高位的 S_IF* 被忽略。
fn sys_fchmodat(dfd: u64, path: u64, mode: u64, flags: u64) -> i64 {
    if flags & !AT_SYMLINK_NOFOLLOW != 0 {
        return -EINVAL;
    }
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    let mut req = setattr_zero();
    req.valid = ATTR_MODE;
    req.mode = (mode & 0o7777) as u32;
    let follow = if flags & AT_SYMLINK_NOFOLLOW != 0 { 0u64 } else { 1 };
    unsafe { wenkernel_vfs_setattr(ap.as_ptr(), &req, follow) as i64 }
}

fn sys_chmod(path: u64, mode: u64) -> i64 {
    sys_fchmodat(AT_FDCWD, path, mode, 0)
}

fn sys_fchmod(fd: u64, mode: u64) -> i64 {
    let mut req = setattr_zero();
    req.valid = ATTR_MODE;
    req.mode = (mode & 0o7777) as u32;
    unsafe { wenkernel_vfs_fsetattr(fd as i64, &req) as i64 }
}

/// chown 家族的参数折叠：uid/gid 各取低 32 位（Linux 的 uid_t/gid_t 宽度），
/// 值为 -1 的项不置位。两项都是 -1 时返回 None —— Linux 此时什么也不做并
/// 返回成功。
fn setattr_ids(owner: u64, group: u64) -> Option<Setattr> {
    let uid = owner as u32;
    let gid = group as u32;
    if uid == ID_NO_CHANGE && gid == ID_NO_CHANGE {
        return None;
    }
    let mut req = setattr_zero();
    if uid != ID_NO_CHANGE {
        req.valid |= ATTR_UID;
        req.uid = uid;
    }
    if gid != ID_NO_CHANGE {
        req.valid |= ATTR_GID;
        req.gid = gid;
    }
    Some(req)
}

/// `fchownat(2)`（260）：chown/lchown 都是它的特例。flags 认
/// `AT_SYMLINK_NOFOLLOW`（lchown 语义）与 `AT_EMPTY_PATH`（systemd 的
/// fd-based chown 用 `fchownat(fd, "", uid, gid, AT_EMPTY_PATH)`）。
fn sys_fchownat(dfd: u64, path: u64, owner: u64, group: u64, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    let req = match setattr_ids(owner, group) {
        Some(r) => r,
        None => return 0,
    };
    if flags & AT_EMPTY_PATH != 0 {
        if path == 0 {
            return -EFAULT;
        }
        let mut first = [0u8; 1];
        if !unsafe { copy_from_user(first.as_mut_ptr(), path as *const u8, 1) } {
            return -EFAULT;
        }
        if first[0] == 0 {
            return unsafe { wenkernel_vfs_fsetattr(dfd as i64, &req) as i64 };
        }
    }
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    let follow = if flags & AT_SYMLINK_NOFOLLOW != 0 { 0u64 } else { 1 };
    unsafe { wenkernel_vfs_setattr(ap.as_ptr(), &req, follow) as i64 }
}

fn sys_chown(path: u64, owner: u64, group: u64) -> i64 {
    sys_fchownat(AT_FDCWD, path, owner, group, 0)
}

fn sys_lchown(path: u64, owner: u64, group: u64) -> i64 {
    sys_fchownat(AT_FDCWD, path, owner, group, AT_SYMLINK_NOFOLLOW)
}

fn sys_fchown(fd: u64, owner: u64, group: u64) -> i64 {
    let req = match setattr_ids(owner, group) {
        Some(r) => r,
        None => return 0,
    };
    unsafe { wenkernel_vfs_fsetattr(fd as i64, &req) as i64 }
}

/// `utimensat(2)`（280）。一个号承接三种形态：
/// - `utimes(path, tv)` / `utimensat(dirfd, path, times, flags)`：常规路径形态；
/// - `futimens(fd, times)`：musl 发 `pathname = NULL`，此时 dirfd 就是文件 fd；
/// - `times = NULL`：两个时间戳都刷成当前时间（等价 `touch`）。
///
/// 哨兵判定与 Linux 一致：先看 tv_nsec 是否为 `UTIME_NOW`/`UTIME_OMIT`，
/// 命中则忽略 tv_sec；否则要求 tv_nsec 落在 `[0, 1e9)`，越界 -EINVAL。
/// `UTIME_OMIT` 表示该字段保持原值（不置 valid 位）。flags 只认
/// `AT_SYMLINK_NOFOLLOW`，其余（含 `AT_EMPTY_PATH`）返 -EINVAL。
fn sys_utimensat(dfd: u64, path: u64, times: u64, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    let (now_s, now_ns) = crate::time::unix_now();
    let mut req = setattr_zero();
    if times == 0 {
        req.valid = ATTR_ATIME | ATTR_MTIME;
        req.atime_sec = now_s;
        req.atime_nsec = now_ns;
        req.mtime_sec = now_s;
        req.mtime_nsec = now_ns;
    } else {
        /* 2 × struct timespec = 32 字节，字段序 {tv_sec: i64, tv_nsec: i64}。 */
        let mut ts = [0i64; 4];
        if !unsafe { copy_from_user(ts.as_mut_ptr() as *mut u8, times as *const u8, 32) } {
            return -EFAULT;
        }
        let mut omit = [false; 2];
        let mut sec = [0i64; 2];
        let mut nsec = [0u64; 2];
        for i in 0..2 {
            let s = ts[i * 2];
            let ns = ts[i * 2 + 1];
            if ns == UTIME_NOW {
                sec[i] = now_s;
                nsec[i] = now_ns;
            } else if ns == UTIME_OMIT {
                omit[i] = true;
            } else if ns < 0 || ns >= 1_000_000_000 {
                return -EINVAL;
            } else {
                sec[i] = s;
                nsec[i] = ns as u64;
            }
        }
        if !omit[0] {
            req.valid |= ATTR_ATIME;
            req.atime_sec = sec[0];
            req.atime_nsec = nsec[0];
        }
        if !omit[1] {
            req.valid |= ATTR_MTIME;
            req.mtime_sec = sec[1];
            req.mtime_nsec = nsec[1];
        }
        if req.valid == 0 {
            /* 两个都 OMIT：Linux 只碰 ctime，这里直接成功返回。 */
            return 0;
        }
    }
    if path == 0 {
        if dfd > i32::MAX as u64 {
            return -EBADF;
        }
        return unsafe { wenkernel_vfs_fsetattr(dfd as i64, &req) as i64 };
    }
    /* systemd 的 touch/futimens 走 utimensat(fd, "", times, AT_EMPTY_PATH)：
     * AT_EMPTY_PATH 且用户路径首字节为 NUL 时直接作用于 dirfd。 */
    if flags & AT_EMPTY_PATH != 0 {
        let mut first = 0u8;
        if !unsafe { copy_from_user(&mut first, path as *const u8, 1) } {
            return -EFAULT;
        }
        if first == 0 {
            if dfd > i32::MAX as u64 {
                return -EBADF;
            }
            return unsafe { wenkernel_vfs_fsetattr(dfd as i64, &req) as i64 };
        }
    }
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    let follow = if flags & AT_SYMLINK_NOFOLLOW != 0 { 0u64 } else { 1 };
    unsafe { wenkernel_vfs_setattr(ap.as_ptr(), &req, follow) as i64 }
}

/// M10.3：`*at` 系的 dirfd 处理。绝对路径原样使用；`AT_FDCWD` 直接放行
///（相对路径由 vfs_normalize 按 cwd 展开）；目录 fd 用打开时记录的规范
/// 绝对路径做前缀。成功时 out 里是 NUL 结尾的完整路径，否则负 errno。
/// 已知限制：fd 路径是打开时的字符串快照，目录此后被改名/删除不会跟随。
const AT_PATH_MAX: usize = 512;
unsafe fn at_resolve(dfd: u64, path: u64, out: &mut [u8; AT_PATH_MAX]) -> i64 {
    let mut pb = [0u8; 256];
    if !copy_path(path, &mut pb) {
        return -EFAULT;
    }
    if pb[0] == b'/' || is_at_fdcwd(dfd) {
        let mut n = 0usize;
        while pb[n] != 0 {
            out[n] = pb[n];
            n += 1;
        }
        out[n] = 0;
        return 0;
    }
    if dfd > i32::MAX as u64 {
        return -EBADF;
    }
    let mut db = [0u8; 256];
    let r = wenkernel_vfs_fd_path(dfd as u32, db.as_mut_ptr(), db.len() as u64);
    if r < 0 {
        return r;
    }
    /* dir 路径（<=255 字节）+ '/' + 相对路径（<=255）+ NUL <= 512 必放得下。 */
    let dl = (r - 1) as usize;
    let mut ol = 0usize;
    for i in 0..dl {
        out[ol] = db[i];
        ol += 1;
    }
    if ol == 0 || out[ol - 1] != b'/' {
        out[ol] = b'/';
        ol += 1;
    }
    let mut i = 0usize;
    while pb[i] != 0 {
        out[ol] = pb[i];
        ol += 1;
        i += 1;
    }
    out[ol] = 0;
    0
}


fn sys_getrandom(buf: u64, buflen: u64, flags: u64) -> i64 {
    const GRND_NONBLOCK: u64 = 0x1;
    const GRND_RANDOM: u64 = 0x2;
    const GRND_INSECURE: u64 = 0x4;
    const GRND_MAX_BYTES: u64 = 32 * 1024 * 1024;
    const ENODATA: i64 = 61;
    if flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) != 0 {
        return -EINVAL;
    }
    if (flags & GRND_RANDOM) != 0 && (flags & GRND_INSECURE) != 0 {
        return -EINVAL;
    }
    if buflen == 0 {
        return 0;
    }
    if buf == 0 {
        return -EFAULT;
    }
    let insecure = (flags & GRND_INSECURE) != 0;
    if !insecure && !crate::rand::try_seed_secure() {
        return if (flags & GRND_NONBLOCK) != 0 { -EAGAIN } else { -ENODATA };
    }
    let total = if buflen > GRND_MAX_BYTES { GRND_MAX_BYTES } else { buflen } as usize;
    let mut tmp = [0u8; 256];
    let mut done = 0usize;
    while done < total {
        let n = (total - done).min(tmp.len());
        let ok = if insecure {
            crate::rand::fill(&mut tmp[..n]);
            true
        } else {
            crate::rand::fill_secure(&mut tmp[..n])
        };
        if !ok {
            for b in tmp.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0) };
            }
            return if done > 0 { done as i64 } else { -ENODATA };
        }
        let dst = match buf.checked_add(done as u64) {
            Some(v) => v,
            None => {
                for b in tmp.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0) };
                }
                return if done > 0 { done as i64 } else { -EFAULT };
            }
        };
        if !unsafe { copy_to_user(dst as *mut u8, tmp.as_ptr(), n) } {
            for b in tmp.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0) };
            }
            return if done > 0 { done as i64 } else { -EFAULT };
        }
        done += n;
    }
    for b in tmp.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    done as i64
}

fn sys_clock_gettime(clk: u64, out: u64) -> i64 {
    if out == 0 {
        return -EFAULT;
    }
    /* 支持 Linux 的 0..7：REALTIME/MONOTONIC/PROCESS_CPUTIME/THREAD_CPUTIME/
     * MONOTONIC_RAW/REALTIME_COARSE/MONOTONIC_COARSE/BOOTTIME。粗粒度时钟
     * 按细粒度返回（合法：coarse 只要求不比细粒度更精确的反向保证）。 */
    if clk > 7 {
        return -EINVAL;
    }
    if unsafe { wenkernel_timer_frequency() } == 0 {
        return -ENOSYS;
    }
    /* CLOCK_REALTIME(0)/REALTIME_COARSE(5) 与墙钟一致：加 RTC 启动时刻 epoch；
     * CLOCK_MONOTONIC(1)/MONOTONIC_RAW(4)/BOOTTIME(7) 与 CPU 时间时钟(2/3)
     * 保持单调基准。M26：纳秒位来自 TSC，不再恒为 0。 */
    let (sec, nsec) = if clk == 0 || clk == 5 {
        crate::time::unix_now()
    } else {
        let ns = crate::time::monotonic_ns();
        ((ns / 1_000_000_000u128) as i64, (ns % 1_000_000_000u128) as u64)
    };
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&sec.to_ne_bytes());
    bytes[8..16].copy_from_slice(&(nsec as i64).to_ne_bytes());
    if unsafe { copy_to_user(out as *mut u8, bytes.as_ptr(), bytes.len()) } { 0 } else { -EFAULT }
}

/// `setsid(2)`（112）。M10.33 起为真实会话：调用者已是进程组组长
/// （含 PID 1、init 直启的程序）→ -EPERM（Linux 同，busybox init 容忍该
/// 失败）；否则 pgid = sid = pid 自成新会话，返回新会话 id（Linux 返回值
/// 即 sid 而非 0）。getty 由 init fork 而来（pgid = 1）故 setsid 成功。
/// 偏差：不自动获取控制终端（需显式 TIOCSCTTY）。
fn sys_setsid() -> i64 {
    unsafe { wenkernel_task_setsid() }
}

/// `getpgid(2)`（121）。M10.33 起查真实进程组：pid 为 0 取自身，否则按
/// 线程组 id 查找；无任务 → -ESRCH。跨任务查找由 C 桥完成任务池扫描。
fn sys_getpgid(pid: u64) -> i64 {
    unsafe { wenkernel_task_get_pgid_of(pid as i64) }
}

/// `setpgid(2)`（109）。M10.33 起为真实进程组切换（Linux 策略子集，见
/// `kernel/sched/task.cpp::wenkernel_task_set_pgid`）：只能改自身或直接子进程、
/// 不得跨会话、会话 leader 拒绝（-EPERM）；pgid == 0 或 == 目标 pid 时
/// 自成新组，否则目标组必须已存在于同会话。ash setjobctl 尾部的
/// `setpgid(0, getpgrp())` 在 shell 为会话 leader 时返回 -EPERM，与 Linux
/// 实机一致。C 侧返回 Linux errno 负值，直接透传。
fn sys_setpgid(pid: u64, pgid: u64) -> i64 {
    unsafe { wenkernel_task_set_pgid(pid as i64, pgid as i64) }
}

/// uptime 换算成 (秒, 微秒)，供 getrusage/sysinfo 复用。
fn uptime_sec_usec() -> (u64, u64) {
    let ticks = unsafe { wenkernel_uptime_ticks() } as u128;
    let freq = unsafe { wenkernel_timer_frequency() } as u128;
    if freq == 0 {
        return (0, 0);
    }
    let ns = (ticks * 1_000_000_000u128) / freq;
    ((ns / 1_000_000_000) as u64, ((ns % 1_000_000_000) / 1_000) as u64)
}

/// `fsync(2)`（74）/`fdatasync(2)`（75）：把该 fd 的脏页回写到底层文件系统。
/// M16.1 起走页缓存的卷（ext2/ext4）会真正落盘；未接缓存的卷（tmpfs/devfs/
/// procfs）数据本就只在 RAM，`wenkernel_vfs_fsync` 返回 0 即语义成立。
/// 注意：fdatasync 与 fsync 在本实现等价（都刷整 inode 的脏页）。
fn sys_fsync(fd: u64) -> i64 {
    unsafe { wenkernel_vfs_fsync(fd as i64) as i64 }
}

/// `sync(2)`（162）：全系统脏页落盘（页缓存 flush_all）。
fn sys_sync() -> i64 {
    unsafe { wenkernel_vfs_sync_all() as i64 }
}

/// `getrusage(2)`（98）。struct rusage = 2×timeval(32B) + 14×long(112B) = 144B。
/// SELF/THREAD 的 utime 取当前任务累计运行滴答（cpu_ticks，换算成 timeval），
/// stime 与其余字段为 0；CHILDREN 因无子进程 CPU 累计记账，utime/stime 为 0。
/// RUSAGE_SELF=0、RUSAGE_CHILDREN=-1（int）、RUSAGE_THREAD=1。
fn sys_getrusage(who: i64, buf: u64) -> i64 {
    const RUSAGE_SELF: i64 = 0;
    const RUSAGE_CHILDREN: i64 = -1;
    const RUSAGE_THREAD: i64 = 1;
    if who != RUSAGE_SELF && who != RUSAGE_CHILDREN && who != RUSAGE_THREAD {
        return -EINVAL;
    }
    if buf == 0 {
        return -EFAULT;
    }
    let mut ut_s: u64 = 0;
    let mut ut_us: u64 = 0;
    if who != RUSAGE_CHILDREN {
        let mut ppid = 0i64;
        let mut ticks = 0i64;
        let mut name = [0u8; 16];
        if unsafe {
            wenkernel_proc_task_stat(
                wenkernel_current_pid() as u32,
                &mut ppid as *mut i64,
                &mut ticks as *mut i64,
                name.as_mut_ptr(),
                name.len() as u32,
            )
        } == 0
            && ticks > 0
        {
            let freq = unsafe { wenkernel_timer_frequency() } as u128;
            if freq > 0 {
                let ns = ((ticks as u128) * 1_000_000_000u128) / freq;
                ut_s = (ns / 1_000_000_000) as u64;
                ut_us = ((ns % 1_000_000_000) / 1_000) as u64;
            }
        }
    }
    let mut b = [0u8; 144];
    b[0..8].copy_from_slice(&ut_s.to_ne_bytes());
    b[8..16].copy_from_slice(&ut_us.to_ne_bytes());
    /* stime 在 [16..32] 保持 0。 */
    if unsafe { copy_to_user(buf as *mut u8, b.as_ptr(), b.len()) } { 0 } else { -EFAULT }
}

/// `sysinfo(2)`（99）。x86_64 struct sysinfo 共 112B：
/// uptime(8) loads[3](24) totalram(8) freeram(8) sharedram(8) bufferram(8)
/// totalswap(8) freeswap(8) procs(2) pad(2) totalhigh(8) freehigh(8)
/// mem_unit(4) 尾 pad。填 uptime/totalram/freeram/procs，其余 0。
fn sys_sysinfo(buf: u64) -> i64 {
    if buf == 0 {
        return -EFAULT;
    }
    let (s, _us) = uptime_sec_usec();
    let mut b = [0u8; 112];
    b[0..8].copy_from_slice(&s.to_ne_bytes());
    let total = unsafe { wenkernel_pmm_total_bytes() };
    let free = unsafe { wenkernel_pmm_free_bytes() };
    b[32..40].copy_from_slice(&total.to_ne_bytes());
    b[40..48].copy_from_slice(&free.to_ne_bytes());
    let procs: u16 = {
        let mut n: u16 = 0;
        let mut i: u32 = 0;
        loop {
            let g = unsafe { wenkernel_proc_pid_at(i) };
            if g <= 0 { break; }
            n = n.saturating_add(1);
            i += 1;
            if i > 4096 { break; }
        }
        if n == 0 { 1 } else { n }
    };
    /* x86_64 struct sysinfo 字段偏移：procs 在 80（8 字节对齐前有 pad），
     * mem_unit 在 104（totalhigh 88 / freehigh 96 各 8 字节之后）。
     * 此前误写到 72/92，覆盖了 freeswap/totalhigh，mem_unit 读出来是 0，
     * glibc sysconf(_SC_PHYS_PAGES) 算出 0 页，systemd
     * physical_memory() 的 `assert(sc > 0)` 直接 abort。 */
    b[80..82].copy_from_slice(&procs.to_ne_bytes());
    let mem_unit: u32 = 1;
    b[104..108].copy_from_slice(&mem_unit.to_ne_bytes());
    if unsafe { copy_to_user(buf as *mut u8, b.as_ptr(), b.len()) } { 0 } else { -EFAULT }
}

/// `getresuid(2)`（118）/`getresgid(2)`（120）：Linux 语义是**三个独立输出参数**
/// （real/effective/saved 各一个 `*id_t`，各写 4 字节），不是单个 24 字节结构
/// —— 此前按单指针写 24 字节会踩坏用户内存。任一指针为 NULL 返 -EFAULT。
///
fn sys_getres(pr: u64, pe: u64, ps: u64, is_uid: bool) -> i64 {
    if pr == 0 || pe == 0 || ps == 0 {
        return -EFAULT;
    }
    let (ruid, rgid, euid, egid) = current_ids();
    let (suid, sgid) = current_saved_ids();
    let (real, eff, saved) = if is_uid { (ruid, euid, suid) } else { (rgid, egid, sgid) };
    /* M28：对外返回 USER 命名空间里的 id。 */
    let kind = if is_uid { 0 } else { 1 };
    let real = unsafe { wenkernel_ns_id_to_outside(kind, real) };
    let eff = unsafe { wenkernel_ns_id_to_outside(kind, eff) };
    let saved = unsafe { wenkernel_ns_id_to_outside(kind, saved) };
    for (ptr, val) in [(pr, real), (pe, eff), (ps, saved)] {
        let b = val.to_ne_bytes();
        if !unsafe { copy_to_user(ptr as *mut u8, b.as_ptr(), 4) } {
            return -EFAULT;
        }
    }
    0
}

/// 把 `int` 写回用户态（prctl 的 GET 系列统一是 4 字节）。
fn put_int_user(ptr: u64, v: i64) -> i64 {
    if ptr == 0 {
        return -EFAULT;
    }
    let b = (v as i32).to_ne_bytes();
    if !unsafe { copy_to_user(ptr as *mut u8, b.as_ptr(), 4) } {
        return -EFAULT;
    }
    0
}

/// `prctl(2)`（157）。M15 起 PR_SET_NAME/PR_GET_NAME、PDEATHSIG、DUMPABLE、
/// KEEPCAPS、TIMERSLACK、CHILD_SUBREAPER 都有真实行为（任务字段 + 内核桥）；
/// **未知 option 按 Linux 返回 -EINVAL**（旧实现"接受即成功"，会把调用方的
/// 笔误悄悄吃掉）。需要第三个参数的 PR_SET_SECCOMP/PR_CAP_AMBIENT 由
/// `sys_prctl3` 处理，这里保留 -EINVAL 让 dispatch 转过去。
fn sys_prctl(option: u64, a2: u64) -> i64 {
    const PR_SET_PDEATHSIG: u64 = 1;
    const PR_GET_PDEATHSIG: u64 = 2;
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_SET_DUMPABLE: u64 = 4;
    const PR_GET_KEEPCAPS: u64 = 7;
    const PR_SET_KEEPCAPS: u64 = 8;
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    const PR_SET_TIMERSLACK: u64 = 29;
    const PR_GET_TIMERSLACK: u64 = 30;
    const PR_SET_CHILD_SUBREAPER: u64 = 36;
    const PR_GET_CHILD_SUBREAPER: u64 = 37;
    /* M13：凭证 / no_new_privs / seccomp 相关的 prctl。 */
    const PR_CAPBSET_READ: u64 = 23;
    const PR_CAPBSET_DROP: u64 = 24;
    const PR_GET_SECUREBITS: u64 = 27;
    const PR_SET_SECUREBITS: u64 = 28;
    const PR_SET_SECCOMP: u64 = 22;
    const PR_GET_SECCOMP: u64 = 21;
    const PR_SET_NO_NEW_PRIVS: u64 = 38;
    const PR_GET_NO_NEW_PRIVS: u64 = 39;
    const PR_CAP_AMBIENT: u64 = 47;
    const PR_SET_MM: u64 = 35;
    match option {
        /* PR_SET_NAME：最多 16 字节、以 NUL 结尾（第 16 字节强制截断），
         * 与 Linux 的 PR_SET_NAME 语义一致（task comm 是 16 字节含 NUL）。 */
        PR_SET_NAME => {
            if a2 == 0 {
                return -EFAULT;
            }
            let mut name = [0u8; 16];
            if !unsafe { copy_from_user(name.as_mut_ptr(), a2 as *const u8, 15) } {
                return -EFAULT;
            }
            name[15] = 0;
            unsafe { wenkernel_task_set_name(name.as_ptr()) }
        }
        PR_GET_NAME => {
            if a2 == 0 {
                return -EFAULT;
            }
            let mut name = [0u8; 16];
            let r = unsafe { wenkernel_task_get_name(name.as_mut_ptr(), 16) };
            if r < 0 {
                return r;
            }
            if !unsafe { copy_to_user(a2 as *mut u8, name.as_ptr(), 16) } {
                return -EFAULT;
            }
            0
        }
        /* PDEATHSIG：父进程退出时投递的信号；bridge 的 sig<0 是查询。 */
        PR_SET_PDEATHSIG => unsafe { wenkernel_task_pdeathsig(a2 as i32 as i64) },
        PR_GET_PDEATHSIG => {
            let r = unsafe { wenkernel_task_pdeathsig(-1) };
            if r < 0 {
                return r;
            }
            put_int_user(a2, r)
        }
        PR_GET_DUMPABLE => {
            /* Linux：直接作为返回值，不写用户指针。 */
            let r = unsafe { wenkernel_task_dumpable(-1) };
            if r < 0 {
                return r;
            }
            r
        }
        /* dumpable：0=不可 dump、1=可 dump、2=SUID_DUMP_ROOT。 */
        PR_SET_DUMPABLE => unsafe { wenkernel_task_dumpable(a2 as i32 as i64) },
        PR_GET_KEEPCAPS => {
            /* Linux：直接作为返回值，不写用户指针。 */
            let r = unsafe { wenkernel_task_keepcaps(-1) };
            if r < 0 {
                return r;
            }
            r
        }
        PR_SET_KEEPCAPS => unsafe { wenkernel_task_keepcaps(a2 as i32 as i64) },
        /* timerslack：0 表示"用默认值"，Linux 默认 50 us = 50000 ns。 */
        PR_SET_TIMERSLACK => {
            let v = if a2 == 0 { 50_000 } else { a2 };
            unsafe { wenkernel_task_timerslack(v) }
        }
        PR_GET_TIMERSLACK => unsafe { wenkernel_task_timerslack(0) },
        PR_SET_CHILD_SUBREAPER => unsafe { wenkernel_task_subreaper(a2 as i32 as i64) },
        PR_GET_CHILD_SUBREAPER => {
            let r = unsafe { wenkernel_task_subreaper(-1) };
            if r < 0 {
                return r;
            }
            put_int_user(a2, r)
        }
        PR_SET_NO_NEW_PRIVS => unsafe { wenkernel_sec_set_no_new_privs(a2 as i32) as i64 },
        PR_GET_NO_NEW_PRIVS => unsafe { wenkernel_sec_get_no_new_privs() as i64 },
        PR_CAPBSET_READ => unsafe { wenkernel_sec_capbset(0, a2) as i64 },
        PR_CAPBSET_DROP => unsafe { wenkernel_sec_capbset(1, a2) as i64 },
        /* systemd 探测 PR_SET_MM 的栈起止代号（8/9）：没有对应内核策略，兼容成功。 */
        PR_SET_MM => 0,
        /* PR_SET_THP_DISABLE(65)：无 THP，直接返回成功，避免 systemd 报 EINVAL。 */
        65 => 0,
        PR_GET_SECUREBITS => unsafe { wenkernel_task_securebits(-1) },
        PR_SET_SECUREBITS => unsafe { wenkernel_task_securebits(a2 as i32 as i64) },
        PR_CAP_AMBIENT | PR_SET_SECCOMP => -EINVAL, /* 由 sys_prctl3 处理 */
        PR_GET_SECCOMP => unsafe { wenkernel_sec_seccomp_mode() as i64 },
        /* 未知 option：Linux 返回 -EINVAL，不再吞掉。 */
        _ => -EINVAL,
    }
}

/// `prctl(2)` 的三参数形态。`sys_prctl` 只收两个参数，但
/// PR_SET_SECCOMP（mode, filter）与 PR_CAP_AMBIENT（subcmd, cap）需要第三个，
/// 因此在 dispatch 里按 option 走这里。
fn sys_prctl3(option: u64, a2: u64, a3: u64) -> i64 {
    const PR_SET_SECCOMP: u64 = 22;
    const PR_CAP_AMBIENT: u64 = 47;
    const SECCOMP_MODE_STRICT: u64 = 1;
    const SECCOMP_MODE_FILTER: u64 = 2;
    match option {
        PR_CAP_AMBIENT => unsafe { wenkernel_sec_cap_ambient(a2 as i32, a3) as i64 },
        PR_SET_SECCOMP => match a2 {
            SECCOMP_MODE_STRICT => unsafe { wenkernel_sec_seccomp_strict() as i64 },
            SECCOMP_MODE_FILTER => {
                /* a3 指向 struct sock_fprog；转交 seccomp(2) 的 FILTER 路径。 */
                sys_seccomp(SECCOMP_SET_MODE_FILTER, 0, a3)
            }
            _ => -EINVAL,
        },
        _ => sys_prctl(option, a2),
    }
}

/// `sched_getaffinity(2)`（204）：回填 8 字节 0xFF（CPU 0-63 在线）。
/// 返回值是写入的字节数（Linux 语义）。
fn sys_sched_getaffinity(size: u64, mask: u64) -> i64 {
    if size < 8 {
        return -EINVAL;
    }
    if mask == 0 {
        return -EFAULT;
    }
    let b = [0xFFu8; 8];
    if !unsafe { copy_to_user(mask as *mut u8, b.as_ptr(), b.len()) } {
        return -EFAULT;
    }
    8
}

/// `getcpu(2)`（309）：单核填 (0, 0)。
fn sys_getcpu(cpu: u64, node: u64) -> i64 {
    if cpu != 0 {
        if !unsafe { copy_to_user(cpu as *mut u8, 0u32.to_ne_bytes().as_ptr(), 4) } {
            return -EFAULT;
        }
    }
    if node != 0 {
        if !unsafe { copy_to_user(node as *mut u8, 0u32.to_ne_bytes().as_ptr(), 4) } {
            return -EFAULT;
        }
    }
    0
}

/// `vhangup(2)`（153）。本内核没有「挂断线规程、让后续 open 拿到干净 tty」
/// 的队列，但 agetty/login 会无条件调用它；root 返回 0（空操作）比 -EPERM
/// 更接近 Linux 的可观察行为，非 root 仍按 Linux 返回 -EPERM。
fn sys_vhangup() -> i64 {
    if unsafe { wenkernel_task_get_euid() } != 0 {
        return -EPERM;
    }
    0
}

/// `reboot(2)`（169）。magic1 必须 LINUX_REBOOT_MAGIC1（0xfee1dead）；
/// magic2 的 2A/2B/2C 变体不校验（宽松）。busybox init 启动时以
/// RB_DISABLE_CAD（cmd=0）调用，cad on/off 为空操作返回 0；
/// RESTART 经 8042 脉冲复位（QEMU/真机均生效）；HALT/POWER_OFF 停机
/// 死循环（无 ACPI S5，QEMU 走 -no-reboot 时表现为退出停机）。
fn sys_reboot(magic1: u64, _magic2: u64, cmd: u64, _arg: u64) -> i64 {
    const MAGIC1: u64 = 0xfee1_dead;
    const CMD_CAD_OFF: u64 = 0x0000_0000;
    const CMD_RESTART: u64 = 0x0123_4567;
    const CMD_HALT: u64 = 0xcdef_0122;
    const CMD_POWER_OFF: u64 = 0x4321_fedc;
    const CMD_CAD_ON: u64 = 0x89ab_cdef;
    if magic1 != MAGIC1 {
        return -EINVAL;
    }
    match cmd {
        CMD_CAD_OFF | CMD_CAD_ON => 0,
        CMD_RESTART => unsafe { wenkernel_machine_reset() },
        CMD_HALT => unsafe { wenkernel_machine_halt() },
        CMD_POWER_OFF => unsafe { wenkernel_machine_poweroff() },
        _ => -EINVAL,
    }
}

/// 两条 NUL 结尾的挂载路径是否相同（`copy_path` 与 `*_mount_path` 都只写
/// 定长缓冲，这里按字节比到第一个 NUL；空串不算相同）。
fn same_mount_path(a: &[u8; 256], b: &[u8; 256]) -> bool {
    let mut i = 0;
    while i < 256 {
        if a[i] != b[i] {
            return false;
        }
        if a[i] == 0 {
            return i > 0;
        }
        i += 1;
    }
    false
}

/// `umount2(2)`（166）。flags 认 MNT_FORCE(1) 与 MNT_DETACH(2)：
/// - MNT_FORCE：本内核没有「强制拆掉被占用的挂载」这种能力，按普通卸载处理
///   （Linux 对非 NFS 挂载也是这个行为）；
/// - MNT_DETACH：惰性卸载，直接从命名空间摘掉，仍被打开的 superblock 由 VFS
///   的 gc 在最后一个引用消失后释放（容器与 systemd 关机路径依赖这一条）；
/// - MNT_EXPIRE(4) 不支持，返回 -EINVAL（与 Linux 未实现时一致）；
/// - UMOUNT_NOFOLLOW(8) 接受（路径解析本来就不跟随最后一段符号链接）。
fn sys_umount2(target: u64, flags: u64) -> i64 {
    const MNT_FORCE: u64 = 1;
    const MNT_DETACH: u64 = 2;
    const UMOUNT_NOFOLLOW: u64 = 8;
    if flags & !(MNT_FORCE | MNT_DETACH | UMOUNT_NOFOLLOW) != 0 {
        return -EINVAL;
    }
    let lazy = flags & MNT_DETACH != 0;
    let mut path = [0u8; 256];
    if !unsafe { copy_path(target, &mut path) } {
        return -EFAULT;
    }
    let rc = (if lazy {
        unsafe { wenkernel_vfs_umount_lazy(path.as_ptr()) }
    } else {
        unsafe { wenkernel_vfs_umount(path.as_ptr()) }
    }) as i64;
    if rc < 0 {
        return rc;
    }
    /* 惰性卸载后 superblock 可能仍被打开的文件引用，此时拆后端会把在用的
     * 会话直接拆掉，所以只对普通卸载做后端收尾。 */
    if lazy {
        return 0;
    }
    /* M20：卸载成功后让对应的网络/宿主后端收尾（NFS 补 COMMIT3、CIFS 关会话、
     * 9p clunk fid）。**必须确认被卸载的就是这个后端的挂载点**——这三个后端
     * 各只有一个会话槽，误拆会破坏仍在使用的挂载，cifs 还会释放被 VFS 引用的 sb。
     * VFS 的 umount 没有后端回调钩子，只能在这里用挂载路径做比对。 */
    let mut mp = [0u8; 256];
    if unsafe { wenkernel_ninep_mount_path(mp.as_mut_ptr(), 256) } > 0 && same_mount_path(&mp, &path) {
        unsafe { wenkernel_ninep_release() };
    }
    mp = [0u8; 256];
    if unsafe { wenkernel_nfs_mount_path(mp.as_mut_ptr(), 256) } > 0 && same_mount_path(&mp, &path) {
        unsafe { wenkernel_nfs_release() };
    }
    mp = [0u8; 256];
    if unsafe { wenkernel_cifs_mount_path(mp.as_mut_ptr(), 256) } > 0 && same_mount_path(&mp, &path) {
        unsafe { wenkernel_cifs_release() };
    }
    0
}

/// `swapon(2)`（167）。path 指向已注册块设备（"/dev/vda" 或裸名 "vda"），
/// flags 只接受 0（SWAP_FLAG_PREFER 等不支持，返 -EINVAL）。设备首个 512B
/// 是 WenKernel 自有头部（magic "WENKERN1"），首次启用时就地格式化；启用成功
/// 后拉起 kswapd。设备不存在 -ENODEV、已启用 -EBUSY、IO 失败 -EIO。
fn sys_swapon(path: u64, flags: u64) -> i64 {
    if flags != 0 {
        return -EINVAL;
    }
    if unsafe { wenkernel_swap_active() } != 0 {
        return -EBUSY;
    }
    let mut dev = [0u8; 256];
    if !unsafe { copy_path(path, &mut dev) } {
        return -EFAULT;
    }
    let rc = unsafe { wenkernel_swap_on(dev.as_ptr()) } as i64;
    if rc < 0 { rc } else { 0 }
}

/// `swapoff(2)`（168）。Linux 语义下 path 可以是单设备或 NULL（关闭全部）；
/// 本项目只持一个 swap 设备，path 为 NULL 时同样关闭当前设备，给了名字则
/// 必须与活动设备一致（否则 -EINVAL）。全量换回失败时保留 swap 活动并返
/// -EIO（不允许丢页）。
fn sys_swapoff(path: u64) -> i64 {
    let mut dev = [0u8; 256];
    if path != 0 && !unsafe { copy_path(path, &mut dev) } {
        return -EFAULT;
    }
    let ptr = if path != 0 { dev.as_ptr() } else { core::ptr::null() };
    let rc = unsafe { wenkernel_swap_off(ptr) } as i64;
    if rc < 0 { rc } else { 0 }
}

/// 把 `source`（可带 `/dev/` 前缀）按名匹配已注册块设备槽位；`-1` = 没找到。
/// M14.1 起分区也是普通块设备，所以 `vda1`、`nvme0n1p2` 走同一张表。
fn blk_index_by_name(source: &[u8]) -> i64 {
    let nul = match source.iter().position(|&b| b == 0) {
        Some(n) => n,
        None => return -1,
    };
    let mut name = &source[..nul];
    if name.len() > 5 && &name[..5] == b"/dev/" {
        name = &name[5..];
    }
    let count = unsafe { wenkernel_blk_count() };
    for idx in 0..count {
        let mut bname = [0u8; 24];
        let mut sec: u64 = 0;
        let mut ssz: u32 = 0;
        if unsafe { wenkernel_blk_info(idx, bname.as_mut_ptr(), bname.len() as u32, &mut sec, &mut ssz) }
            == 0
        {
            let blen = bname.iter().position(|&b| b == 0).unwrap_or(bname.len());
            if &bname[..blen] == name {
                return idx as i64;
            }
        }
    }
    -1
}

/// 把 `source` 解析成块设备槽位：先按已注册设备名匹配，不匹配且 source 是
/// 普通文件时自动挂 loop（`mount -o loop` 的内核侧等价物，M14.3）。`-1` = 失败。
fn mount_source_blk(source: u64, src: &[u8]) -> i64 {
    let matched = blk_index_by_name(src);
    if matched >= 0 {
        return matched;
    }
    if source == 0 {
        return -1;
    }
    let mut out: u32 = 0;
    if unsafe { wenkernel_loop_attach(src.as_ptr(), &mut out) } >= 0 {
        crate::klog!("[loop] mounted image file as block device {}", out);
        return out as i64;
    }
    -1
}

/// `mount(2)`（165）。支持 proc/sysfs/tmpfs/ext2-4/vfat/cgroup/fuse 与
/// M20 的只读网络/镜像后端；bind / move / 传播属性（MS_BIND、MS_MOVE、
/// MS_SHARED/SLAVE/PRIVATE/UNBINDABLE）在 `sys_mount_inner` 的分派头部（M30），
/// 各自落到 `wenkernel_vfs_bind_mount` / `_move_mount_path` / `_set_propagation`。
/// MS_REMOUNT 仍接受即成功（内核没有 per-mount 属性表）。
/// 失败时额外打一行内核日志：发行版的 rcS 通常把
/// mount 的 stderr 丢进 /dev/null，用户态只剩 `[FAILED]`，errno 完全丢失
/// （`mount -t tmpfs tmpfs /tmp` 就是这样在串口里只留下一个 FAILED 的）。
fn sys_mount(source: u64, target: u64, fstype: u64, flags: u64, data: u64) -> i64 {
    let rc = sys_mount_inner(source, target, fstype, flags, data);
    if rc < 0 {
        let mut fsb = [0u8; 32];
        let mut tgt = [0u8; 96];
        let fs_ok = fstype != 0 && unsafe { copy_user_cstr_paged(fstype, &mut fsb) };
        let tgt_ok = target != 0 && unsafe { copy_user_cstr_paged(target, &mut tgt) };
        let fs_s = if fs_ok {
            core::str::from_utf8(&fsb[..fsb.iter().position(|&b| b == 0).unwrap_or(0)])
                .unwrap_or("?")
        } else {
            "?"
        };
        let tgt_s = if tgt_ok {
            core::str::from_utf8(&tgt[..tgt.iter().position(|&b| b == 0).unwrap_or(0)])
                .unwrap_or("?")
        } else {
            "?"
        };
        crate::klog!("[vfs] mount -t {} {} failed: rc={}", fs_s, tgt_s, -rc);
    }
    rc
}

fn sys_mount_inner(source: u64, target: u64, fstype: u64, flags: u64, _data: u64) -> i64 {
    const MS_RDONLY: u64 = 1;
    const MS_REMOUNT: u64 = 32;
    const MS_BIND: u64 = 4096;
    const MS_MOVE: u64 = 8192;
    const MS_REC: u64 = 16384;
    const MS_UNBINDABLE: u64 = 1 << 17;
    const MS_PRIVATE: u64 = 1 << 18;
    const MS_SLAVE: u64 = 1 << 19;
    const MS_SHARED: u64 = 1 << 20;

    /* M30：bind / move / 传播属性这三类调用都**不需要 fstype**，systemd 与
     * util-linux 传的就是 NULL（`mount --bind /a /b` 等价于
     * mount("/a", "/b", NULL, MS_BIND, NULL)）。因此它们必须在下面的
     * fstype 拷贝之前分派，否则一律先吃 -EFAULT。 */
    let prop_flags = flags & (MS_SHARED | MS_SLAVE | MS_PRIVATE | MS_UNBINDABLE);
    if prop_flags != 0 {
        /* Linux 要求四个传播属性里恰好选一个；同时给了两个是 EINVAL。 */
        if prop_flags.count_ones() != 1 {
            return -EINVAL;
        }
        let prop: u32 = if prop_flags == MS_SHARED {
            1
        } else if prop_flags == MS_SLAVE {
            2
        } else if prop_flags == MS_UNBINDABLE {
            3
        } else {
            0
        };
        let mut ptgt = [0u8; 256];
        if !unsafe { copy_path(target, &mut ptgt) } {
            return -EFAULT;
        }
        let rec = if flags & MS_REC != 0 { 1 } else { 0 };
        return unsafe { wenkernel_vfs_set_propagation(ptgt.as_ptr(), prop, rec) } as i64;
    }
    if flags & MS_MOVE != 0 {
        if source == 0 {
            return -EFAULT;
        }
        let mut msrc = [0u8; 256];
        if !unsafe { copy_path(source, &mut msrc) } {
            return -EFAULT;
        }
        let mut mdst = [0u8; 256];
        if !unsafe { copy_path(target, &mut mdst) } {
            return -EFAULT;
        }
        return unsafe { wenkernel_vfs_move_mount_path(msrc.as_ptr(), mdst.as_ptr()) } as i64;
    }
    if flags & MS_BIND != 0 {
        /* `mount --bind -o remount,...` 要改的是 per-mount 属性表，内核没有
         * 这张表（见下面的 MS_REMOUNT 桩），接受即成功。 */
        if flags & MS_REMOUNT != 0 {
            return 0;
        }
        if source == 0 {
            return -EFAULT;
        }
        let mut bsrc = [0u8; 256];
        if !unsafe { copy_path(source, &mut bsrc) } {
            return -EFAULT;
        }
        let mut bdst = [0u8; 256];
        if !unsafe { copy_path(target, &mut bdst) } {
            return -EFAULT;
        }
        let rec = if flags & MS_REC != 0 { 1 } else { 0 };
        /* `-o bind,ro` 想把单个 bind 置只读，需要 per-mount 属性表（内核没有，
         * 同上面 MS_REMOUNT 的偏差）；这里按可写拷贝，让脚本继续跑下去。 */
        return unsafe { wenkernel_vfs_bind_mount(bsrc.as_ptr(), bdst.as_ptr(), rec) } as i64;
    }
    /* M22：`mount -o remount,...` 在发行版启动脚本里很常见（init 会把根
     * 从 ro 改成 rw）。内核没有 per-mount 属性表，改不了任何东西；返回
     * 成功而不是 -EINVAL，避免脚本把「不支持」当成致命错误。 */
    if flags & MS_REMOUNT != 0 {
        crate::klog!("[vfs] mount remount ignored (no per-mount attrs)");
        return 0;
    }
    let mut src = [0u8; 256];
    if source != 0 && !unsafe { copy_path(source, &mut src) } {
        return -EFAULT;
    }
    let mut dst = [0u8; 256];
    if !unsafe { copy_path(target, &mut dst) } {
        return -EFAULT;
    }
    /* fstype 按 C 字符串拷，不做定长 64 字节范围校验：Linux 的 mount(2)
     * 用 strndup_user 读到 NUL 为止，而 argv 里的类型串可能贴着栈页末尾，
     * 定长 64 字节会把合法调用判成 -EFAULT（ENODEV 之前的失败点）。 */
    let mut fs = [0u8; 64];
    if fstype == 0 || !unsafe { copy_user_cstr_paged(fstype, &mut fs) } {
        return -EFAULT;
    }
    let fs_name = match fs.iter().position(|&b| b == 0) {
        Some(n) => &fs[..n],
        None => return -EINVAL,
    };
    if fs_name == b"devpts" {
        /* M22：`/dev/pts` 由 devfs 直接提供（动态枚举已分配的 pty），不需要
         * 独立文件系统。`mount -t devpts` 接受即成功，避免发行版的 fstab /
         * openrc 脚本因为挂载失败而中断启动。 */
        return 0;
    }
    if fs_name == b"devtmpfs" {
        /* M36：systemd PID1 的 mount_setup() 用 devtmpfs 填 /dev。devfs 的
         * 节点表是全局的，多次挂载共享同一视图；statfs 的 magic 已是
         * DEVTMPFS_MAGIC，systemd 之后不会再重复挂载。 */
        let sb = unsafe { wenkernel_devfs_make_sb() };
        if sb.is_null() {
            return -12; /* ENOMEM */
        }
        let rc = unsafe { wenkernel_vfs_mount(dst.as_ptr(), sb) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"ramfs" {
        /* M36：ramfs 在容器/单元沙箱里偶有出现；本内核用 tmpfs 等价承接。 */
        let sb = unsafe { wenkernel_tmpfs_make_sb(0o755) };
        if sb.is_null() {
            return -12;
        }
        let rc = unsafe { wenkernel_vfs_mount(dst.as_ptr(), sb) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"tmpfs" || fs_name == b"shm" {
        /* M22：每个挂载点一个独立实例（此前 tmpfs 只有启动时那一个全局
         * 实例，`mount -t tmpfs` 走 -ENODEV 桩，导致 /tmp、/run、/dev/shm
         * 都建不起来）。`-o mode=` 改根目录权限（/tmp 惯例 1777），其余
         * 选项（size=/nr_inodes=/nr_blocks=）忽略——内存统一由 PMM 约束。 */
        let mut mode: u32 = 0o755;
        if _data != 0 {
            let mut opts = [0u8; 256];
            if !unsafe { copy_path(_data, &mut opts) } {
                return -EFAULT;
            }
            let olen = opts.iter().position(|&b| b == 0).unwrap_or(opts.len());
            for part in opts[..olen].split(|&b| b == b',') {
                if let Some(v) = part.strip_prefix(b"mode=") {
                    if v.is_empty() {
                        return -EINVAL;
                    }
                    let mut n: u32 = 0;
                    for &c in v {
                        if !(b'0'..=b'7').contains(&c) {
                            return -EINVAL;
                        }
                        n = n.saturating_mul(8).saturating_add((c - b'0') as u32);
                    }
                    mode = n;
                }
            }
        }
        let sb = unsafe { wenkernel_tmpfs_make_sb(mode) };
        if sb.is_null() {
            return -12; /* ENOMEM */
        }
        let rc = unsafe { wenkernel_vfs_mount(dst.as_ptr(), sb) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"proc" {
        let sb = unsafe { wenkernel_procfs_make_sb() };
        if sb.is_null() {
            return -12; /* ENOMEM */
        }
        let rc = unsafe { wenkernel_vfs_mount(dst.as_ptr(), sb) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"sysfs" {
        let sb = unsafe { wenkernel_sysfs_make_sb() };
        if sb.is_null() {
            return -12; /* ENOMEM */
        }
        let rc = unsafe { wenkernel_vfs_mount(dst.as_ptr(), sb) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"cgroup2" || fs_name == b"cgroup" {
        /* M12：cgroup v2 单一层级 / v1 每控制器独立层级。v1 的控制器名
         * 取自 data 串（`-o cpu,memory` 形态），缺省按 cpu 处理。 */
        let version = if fs_name == b"cgroup2" { 2 } else { 1 };
        let mut ctl = [0u8; 256];
        let ptr = if version == 1 && _data != 0 {
            if !unsafe { copy_path(_data, &mut ctl) } {
                return -EFAULT;
            }
            ctl.as_ptr()
        } else {
            core::ptr::null()
        };
        let sb = unsafe { wenkernel_cgroup_make_sb(version, ptr) };
        if sb.is_null() {
            return -ENODEV;
        }
        let rc = unsafe { wenkernel_vfs_mount(dst.as_ptr(), sb) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"fuse" || fs_name == b"fuse3" || fs_name.starts_with(b"fuse.") {
        /* M11.13：mount -t fuse fd=N,rootmode=40000,user_id=...,group_id=...
         * 数据串由 libfuse 的 mount helper 生成；本内核只认 fd 与 rootmode。 */
        if _data == 0 {
            return -EINVAL;
        }
        let mut opts = [0u8; 256];
        if !unsafe { copy_path(_data, &mut opts) } {
            return -EFAULT;
        }
        let opt_len = opts.iter().position(|&b| b == 0).unwrap_or(opts.len());
        let mut fd: i32 = -1;
        let mut rootmode: u32 = 0o040755;
        for part in opts[..opt_len].split(|&b| b == b',') {
            if let Some(v) = part.strip_prefix(b"fd=") {
                let mut n: i64 = 0;
                for &c in v {
                    if !c.is_ascii_digit() {
                        n = -1;
                        break;
                    }
                    n = n.saturating_mul(10).saturating_add((c - b'0') as i64);
                }
                if n < 0 || n > i32::MAX as i64 {
                    return -EINVAL;
                }
                fd = n as i32;
            } else if let Some(v) = part.strip_prefix(b"rootmode=") {
                let mut n: u32 = 0;
                if v.is_empty() {
                    return -EINVAL;
                }
                for &c in v {
                    if !(b'0'..=b'7').contains(&c) {
                        return -EINVAL;
                    }
                    n = n.saturating_mul(8).saturating_add((c - b'0') as u32);
                }
                rootmode = n;
            }
        }
        if fd < 0 {
            return -EINVAL;
        }
        let rc = unsafe { wenkernel_fuse_mount_dev_fd(fd, dst.as_ptr(), rootmode) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"ext2" || fs_name == b"ext3" || fs_name == b"ext4" {
        if source == 0 {
            return -EINVAL;
        }
        let matched = mount_source_blk(source, &src[..]);
        if matched < 0 {
            return -ENODEV;
        }
        /* M11.14：不带 MS_RDONLY 时按可写挂载（带日志的卷先重放日志）。
         * 可写挂载被日志拒绝（-EROFS）时退回只读挂载——旧行为是「永远只
         * 读」，直接失败会让 `mount -t ext4 /dev/vdb /mnt` 这类既有脚本
         * 从能用变成不能挂。 */
        let want_rw = flags & MS_RDONLY == 0;
        let mut rc =
            unsafe { wenkernel_ext2_mount_at_rw(matched as u32, dst.as_ptr(), want_rw as u32) } as i64;
        if rc == -EROFS && want_rw {
            crate::klog!("[ext2] rw mount refused; falling back to read-only");
            rc = unsafe { wenkernel_ext2_mount_at_rw(matched as u32, dst.as_ptr(), 0) } as i64;
        }
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"vfat" || fs_name == b"fat" || fs_name == b"msdos" || fs_name == b"umsdos" {
        /* M14.2：FAT12/16/32 卷（UEFI ESP、SD 卡、U 盘）。后端不区分 12/16/32，
         * 也不区分 `fat`/`msdos` 别名；可写挂载受卷本身与 `rw` 开关约束。 */
        if source == 0 {
            return -EINVAL;
        }
        let matched = mount_source_blk(source, &src[..]);
        if matched < 0 {
            return -ENODEV;
        }
        let want_rw = flags & MS_RDONLY == 0;
        let rc = unsafe { wenkernel_fat_mount_at(matched as u32, dst.as_ptr(), want_rw as u32) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"squashfs" || fs_name == b"erofs" || fs_name == b"xfs" || fs_name == b"btrfs"
        || fs_name == b"f2fs"
    {
        /* M20.1/M20.3：只读块设备后端（契约见 docs/storage_backends.md）。一律只读，
         * 所以 MS_RDONLY 与否都走同一条路；`source` 必须是已注册块设备名。 */
        if source == 0 {
            return -EINVAL;
        }
        let matched = mount_source_blk(source, &src[..]);
        if matched < 0 {
            return -ENODEV;
        }
        let blk = matched as u32;
        let path = dst.as_ptr();
        let rc = if fs_name == b"squashfs" {
            unsafe { wenkernel_squashfs_mount_at(blk, path) }
        } else if fs_name == b"erofs" {
            unsafe { wenkernel_erofs_mount_at(blk, path) }
        } else if fs_name == b"xfs" {
            unsafe { wenkernel_xfs_mount_at(blk, path) }
        } else if fs_name == b"btrfs" {
            unsafe { wenkernel_btrfs_mount_at(blk, path) }
        } else {
            unsafe { wenkernel_f2fs_mount_at(blk, path) }
        } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"overlay" {
        /* M20.1：overlayfs。data 串形如
         * `lowerdir=/l,upperdir=/u,workdir=/w`（任一可为绝对路径；workdir 可省）。 */
        if _data == 0 {
            return -EINVAL;
        }
        /* copy_path 的目标必须是 256 字节缓冲（签名写死 `&mut [u8; 256]`）。 */
        let mut opts = [0u8; 256];
        if !unsafe { copy_path(_data, &mut opts) } {
            return -EFAULT;
        }
        let opt_len = opts.iter().position(|&b| b == 0).unwrap_or(opts.len());
        let mut lower = [0u8; 256];
        let mut upper = [0u8; 256];
        let mut work = [0u8; 256];
        let (mut hl, mut hu, mut hw) = (false, false, false);
        for part in opts[..opt_len].split(|&b| b == b',') {
            /* 三个前缀各自独立判断：`if let` 的绑定只在对应分支内可见，
             * 所以不能先算出统一的 slot/v 再落地。未识别的段（如 `ro`）忽略。 */
            if let Some(v) = part.strip_prefix(b"lowerdir=") {
                if v.is_empty() || v.len() >= 256 {
                    return -EINVAL;
                }
                lower[..v.len()].copy_from_slice(v);
                hl = true;
            } else if let Some(v) = part.strip_prefix(b"upperdir=") {
                if v.is_empty() || v.len() >= 256 {
                    return -EINVAL;
                }
                upper[..v.len()].copy_from_slice(v);
                hu = true;
            } else if let Some(v) = part.strip_prefix(b"workdir=") {
                if v.is_empty() || v.len() >= 256 {
                    return -EINVAL;
                }
                work[..v.len()].copy_from_slice(v);
                hw = true;
            }
        }
        if !hl || !hu {
            return -EINVAL;
        }
        let wptr = if hw {
            work.as_ptr()
        } else {
            core::ptr::null()
        };
        let rc =
            unsafe { wenkernel_overlay_mount(lower.as_ptr(), upper.as_ptr(), wptr, dst.as_ptr()) } as i64;
        if rc < 0 {
            return rc;
        }
        return 0;
    }
    if fs_name == b"9p" {
        /* M20.2：9P2000.L over virtio-9p。data 里认 `tag=<name>`；**没写 tag=
         * 就传 NULL**，让 ninep.rs 用设备 config 里的 mount tag（宿主 QEMU 的
         * `mount_tag=` 任意取名都能挂）。其他选项（trans=/version=/aname= 等）
         * 忽略——当前只支持 virtio 传输、只支持 9P2000.L。 */
        let mut tag = [0u8; 64];
        let mut have_tag = false;
        if _data != 0 {
            let mut opts = [0u8; 256];
            if !unsafe { copy_path(_data, &mut opts) } {
                return -EFAULT;
            }
            let opt_len = opts.iter().position(|&b| b == 0).unwrap_or(opts.len());
            for part in opts[..opt_len].split(|&b| b == b',') {
                if let Some(v) = part.strip_prefix(b"tag=") {
                    if v.is_empty() || v.len() >= tag.len() {
                        return -EINVAL;
                    }
                    tag = [0u8; 64];
                    tag[..v.len()].copy_from_slice(v);
                    have_tag = true;
                }
            }
        }
        let tag_ptr = if have_tag {
            tag.as_ptr()
        } else {
            core::ptr::null()
        };
        return unsafe { wenkernel_ninep_mount_at(tag_ptr, dst.as_ptr()) } as i64;
    }
    if fs_name == b"nfs" || fs_name == b"nfs3" {
        /* M20.7：NFSv3 客户端。选项 `addr=<server>`、`export=<path>`，缺省
         * 127.0.0.1 与 "/"；server 只接受点分十进制（不做 DNS 解析）。
         * source 形如 "host:/export" 时也能取出地址（见下）。
         * 其余选项（vers=/proto=/soft/...）忽略——同 9p 分支的态度。 */
        let mut srv_buf = [0u8; 32];
        let mut exp_buf = [0u8; 256];
        let mut have_srv = false;
        let mut have_exp = false;
        if _data != 0 {
            let mut opts = [0u8; 256];
            if !unsafe { copy_path(_data, &mut opts) } {
                return -EFAULT;
            }
            let opt_len = opts.iter().position(|&b| b == 0).unwrap_or(opts.len());
            for part in opts[..opt_len].split(|&b| b == b',') {
                if let Some(v) = part.strip_prefix(b"addr=") {
                    if v.is_empty() || v.len() >= srv_buf.len() {
                        return -EINVAL;
                    }
                    srv_buf = [0u8; 32];
                    srv_buf[..v.len()].copy_from_slice(v);
                    have_srv = true;
                } else if let Some(v) = part.strip_prefix(b"export=") {
                    if v.is_empty() || v.len() >= exp_buf.len() {
                        return -EINVAL;
                    }
                    exp_buf = [0u8; 256];
                    exp_buf[..v.len()].copy_from_slice(v);
                    have_exp = true;
                }
            }
        }
        if !have_srv {
            /* `mount -t nfs 10.0.2.2:/export /mnt` 的形态。 */
            let src_len = src.iter().position(|&b| b == 0).unwrap_or(0);
            if let Some(colon) = src[..src_len].iter().position(|&b| b == b':') {
                if colon == 0 || colon >= srv_buf.len() {
                    return -EINVAL;
                }
                srv_buf[..colon].copy_from_slice(&src[..colon]);
                have_srv = true;
                if !have_exp && src_len > colon + 1 {
                    let rest = &src[colon + 1..src_len];
                    if rest.len() >= exp_buf.len() {
                        return -EINVAL;
                    }
                    exp_buf[..rest.len()].copy_from_slice(rest);
                    have_exp = true;
                }
            }
        }
        let srv = if have_srv { srv_buf.as_ptr() } else { core::ptr::null() };
        let exp = if have_exp { exp_buf.as_ptr() } else { core::ptr::null() };
        return unsafe { wenkernel_nfs_mount_at(srv, exp, dst.as_ptr()) } as i64;
    }
    if fs_name == b"cifs" || fs_name == b"smb" || fs_name == b"smb2" || fs_name == b"smb3" {
        /* M20.7：SMB2 客户端。选项 `addr=`/`username=`/`password=`/`share=`；
         * 缺省 127.0.0.1 / guest / 空口令。不支持主机名（无 DNS），只认 IPv4
         * 字面量。source 支持 `//server/share` 形态。 */
        let mut host_buf = [0u8; 64];
        let mut user_buf = [0u8; 64];
        let mut pass_buf = [0u8; 128];
        let mut share_buf = [0u8; 256];
        let mut have_host = false;
        let mut have_user = false;
        let mut have_pass = false;
        let mut have_share = false;
        if _data != 0 {
            let mut opts = [0u8; 256];
            if !unsafe { copy_path(_data, &mut opts) } {
                return -EFAULT;
            }
            let opt_len = opts.iter().position(|&b| b == 0).unwrap_or(opts.len());
            for part in opts[..opt_len].split(|&b| b == b',') {
                if let Some(v) = part.strip_prefix(b"addr=") {
                    if v.is_empty() || v.len() >= host_buf.len() {
                        return -EINVAL;
                    }
                    host_buf = [0u8; 64];
                    host_buf[..v.len()].copy_from_slice(v);
                    have_host = true;
                } else if let Some(v) = part.strip_prefix(b"username=") {
                    if v.len() >= user_buf.len() {
                        return -EINVAL;
                    }
                    user_buf = [0u8; 64];
                    user_buf[..v.len()].copy_from_slice(v);
                    have_user = true;
                } else if let Some(v) = part.strip_prefix(b"password=") {
                    if v.len() >= pass_buf.len() {
                        return -EINVAL;
                    }
                    pass_buf = [0u8; 128];
                    pass_buf[..v.len()].copy_from_slice(v);
                    have_pass = true;
                } else if let Some(v) = part.strip_prefix(b"share=") {
                    if v.is_empty() || v.len() >= share_buf.len() {
                        return -EINVAL;
                    }
                    share_buf = [0u8; 256];
                    share_buf[..v.len()].copy_from_slice(v);
                    have_share = true;
                }
            }
        }
        /* `mount -t cifs //10.0.2.2/pub /mnt -o ...` 的形态。 */
        if !have_host || !have_share {
            let src_len = src.iter().position(|&b| b == 0).unwrap_or(0);
            if src_len > 2 && &src[..2] == b"//" {
                if let Some(slash) = src[2..src_len].iter().position(|&b| b == b'/') {
                    let host = &src[2..2 + slash];
                    let share = &src[3 + slash..src_len];
                    if !have_host && !host.is_empty() && host.len() < host_buf.len() {
                        host_buf = [0u8; 64];
                        host_buf[..host.len()].copy_from_slice(host);
                        have_host = true;
                    }
                    if !have_share && !share.is_empty() && share.len() < share_buf.len() {
                        share_buf = [0u8; 256];
                        share_buf[..share.len()].copy_from_slice(share);
                        have_share = true;
                    }
                }
            }
        }
        if !have_share {
            return -EINVAL;
        }
        let host = if have_host { host_buf.as_ptr() } else { core::ptr::null() };
        let user = if have_user { user_buf.as_ptr() } else { core::ptr::null() };
        let pass = if have_pass { pass_buf.as_ptr() } else { core::ptr::null() };
        return unsafe {
            wenkernel_cifs_mount_at(host, share_buf.as_ptr(), user, pass, dst.as_ptr())
        } as i64;
    }
    if fs_name == b"rbd" {
        /* M20.8：Ceph RBD。选项 `mon=A.B.C.D[:port]`、`pool=<pool>`、
         * `image=<image>`、`fstype=<内层文件系统>`（缺省 ext4）。
         * 先 attach 出一台块设备（/dev/rbd0），再把该设备上的文件系统
         * 挂到目标路径——省掉用户在 guest 里手工 `rbd map` 的步骤。 */
        let mut mon_buf = [0u8; 128];
        mon_buf[..9].copy_from_slice(b"127.0.0.1"); /* 缺省本机 mon（:3300） */
        let mut pool_buf = [0u8; 128];
        pool_buf[..3].copy_from_slice(b"rbd"); /* Ceph 缺省池名 */
        let mut image_buf = [0u8; 256];
        let mut inner_buf = [0u8; 32];
        inner_buf[..4].copy_from_slice(b"ext4");
        let mut have_image = false;
        if _data != 0 {
            let mut opts = [0u8; 256];
            if !unsafe { copy_path(_data, &mut opts) } {
                return -EFAULT;
            }
            let opt_len = opts.iter().position(|&b| b == 0).unwrap_or(opts.len());
            for part in opts[..opt_len].split(|&b| b == b',') {
                if let Some(v) = part.strip_prefix(b"mon=") {
                    if v.is_empty() || v.len() >= mon_buf.len() {
                        return -EINVAL;
                    }
                    mon_buf = [0u8; 128];
                    mon_buf[..v.len()].copy_from_slice(v);
                } else if let Some(v) = part.strip_prefix(b"pool=") {
                    if v.is_empty() || v.len() >= pool_buf.len() {
                        return -EINVAL;
                    }
                    pool_buf = [0u8; 128];
                    pool_buf[..v.len()].copy_from_slice(v);
                } else if let Some(v) = part.strip_prefix(b"image=") {
                    if v.is_empty() || v.len() >= image_buf.len() {
                        return -EINVAL;
                    }
                    image_buf = [0u8; 256];
                    image_buf[..v.len()].copy_from_slice(v);
                    have_image = true;
                } else if let Some(v) = part.strip_prefix(b"fstype=") {
                    if v.is_empty() || v.len() >= inner_buf.len() {
                        return -EINVAL;
                    }
                    inner_buf = [0u8; 32];
                    inner_buf[..v.len()].copy_from_slice(v);
                }
            }
        }
        if !have_image {
            return -EINVAL;
        }
        let mut err: i32 = 0;
        let slot = unsafe {
            wenkernel_rbd_attach(mon_buf.as_ptr(), pool_buf.as_ptr(), image_buf.as_ptr(), &mut err)
        };
        if slot < 0 {
            return slot as i64;
        }
        let blk = slot as u32;
        let inner_len = inner_buf.iter().position(|&b| b == 0).unwrap_or(inner_buf.len());
        let inner = &inner_buf[..inner_len];
        /* RBD 是块设备，内层文件系统按可写挂载（1）。 */
        if inner == b"ext4" || inner == b"ext3" || inner == b"ext2" {
            return unsafe { wenkernel_ext2_mount_at_rw(blk, dst.as_ptr(), 1) } as i64;
        }
        if inner == b"vfat" || inner == b"fat" || inner == b"fat32" {
            return unsafe { wenkernel_fat_mount_at(blk, dst.as_ptr(), 1) } as i64;
        }
        /* 内层文件系统不是本内核能挂的：块设备已注册（/dev/rbd0），
         * 用户可以自己再挂一次，这里如实报错。 */
        return -(EINVAL as i64);
    }
    -ENODEV
}

/// `setuid(2)`（105）：Linux 语义 —— 持 CAP_SETUID 时 ruid/euid/suid 全设；
/// 否则 uid 必须是当前 ruid/euid/suid 之一，仅改 euid。
fn sys_setuid(uid: u64) -> i64 {
    if uid > u32::MAX as u64 {
        return -EINVAL;
    }
    let target = uid as u32;
    let (ruid, _, euid, _) = current_ids();
    let suid = unsafe { wenkernel_task_get_suid() };
    if has_effective_cap(7) {
        unsafe {
            wenkernel_task_set_ids_ex(target, u32::MAX, target, u32::MAX, target, u32::MAX);
        }
    } else if target == ruid || target == euid || target == suid {
        unsafe {
            wenkernel_task_set_ids_ex(u32::MAX, u32::MAX, target, u32::MAX, u32::MAX, u32::MAX);
        }
    } else {
        return -EPERM;
    }
    0
}

/// `setgid(2)`（106）：同 setuid 语义（gid/egid/sgid）。
fn sys_setgid(gid: u64) -> i64 {
    if gid > u32::MAX as u64 {
        return -EINVAL;
    }
    let target = gid as u32;
    let (_, rgid, _, egid) = current_ids();
    let sgid = unsafe { wenkernel_task_get_sgid() };
    if has_effective_cap(6) {
        unsafe {
            wenkernel_task_set_ids_ex(u32::MAX, target, u32::MAX, target, u32::MAX, target);
        }
    } else if target == rgid || target == egid || target == sgid {
        unsafe {
            wenkernel_task_set_ids_ex(u32::MAX, u32::MAX, u32::MAX, target, u32::MAX, u32::MAX);
        }
    } else {
        return -EPERM;
    }
    0
}

/// 读取当前任务 credentials；u32::MAX 表示「该字段不变」（供 set_* 只改一半）。
fn current_ids() -> (u32, u32, u32, u32) {
    (
        unsafe { wenkernel_task_get_uid() },
        unsafe { wenkernel_task_get_gid() },
        unsafe { wenkernel_task_get_euid() },
        unsafe { wenkernel_task_get_egid() },
    )
}

fn current_saved_ids() -> (u32, u32) {
    unsafe { (wenkernel_task_get_suid(), wenkernel_task_get_sgid()) }
}

/// `setreuid(2)`（113）/`setregid(2)`（114）/`setresuid(2)`（117）/`setresgid(2)`（119）。
/// Linux 权限语义：持 CAP_SETUID/CAP_SETGID 可任设；否则每个非 KEEP 参数必须属于
/// 当前 {real, effective, saved}；`-1`（0xFFFFFFFF）表示该字段不变，全 `-1` 为
/// 无副作用成功。`setre*` 按 Linux 规则在 real 改变或 euid != old real 时令
/// saved=effective；`setres*` 直接落盘三个字段。
fn sys_setres_ids(a1: u64, a2: u64, a3: u64, is_uid: bool, has_saved: bool) -> i64 {
    const KEEP: u32 = u32::MAX;
    let mut want = [KEEP; 3];
    for (slot, raw) in want.iter_mut().zip([a1, a2, a3]) {
        let v = raw as u32;
        if v == KEEP {
            continue;
        }
        if raw > u32::MAX as u64 {
            return -EINVAL;
        }
        *slot = v;
    }
    if !has_saved {
        want[2] = KEEP;
    }
    /* M28：用户态给的是 USER 命名空间 id，落盘前翻译成内核 id。 */
    let map_kind = if is_uid { 0 } else { 1 };
    for v in want.iter_mut() {
        if *v != KEEP {
            *v = unsafe { wenkernel_ns_id_to_inside(map_kind, *v) };
        }
    }
    let (ruid, rgid, euid, egid) = current_ids();
    let (suid, sgid) = current_saved_ids();
    let (cur_r, cur_e, cur_s, privileged) = if is_uid {
        (ruid, euid, suid, has_effective_cap(7))
    } else {
        (rgid, egid, sgid, has_effective_cap(6))
    };
    if !privileged {
        for v in want {
            if v != KEEP && v != cur_r && v != cur_e && v != cur_s {
                return -EPERM;
            }
        }
    }
    let (new_r, new_e, new_s) = if has_saved {
        (
            if want[0] != KEEP { want[0] } else { cur_r },
            if want[1] != KEEP { want[1] } else { cur_e },
            if want[2] != KEEP { want[2] } else { cur_s },
        )
    } else {
        let nr = if want[0] != KEEP { want[0] } else { cur_r };
        let ne = if want[1] != KEEP { want[1] } else { cur_e };
        let ns = if want[0] != KEEP || (want[1] != KEEP && want[1] != cur_r) {
            ne
        } else {
            cur_s
        };
        (nr, ne, ns)
    };
    let rc = if is_uid {
        unsafe { wenkernel_task_set_ids_ex(new_r, KEEP, new_e, KEEP, new_s, KEEP) }
    } else {
        unsafe { wenkernel_task_set_ids_ex(KEEP, new_r, KEEP, new_e, KEEP, new_s) }
    };
    rc as i64
}

/// `utimes(2)`（235）：`timeval[2]`（{tv_sec, tv_usec}×2，usec∈[0,1e6)）形态的
/// `utimensat`；`tv = NULL` 两个时间戳都刷当前时间（touch）。atime=tv[0]、
/// mtime=tv[1]，没有 flags，恒跟随符号链接。
fn sys_utimes(path: u64, tv: u64) -> i64 {
    if path == 0 {
        return -EFAULT;
    }
    let (now_s, now_ns) = crate::time::unix_now();
    let mut sec = [now_s; 2];
    let mut nsec = [now_ns; 2];
    if tv != 0 {
        /* 2 × struct timeval = 32 字节，字段序 {tv_sec: i64, tv_usec: i64}。 */
        let mut b = [0i64; 4];
        if !unsafe { copy_from_user(b.as_mut_ptr() as *mut u8, tv as *const u8, 32) } {
            return -EFAULT;
        }
        for i in 0..2 {
            let us = b[i * 2 + 1];
            if us < 0 || us >= 1_000_000 {
                return -EINVAL;
            }
            sec[i] = b[i * 2];
            nsec[i] = (us as u64) * 1000;
        }
    }
    let mut req = setattr_zero();
    req.valid = ATTR_ATIME | ATTR_MTIME;
    req.atime_sec = sec[0];
    req.atime_nsec = nsec[0];
    req.mtime_sec = sec[1];
    req.mtime_nsec = nsec[1];
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(AT_FDCWD, path, &mut ap) };
    if r != 0 {
        return r;
    }
    unsafe { wenkernel_vfs_setattr(ap.as_ptr(), &req, 1) as i64 }
}

/// `mknod(2)`（133）：按 mode 类型位建字符/块/普通节点，设备号写入 rdev。
fn sys_mknod(path: u64, mode: u64, dev: u64) -> i64 {
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    (unsafe { wenkernel_vfs_mknod(pb.as_ptr(), mode as u32, dev) }) as i64
}

/// `mknodat(2)`（259）：dirfd 支持 `AT_FDCWD` 与目录 fd。
fn sys_mknodat(dirfd: u64, path: u64, mode: u64, dev: u64) -> i64 {
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    (unsafe { wenkernel_vfs_mknod(ap.as_ptr(), mode as u32, dev) }) as i64
}

/* ---------------- epoll（M10.12，M15 扩容） ----------------
 * 内核内就绪表轮询实现：每个 epoll fd 绑一个槽位（VFS KIND_EPOLL
 * fileobj，socket_id 字段复用存槽号）。wait 循环 poll_one + net poll +
 * sched_yield，位值与 POLL* 一致（EPOLLIN=1/EPOLLOUT=4/EPOLLERR=8/
 * EPOLLHUP=0x10）。POLLNVAL 映射为 EPOLLERR。单核轮询、无锁（记偏差）。
 *
 * M15：槽位 8 → 64（原值让高并发服务第 9 个 epoll 实例直接 -ENOMEM），
 * 每槽 64 项不变。静态表大小 64*64*24B ≈ 96 KiB，进 .bss 不进镜像。
 */
const EPOLL_SLOTS: usize = 64;
const EPOLL_ITEMS_PER_SLOT: usize = 64;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;
const EPOLLOUT_MASK: u32 = 0x004;
const EPOLLERR_MASK: u32 = 0x008;
const EPOLLHUP_MASK: u32 = 0x010;
const EPOLLET_MASK: u32 = 0x8000_0000;

#[repr(C)]
#[derive(Clone, Copy)]
struct EpollItem {
    used: bool,
    fd: i32,
    events: u32,
    data: u64,
    /* EPOLLET 边沿状态：本次就绪已交付后抑制重复事件，直到再次观测到不就绪。 */
    et_ready: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

static mut EPOLLS: [[EpollItem; EPOLL_ITEMS_PER_SLOT]; EPOLL_SLOTS] =
    [[EpollItem { used: false, fd: 0, events: 0, data: 0, et_ready: false }; EPOLL_ITEMS_PER_SLOT]; EPOLL_SLOTS];
static mut EPOLL_SLOT_USED: [bool; EPOLL_SLOTS] = [false; EPOLL_SLOTS];

/// VFS 侧 `vfs_epollfd_create` 回调：分配一个槽位（-1 = 满）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_syscall_epoll_alloc() -> i64 {
    unsafe {
        for i in 0..EPOLL_SLOTS {
            if !EPOLL_SLOT_USED[i] {
                EPOLL_SLOT_USED[i] = true;
                for it in EPOLLS[i].iter_mut() {
                    *it = EpollItem { used: false, fd: 0, events: 0, data: 0, et_ready: false };
                }
                return i as i64;
            }
        }
    }
    -1
}

/// 从 `struct itimerspec`/`timespec` 原始字节里取第 `off` 个秒/纳秒对并
/// 折算成纳秒。负值、纳秒越过 1e9、或乘法溢出都算非法（Linux 语义 -EINVAL）。
fn ts_pair_nsec(raw: &[u8], off: usize) -> Result<u64, i64> {
    let mut sec_b = [0u8; 8];
    let mut nsec_b = [0u8; 8];
    sec_b.copy_from_slice(&raw[off..off + 8]);
    nsec_b.copy_from_slice(&raw[off + 8..off + 16]);
    let sec = i64::from_ne_bytes(sec_b);
    let nsec = i64::from_ne_bytes(nsec_b);
    if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
        return Err(-EINVAL);
    }
    match (sec as u64).checked_mul(1_000_000_000).and_then(|v| v.checked_add(nsec as u64)) {
        Some(v) => Ok(v),
        /* systemd `time_change_fd()` 用 `tv_sec = TIME_T_MAX` 武装一个
         * `TFD_TIMER_ABSTIME|TFD_TIMER_CANCEL_ON_SET` timerfd（只想收时钟
         * 跳变事件）。Linux 接受该值；折算纳秒溢出时饱和到 u64::MAX
         * （远未来，永不触发），不能报 -EINVAL，否则 manager_new 直接失败。 */
        None => Ok(u64::MAX),
    }
}

/// 读用户态 `struct itimerspec`：`it_interval`@0、`it_value`@16。
fn read_itimerspec(ptr: u64) -> Result<(u64, u64), i64> {
    if ptr == 0 {
        return Err(-EFAULT);
    }
    let mut raw = [0u8; 32];
    if !unsafe { copy_from_user(raw.as_mut_ptr(), ptr as *const u8, raw.len()) } {
        return Err(-EFAULT);
    }
    let interval = ts_pair_nsec(&raw, 0)?;
    let value = ts_pair_nsec(&raw, 16)?;
    Ok((value, interval))
}

/// 把纳秒写成用户态 `struct itimerspec`（间隔在前、剩余值在后）。
fn write_itimerspec_user(ptr: u64, value: u64, interval: u64) -> i64 {
    if ptr == 0 {
        return -EFAULT;
    }
    let mut raw = [0u8; 32];
    let mut put = |slot: usize, ns: u64| {
        raw[slot..slot + 8].copy_from_slice(&((ns / 1_000_000_000) as i64).to_ne_bytes());
        raw[slot + 8..slot + 16].copy_from_slice(&((ns % 1_000_000_000) as i64).to_ne_bytes());
    };
    put(0, interval);
    put(16, value);
    if !unsafe { copy_to_user(ptr as *mut u8, raw.as_ptr(), raw.len()) } {
        return -EFAULT;
    }
    0
}

/// `timerfd_create(2)`（283）：clockid 由 C++ 侧校验（只认 REALTIME/MONOTONIC
/// 两类，CPU 时钟返 -EINVAL）；flags 只认 TFD_NONBLOCK/TFD_CLOEXEC。
fn sys_timerfd_create(clockid: u64, flags: u64) -> i64 {
    if flags & !(TFD_NONBLOCK | TFD_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let mut fd: i32 = -1;
    let rc = unsafe {
        wenkernel_vfs_timerfd_create(clockid as i32, flags as i32, &mut fd)
    };
    if rc < 0 {
        rc as i64
    } else {
        if flags & TFD_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

/// `timerfd_settime(2)`（286）：第三参是 `struct itimerspec*`，第四参为旧的
/// `struct itimerspec*`（可为 NULL）。旧值的「剩余时间」由 C++ 侧换算后回填。
fn sys_timerfd_settime(fd: u64, flags: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    let (value, interval) = match read_itimerspec(new_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut old_value = 0u64;
    let mut old_interval = 0u64;
    let rc = unsafe {
        wenkernel_vfs_timerfd_settime(
            fd as i64,
            flags as i32,
            value,
            interval,
            &mut old_value,
            &mut old_interval,
        )
    };
    if rc < 0 {
        return rc as i64;
    }
    if old_ptr != 0 {
        return write_itimerspec_user(old_ptr, old_value, old_interval);
    }
    0
}

/// `timerfd_gettime(2)`（287）：回填剩余纳秒与间隔。
fn sys_timerfd_gettime(fd: u64, cur_ptr: u64) -> i64 {
    if cur_ptr == 0 {
        return -EFAULT;
    }
    let mut value = 0u64;
    let mut interval = 0u64;
    let rc = unsafe {
        wenkernel_vfs_timerfd_gettime(fd as i64, &mut value, &mut interval)
    };
    if rc < 0 {
        return rc as i64;
    }
    write_itimerspec_user(cur_ptr, value, interval)
}

/// `signalfd(2)`（282）/`signalfd4(2)`（289）：fd 为 -1 时创建（flags 生效），
/// 否则改关注集（flags 只用于创建，Linux 同样忽略更新路径的 flags）。
fn sys_signalfd(fd: u64, mask_ptr: u64, sigsetsize: u64, flags: u64) -> i64 {
    if sigsetsize != 8 {
        return -EINVAL;
    }
    if flags & !(SFD_NONBLOCK | SFD_CLOEXEC) != 0 {
        return -EINVAL;
    }
    if mask_ptr == 0 {
        return -EFAULT;
    }
    let mut raw = [0u8; 8];
    if !unsafe { copy_from_user(raw.as_mut_ptr(), mask_ptr as *const u8, raw.len()) } {
        return -EFAULT;
    }
    let mask = u64::from_ne_bytes(raw);
    /* 内核侧 `signalfd4(int ufd, ...)` 的 ufd 是 **int**：glibc 传 -1 时
     * 寄存器里是 `0xffffffff`（32 位零扩展），不是 `0xffffffffffffffff`。
     * 只比较 `fd as i64 == -1` 会把 `signalfd(-1, ...)` 误判成“改关注集”，
     * 走 `set_mask(0xffffffff)` → `-EBADF`，systemd `manager_setup_signals()`
     * 直接报 `Failed to allocate manager object: Bad file descriptor`
     * （`#1480 n=289 a1=0xffffffff FAILED -9`）。按 i32 截断后再判 -1。 */
    let fd32 = fd as u32 as i32;
    if fd32 == -1 {
        let mut out: i32 = -1;
        let rc = unsafe { wenkernel_vfs_signalfd_create(mask, flags as i32, &mut out) };
        if rc < 0 {
            return rc as i64;
        }
        if flags & SFD_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(out as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(out as i64) };
                return s;
            }
        }
        return out as i64;
    }
    unsafe { wenkernel_vfs_signalfd_set_mask(fd32 as i64, mask) as i64 }
}

/* ---- M15 第六批：POSIX per-process 定时器（222-226） ----
 * 内核侧在 kernel/time/postimer.cpp：到期判定挂在系统滴答上（与 itimer 同处），
 * 这里只做 sigevent/itimerspec 的用户态搬运与 timer_t 的 4 字节写回。
 * 注意内核 ABI 的 `timer_t` 是 **int**（glibc 的 void* 只是它自己的壳），
 * 所以 timer_id 出参只写 4 字节，入参也只取低 32 位。 */

fn sys_timer_create(clockid: u64, sevp: u64, timer_id_ptr: u64) -> i64 {
    /* sigevent 的前 16 字节在 glibc 与内核布局里一致：
     * sigev_value@0(8B)、sigev_signo@8(4B)、sigev_notify@12(4B)。 */
    let mut notify = SIGEV_SIGNAL;
    let mut signo = SIGALRM;
    if sevp != 0 {
        let mut raw = [0u8; 16];
        if !unsafe { copy_from_user(raw.as_mut_ptr(), sevp as *const u8, raw.len()) } {
            return -EFAULT;
        }
        signo = i32::from_ne_bytes(raw[8..12].try_into().unwrap()) as i64;
        notify = i32::from_ne_bytes(raw[12..16].try_into().unwrap()) as i64;
    }
    if timer_id_ptr == 0 {
        return -EFAULT;
    }
    let mut id: i64 = 0;
    let rc = unsafe { wenkernel_ptimer_create(clockid as i64, notify, signo, &mut id) };
    if rc < 0 {
        return rc as i64;
    }
    let out = (id as i32).to_ne_bytes();
    if !unsafe { copy_to_user(timer_id_ptr as *mut u8, out.as_ptr(), out.len()) } {
        unsafe { wenkernel_ptimer_delete(id) };
        return -EFAULT;
    }
    0
}

fn sys_timer_settime(timer_id: u64, flags: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    let (value, interval) = match read_itimerspec(new_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut old_value: u64 = 0;
    let mut old_interval: u64 = 0;
    let rc = unsafe {
        wenkernel_ptimer_settime(
            (timer_id as u32 as i32) as i64,
            flags as i64,
            value,
            interval,
            &mut old_value,
            &mut old_interval,
        )
    };
    if rc < 0 {
        return rc as i64;
    }
    if old_ptr != 0 {
        let wr = write_itimerspec_user(old_ptr, old_value, old_interval);
        if wr < 0 {
            return wr;
        }
    }
    0
}

fn sys_timer_gettime(timer_id: u64, cur_ptr: u64) -> i64 {
    let mut value: u64 = 0;
    let mut interval: u64 = 0;
    let rc = unsafe {
        wenkernel_ptimer_gettime(
            (timer_id as u32 as i32) as i64,
            &mut value,
            &mut interval,
        )
    };
    if rc < 0 {
        return rc as i64;
    }
    write_itimerspec_user(cur_ptr, value, interval)
}

fn sys_timer_getoverrun(timer_id: u64) -> i64 {
    let mut overrun: i64 = 0;
    let rc = unsafe {
        wenkernel_ptimer_getoverrun((timer_id as u32 as i32) as i64, &mut overrun)
    };
    if rc < 0 { rc as i64 } else { overrun }
}

fn sys_timer_delete(timer_id: u64) -> i64 {
    unsafe { wenkernel_ptimer_delete((timer_id as u32 as i32) as i64) as i64 }
}

/* ---- M15 第六批：POSIX 消息队列（240-245） ----
 * 队列记账在 kernel/ipc/mqueue.cpp（名字表 + 优先级有序链表），fd 包装在
 * kernel/fs/vfs.cpp（KIND_MQUEUE）。这里做用户态搬运与阻塞重试：C++ 单次
 * 尝试返 -EAGAIN；无超时时用 ipc_retry 轮转，超时就到点返 -ETIMEDOUT
 * （Linux mq_timed* 的语义；ipc_retry 内部给的是 -EAGAIN）。 */

const MQ_NAME_MAX: usize = 64;
const MQ_ATTR_SIZE: usize = 64;
const MQ_MAX_MSG: u64 = 8192;

/// 读一个最多 64 字节的 NUL 结尾名字（内核侧再校验 '/' 前缀与单层结构）。
fn read_mq_name(ptr: u64) -> Result<[u8; MQ_NAME_MAX], i64> {
    if ptr == 0 {
        return Err(-EFAULT);
    }
    let mut buf = [0u8; MQ_NAME_MAX];
    if !unsafe { copy_from_user(buf.as_mut_ptr(), ptr as *const u8, buf.len()) } {
        return Err(-EFAULT);
    }
    Ok(buf)
}

fn sys_mq_open(name_ptr: u64, oflag: u64, mode: u64, attr_ptr: u64) -> i64 {
    let _ = mode;
    let name = match read_mq_name(name_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut attr = [0u8; MQ_ATTR_SIZE];
    let have_attr = attr_ptr != 0;
    if have_attr
        && !unsafe { copy_from_user(attr.as_mut_ptr(), attr_ptr as *const u8, MQ_ATTR_SIZE) }
    {
        return -EFAULT;
    }
    let mut fd: i32 = -1;
    let rc = unsafe {
        wenkernel_vfs_mqueue_open(
            name.as_ptr(),
            oflag as i64,
            if have_attr { attr.as_ptr() } else { core::ptr::null() },
            if have_attr { MQ_ATTR_SIZE as i64 } else { 0 },
            &mut fd,
        )
    };
    if rc < 0 { rc as i64 } else { fd as i64 }
}

fn sys_mq_unlink(name_ptr: u64) -> i64 {
    let name = match read_mq_name(name_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    unsafe { wenkernel_vfs_mqueue_unlink(name.as_ptr()) as i64 }
}

fn mq_is_nonblock(mqdes: u64) -> bool {
    let flags = unsafe { wenkernel_vfs_getfl(mqdes as i64) };
    flags >= 0 && (flags & O_NONBLOCK) != 0
}

fn sys_mq_timedsend(
    mqdes: u64,
    msg_ptr: u64,
    msg_len: u64,
    msg_prio: u64,
    timeout_ptr: u64,
) -> i64 {
    if msg_len > MQ_MAX_MSG {
        return -EMSGSIZE;
    }
    if msg_prio >= MQ_MAX_PRIO {
        return -EINVAL;
    }
    if msg_len != 0 && msg_ptr == 0 {
        return -EFAULT;
    }
    let deadline = match timespec_to_deadline(timeout_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut body = alloc::vec::Vec::new();
    body.resize(msg_len as usize + 1, 0u8);
    if msg_len != 0
        && !unsafe { copy_from_user(body.as_mut_ptr(), msg_ptr as *const u8, msg_len as usize) }
    {
        return -EFAULT;
    }
    let mut send = || unsafe {
        wenkernel_vfs_mqueue_send(mqdes as i64, body.as_ptr(), msg_len, msg_prio) as i64
    };
    let r = if deadline != 0 || mq_is_nonblock(mqdes) {
        send()
    } else {
        ipc_retry(&mut send, deadline)
    };
    if r == -EAGAIN && timeout_ptr != 0 && !mq_is_nonblock(mqdes) {
        return -ETIMEDOUT;
    }
    r
}

fn sys_mq_timedreceive(
    mqdes: u64,
    msg_ptr: u64,
    msg_len: u64,
    prio_ptr: u64,
    timeout_ptr: u64,
) -> i64 {
    if msg_ptr == 0 {
        return -EFAULT;
    }
    let deadline = match timespec_to_deadline(timeout_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let cap = if msg_len > MQ_MAX_MSG { MQ_MAX_MSG } else { msg_len };
    let mut body = alloc::vec::Vec::new();
    body.resize(cap as usize + 1, 0u8);
    let mut got_len: u64 = 0;
    let mut got_prio: u64 = 0;
    let mut recv = || unsafe {
        wenkernel_vfs_mqueue_receive(
            mqdes as i64,
            body.as_mut_ptr(),
            cap,
            &mut got_len,
            &mut got_prio,
        ) as i64
    };
    let r = if deadline != 0 || mq_is_nonblock(mqdes) {
        recv()
    } else {
        ipc_retry(&mut recv, deadline)
    };
    if r < 0 {
        if r == -EAGAIN && timeout_ptr != 0 && !mq_is_nonblock(mqdes) {
            return -ETIMEDOUT;
        }
        return r;
    }
    if got_len > cap {
        return -EMSGSIZE;
    }
    if got_len != 0
        && !unsafe { copy_to_user(msg_ptr as *mut u8, body.as_ptr(), got_len as usize) }
    {
        return -EFAULT;
    }
    if prio_ptr != 0 {
        let prio = (got_prio as u32).to_ne_bytes();
        if !unsafe { copy_to_user(prio_ptr as *mut u8, prio.as_ptr(), prio.len()) } {
            return -EFAULT;
        }
    }
    got_len as i64
}

fn sys_mq_notify(mqdes: u64, sevp: u64) -> i64 {
    let mut notify = SIGEV_NONE;
    let mut signo = 0i64;
    if sevp != 0 {
        let mut raw = [0u8; 16];
        if !unsafe { copy_from_user(raw.as_mut_ptr(), sevp as *const u8, raw.len()) } {
            return -EFAULT;
        }
        signo = i32::from_ne_bytes(raw[8..12].try_into().unwrap()) as i64;
        notify = i32::from_ne_bytes(raw[12..16].try_into().unwrap()) as i64;
    }
    unsafe { wenkernel_vfs_mqueue_notify(mqdes as i64, notify, signo) as i64 }
}

fn sys_mq_getsetattr(mqdes: u64, newattr: u64, oldattr: u64) -> i64 {
    let mut cur = [0u8; MQ_ATTR_SIZE];
    let rc = unsafe {
        wenkernel_vfs_mqueue_getattr(mqdes as i64, cur.as_mut_ptr(), MQ_ATTR_SIZE as i64)
    };
    if rc < 0 {
        return rc as i64;
    }
    if newattr != 0 {
        let mut want = [0u8; MQ_ATTR_SIZE];
        if !unsafe { copy_from_user(want.as_mut_ptr(), newattr as *const u8, MQ_ATTR_SIZE) } {
            return -EFAULT;
        }
        let sr = unsafe {
            wenkernel_vfs_mqueue_setattr(mqdes as i64, want.as_ptr(), MQ_ATTR_SIZE as i64)
        };
        if sr < 0 {
            return sr as i64;
        }
    }
    if oldattr != 0
        && !unsafe { copy_to_user(oldattr as *mut u8, cur.as_ptr(), MQ_ATTR_SIZE) }
    {
        return -EFAULT;
    }
    0
}
/* ---- M15 第二批：inotify(2) ----
 * 三个号都不吃路径缓冲：254 的 path 直接拷进栈上 256 字节再交给 C++，
 * 实例与 watch 的记账全在 kernel/fs/inotify.cpp，Rust 侧只做用户态搬运。 */

fn sys_inotify_init1(flags: u64) -> i64 {
    if (flags & !(IN_NONBLOCK | IN_CLOEXEC)) != 0 {
        return -EINVAL;
    }
    let mut out: i32 = -1;
    let rc = unsafe { wenkernel_vfs_inotify_create(flags as i32, &mut out) };
    if rc < 0 {
        rc as i64
    } else {
        if flags & IN_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(out as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(out as i64) };
                return s;
            }
        }
        out as i64
    }
}

fn sys_inotify_init(_unused: u64) -> i64 {
    /* 老号没有 flags 参数，Linux 等价于 inotify_init1(0)。 */
    sys_inotify_init1(0)
}

fn sys_inotify_add_watch(fd: u64, path_ptr: u64, mask: u64) -> i64 {
    let mut path = [0u8; 256];
    if !unsafe { copy_path(path_ptr, &mut path) } {
        return -EFAULT;
    }
    let mut out_wd: i32 = -1;
    let rc = unsafe {
        wenkernel_vfs_inotify_add_watch(fd as i64, path.as_ptr(), mask as u32, &mut out_wd)
    };
    if rc < 0 { rc as i64 } else { out_wd as i64 }
}

fn sys_inotify_rm_watch(fd: u64, wd: u64) -> i64 {
    /* wd 是 int：高 32 位非零说明调用方传了非法值，Linux 同样 -EINVAL。 */
    if (wd >> 32) != 0 {
        return -EINVAL;
    }
    unsafe { wenkernel_vfs_inotify_rm_watch(fd as i64, wd as i32) as i64 }
}

/* ---- M15 第十二批：fanotify 族 ----
 * 只做 fd 模式：事件元数据里带一个重新打开的 fd，调用方据此拿路径与内容。
 * FAN_REPORT_FID/DIR_FID/NAME 需要稳定 file handle，本批 -EINVAL。 */

fn sys_fanotify_init(flags: u64, event_f_flags: u64) -> i64 {
    const ALLOWED: u64 = FAN_CLOEXEC
        | FAN_NONBLOCK
        | FAN_CLASS_CONTENT
        | FAN_CLASS_PRE_CONTENT
        | FAN_UNLIMITED_QUEUE
        | FAN_UNLIMITED_MARKS;
    if flags & !ALLOWED != 0 {
        return -EINVAL;
    }
    /* 通知类只能有一个（0 是 FAN_CLASS_NOTIF，Linux 里合法）。 */
    let class = flags & (FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT);
    if class & (class.wrapping_sub(1)) != 0 {
        return -EINVAL;
    }
    let mut fd: i32 = -1;
    let rc = unsafe {
        wenkernel_vfs_fanotify_create(
            flags as u32,
            event_f_flags as u32 as i32,
            &mut fd as *mut i32,
        )
    };
    if rc < 0 {
        rc as i64
    } else {
        if flags & FAN_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

fn sys_fanotify_mark(fd: u64, flags: u64, mask: u64, dfd: u64, pathname: u64) -> i64 {
    const MARK_ALLOWED: u64 = FAN_MARK_ADD | FAN_MARK_REMOVE | FAN_MARK_FLUSH | FAN_MARK_ONLYDIR;
    if flags & !MARK_ALLOWED != 0 {
        return -EINVAL;
    }
    /* 只支持这几种事件；权限类（FAN_*_PERM）需要阻塞式应答通道，本批不做。 */
    const MASK_SUPPORTED: u64 = FAN_ACCESS
        | FAN_MODIFY
        | FAN_CLOSE_WRITE
        | FAN_CLOSE_NOWRITE
        | FAN_OPEN
        | FAN_ONDIR;
    if flags & FAN_MARK_FLUSH == 0 && mask & !MASK_SUPPORTED != 0 {
        return -EINVAL;
    }
    let mut path = [0u8; AT_PATH_MAX];
    if pathname == 0 {
        /* Linux 的 FAN_MARK_FLUSH 忽略 pathname；这里退化成“在 / 上解析后
         * 清空全部标记”，语义等价（flush 本身就是整实例清空）。 */
        if flags & FAN_MARK_FLUSH == 0 {
            return -EFAULT;
        }
        path[0] = b'/';
        path[1] = 0;
    } else {
        let rc = unsafe { at_resolve(dfd, pathname, &mut path) };
        if rc < 0 {
            return rc;
        }
    }
    let mut out_wd: i32 = 0;
    let rc = unsafe {
        wenkernel_vfs_fanotify_mark(
            fd as i64,
            flags as u32,
            mask,
            path.as_ptr(),
            &mut out_wd as *mut i32,
        )
    };
    if rc < 0 {
        rc as i64
    } else {
        out_wd as i64
    }
}

/* ---- M15 第十三批：file handle 族 ----
 * 用户态布局：`struct file_handle { unsigned handle_bytes; int handle_type;
 * unsigned char f_handle[]; }`，头 8 字节在前、句柄实体在 handle+8。
 * 句柄实体是本内核自定义的 16 字节串，所以 name_to_handle_at 成功后把
 * handle_bytes 回填成 16、handle_type 回填成 1。 */

fn sys_name_to_handle_at(dfd: u64, pathname: u64, handle_ptr: u64, mount_id_ptr: u64,
                         _flags: u64) -> i64 {
    if handle_ptr == 0 {
        return -EFAULT;
    }
    /* 先读用户给的头 8 字节（容量 + 类型占位）。 */
    let mut hdr = [0u8; FILE_HANDLE_HEADER];
    if !unsafe {
        copy_from_user(
            hdr.as_mut_ptr(),
            handle_ptr as *const u8,
            FILE_HANDLE_HEADER,
        )
    } {
        return -EFAULT;
    }
    let mut cap = i32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if cap < 0 {
        return -EINVAL;
    }
    let mut path = [0u8; AT_PATH_MAX];
    let rc = unsafe { at_resolve(dfd, pathname, &mut path) };
    if rc < 0 {
        return rc;
    }
    let mut body = [0u8; FILE_HANDLE_BYTES];
    let mut mount_id: i32 = 0;
    let rc = unsafe {
        wenkernel_vfs_name_to_handle_at(
            path.as_ptr(),
            body.as_mut_ptr(),
            &mut cap as *mut i32,
            &mut mount_id as *mut i32,
        )
    };
    if rc < 0 {
        /* 缓冲不足时内核回填了所需字节数，Linux 同样把新容量写回用户头；
         * 且 Linux 在 EOVERFLOW 时已经回填了 mount_id（systemd 的
         * name_to_handle_at(handle_bytes=0) 正是靠这一点取 cgroup ID）。 */
        if rc == -EOVERFLOW_H || rc == -ERANGE_H {
            hdr[0..4].copy_from_slice(&cap.to_ne_bytes());
            unsafe {
                copy_to_user(
                    handle_ptr as *mut u8,
                    hdr.as_ptr(),
                    FILE_HANDLE_HEADER,
                );
            }
            if mount_id_ptr != 0 {
                unsafe {
                    copy_to_user(
                        mount_id_ptr as *mut u8,
                        (&mount_id as *const i32).cast::<u8>(),
                        4,
                    );
                }
            }
        }
        return rc as i64;
    }
    hdr[0..4].copy_from_slice(&(FILE_HANDLE_BYTES as i32).to_ne_bytes());
    hdr[4..8].copy_from_slice(&WENKERNEL_HANDLE_TYPE.to_ne_bytes());
    unsafe {
        if !copy_to_user(handle_ptr as *mut u8, hdr.as_ptr(), FILE_HANDLE_HEADER) {
            return -EFAULT;
        }
        if !copy_to_user(
            (handle_ptr + FILE_HANDLE_HEADER as u64) as *mut u8,
            body.as_ptr(),
            FILE_HANDLE_BYTES,
        ) {
            return -EFAULT;
        }
    }
    if mount_id_ptr != 0 {
        unsafe {
            copy_to_user(
                mount_id_ptr as *mut u8,
                (&mount_id as *const i32).cast::<u8>(),
                4,
            );
        }
    }
    0
}

fn sys_open_by_handle_at(mount_fd: u64, handle_ptr: u64, flags: u64) -> i64 {
    /* mount_fd 在内核里只用于校验命名空间，句柄自身带挂载表序号，故忽略。 */
    let _ = mount_fd;
    if handle_ptr == 0 {
        return -EFAULT;
    }
    let mut hdr = [0u8; FILE_HANDLE_HEADER];
    if !unsafe {
        copy_from_user(
            hdr.as_mut_ptr(),
            handle_ptr as *const u8,
            FILE_HANDLE_HEADER,
        )
    } {
        return -EFAULT;
    }
    let hbytes = i32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let htype = i32::from_ne_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if hbytes != FILE_HANDLE_BYTES as i32 || htype != WENKERNEL_HANDLE_TYPE {
        return -EINVAL;
    }
    let mut body = [0u8; FILE_HANDLE_BYTES];
    if !unsafe {
        copy_from_user(
            body.as_mut_ptr(),
            (handle_ptr + FILE_HANDLE_HEADER as u64) as *const u8,
            FILE_HANDLE_BYTES,
        )
    } {
        return -EFAULT;
    }
    let mut fd: i32 = -1;
    let rc = unsafe {
        wenkernel_vfs_open_by_handle_at(
            body.as_ptr(),
            FILE_HANDLE_BYTES as i32,
            flags as u32 as i32,
            &mut fd as *mut i32,
        )
    };
    if rc < 0 {
        rc as i64
    } else {
        fd as i64
    }
}

/* ---- M15 第十四批：新 mount API（428-433/442）----
 * 典型流程：fsopen("ext4") → fsconfig(fd, SET_STRING, "source", "/dev/sda1")
 * → fsconfig(fd, CMD_CREATE) → fsmount(fd, 0, 0) 得到分离挂载句柄
 * → move_mount(句柄, AT_FDCWD, "/mnt", 0) 落到目标上。
 * 超级块仍由 Rust 侧的 sb 工厂造（procfs/sysfs/cgroup 直接返 sb，ext2/fat 走
 * build_sb），C++ 侧只做 fd ↔ 槽号转接与生命周期。 */

const FSOPEN_CLOEXEC: u64 = 0x1;
const FSMOUNT_CLOEXEC: u64 = 0x1;
const FSCONFIG_SET_FLAG: i32 = 0;
const FSCONFIG_SET_STRING: i32 = 1;
const FSCONFIG_SET_BINARY: i32 = 2;
const FSCONFIG_SET_PATH: i32 = 3;
const FSCONFIG_SET_PATH_EMPTY: i32 = 4;
const FSCONFIG_SET_FD: i32 = 5;
const FSCONFIG_CMD_CREATE: i32 = 6;
const FSCONFIG_CMD_RECONFIGURE: i32 = 7;
const OPEN_TREE_CLONE: u64 = 1;
const OPEN_TREE_CLOEXEC: u64 = 0o2000000;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x4;
const MOVE_MOUNT_T_EMPTY_PATH: u64 = 0x40;
const MOVE_MOUNT_T_AUTOMOUNTS: u64 = 0x20;
const MOVE_MOUNT_F_AUTOMOUNTS: u64 = 0x2;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const FSPICK_CLOEXEC: u64 = 0x1;
const FSPICK_SYMLINK_NOFOLLOW: u64 = 0x2;
const FSPICK_NO_AUTOMOUNT: u64 = 0x4;
const FSPICK_EMPTY_PATH: u64 = 0x8;

/// 小工具：把 u64 写成十进制（fsconfig 的 SET_FD 要 `fd=<n>` 形态）。
fn dec_into(out: &mut [u8], mut v: u64) -> usize {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    }
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    let mut i = 0usize;
    while i < n {
        out[i] = tmp[n - 1 - i];
        i += 1;
    }
    n
}

/// 小工具：按小端读 8 字节（mount_attr 结构体字段）。
fn buf_u64(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_ne_bytes(w)
}

/// 取 fs_context 的字符串字段：what 0=type、1=source、2=opts。
fn fsctx_str(fd: u64, what: i32, out: &mut [u8]) -> i64 {
    let rc = unsafe { wenkernel_vfs_fsctx_get(fd as i64, what, out.as_mut_ptr(), out.len() as i32) };
    if rc < 0 { rc as i64 } else { 0 }
}

/// `fsopen(2)`（430）：开一个 fs_context，返回它的 fd。
fn sys_fsopen(fstype_ptr: u64, flags: u64) -> i64 {
    if flags & !FSOPEN_CLOEXEC != 0 {
        return -EINVAL;
    }
    let mut fs = [0u8; 256];
    if fstype_ptr == 0 || !unsafe { copy_path(fstype_ptr, &mut fs) } {
        return -EFAULT;
    }
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_fsopen(fs.as_ptr(), flags as u32, &mut fd) };
    if rc < 0 {
        rc as i64
    } else {
        if flags & FSOPEN_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

/// `fsconfig(2)`（431）：往上下文里塞参数，或发 CMD_CREATE/CMD_RECONFIGURE。
fn sys_fsconfig(fd: u64, cmd: u64, key_ptr: u64, value_ptr: u64, aux: u64) -> i64 {
    let cmd = cmd as i32;
    let mut key = [0u8; 256];
    let mut val = [0u8; 256];
    let mut has_key = false;
    let mut has_val = false;
    match cmd {
        FSCONFIG_SET_FLAG | FSCONFIG_SET_STRING | FSCONFIG_SET_BINARY | FSCONFIG_SET_PATH
        | FSCONFIG_SET_PATH_EMPTY => {
            if key_ptr == 0 || !unsafe { copy_path(key_ptr, &mut key) } {
                return -EFAULT;
            }
            has_key = true;
            if cmd != FSCONFIG_SET_FLAG {
                if value_ptr == 0 {
                    return -EINVAL;
                }
                if !unsafe { copy_path(value_ptr, &mut val) } {
                    return -EFAULT;
                }
                has_val = true;
            }
        }
        FSCONFIG_SET_FD => {
            /* SET_FD 的「值」是整数 fd 而不是指针：转成 fd=<n> 交给同一套选项
             * 表（fuse 之类只需知道 fd 号）。 */
            if key_ptr == 0 || !unsafe { copy_path(key_ptr, &mut key) } {
                return -EFAULT;
            }
            has_key = true;
            val[0] = b'f';
            val[1] = b'd';
            val[2] = b'=';
            let n = dec_into(&mut val[3..], aux as u32 as u64);
            val[3 + n] = 0;
            has_val = true;
        }
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_RECONFIGURE => {}
        _ => return -EINVAL,
    }
    let kp = if has_key { key.as_ptr() } else { core::ptr::null() };
    let vp = if has_val { val.as_ptr() } else { core::ptr::null() };
    let rc = unsafe { wenkernel_vfs_fsconfig(fd as i64, cmd, kp, vp) };
    if rc < 0 { rc as i64 } else { 0 }
}

/// 从上下文里取 source 并映射成块设备号（允许 loop 回退）。
fn fsmount_source_blk(ctx_fd: u64) -> Result<u32, i64> {
    let mut src = [0u8; 128];
    let rc = fsctx_str(ctx_fd, 1, &mut src);
    if rc < 0 {
        return Err(rc);
    }
    if src[0] == 0 {
        return Err(-EINVAL);
    }
    /* 第一参非 0 表示「源串在核内、允许 loop 回退」，与 mount(2) 的语义一致。 */
    let matched = mount_source_blk(1, &src);
    if matched < 0 { Err(-ENODEV) } else { Ok(matched as u32) }
}

/// `fsmount(2)`（432）：按上下文造超级块并返回「分离挂载」句柄 fd。
fn sys_fsmount(ctx_fd: u64, flags: u64, ms_flags: u64) -> i64 {
    if flags & !FSMOUNT_CLOEXEC != 0 {
        return -EINVAL;
    }
    /* 只认 MOUNT_ATTR_RDONLY：其余 per-mount 属性内核没有落点，宁拒绝不假装。 */
    if ms_flags & !MOUNT_ATTR_RDONLY != 0 {
        return -EOPNOTSUPP;
    }
    let mut ftype = [0u8; 32];
    let rc = fsctx_str(ctx_fd, 0, &mut ftype);
    if rc < 0 {
        return rc;
    }
    let tlen = ftype.iter().position(|&b| b == 0).unwrap_or(ftype.len());
    let fs = &ftype[..tlen];
    let want_rw = ms_flags & MOUNT_ATTR_RDONLY == 0;
    let mut sb: *mut core::ffi::c_void = core::ptr::null_mut();
    if fs == b"proc" {
        sb = unsafe { wenkernel_procfs_make_sb() };
    } else if fs == b"tmpfs" {
        /* M22：新 mount API 同样支持独立 tmpfs 实例（`mode=` 从上下文选项取）。 */
        let mut m: u32 = 0o755;
        let mut mb = [0u8; 32];
        if fsctx_str(ctx_fd, 2, &mut mb) >= 0 {
            let l = mb.iter().position(|&b| b == 0).unwrap_or(mb.len());
            for part in mb[..l].split(|&b| b == b',') {
                if let Some(v) = part.strip_prefix(b"mode=") {
                    let mut n: u32 = 0;
                    let mut ok = true;
                    for &c in v {
                        if !(b'0'..=b'7').contains(&c) { ok = false; break; }
                        n = n.saturating_mul(8).saturating_add((c - b'0') as u32);
                    }
                    if ok && !v.is_empty() { m = n; }
                }
            }
        }
        sb = unsafe { wenkernel_tmpfs_make_sb(m) };
    } else if fs == b"sysfs" {
        sb = unsafe { wenkernel_sysfs_make_sb() };
    } else if fs == b"devtmpfs" {
        /* M36：与 mount(2) 的 devtmpfs 别名同一语义。 */
        sb = unsafe { wenkernel_devfs_make_sb() };
    } else if fs == b"ramfs" {
        sb = unsafe { wenkernel_tmpfs_make_sb(0o755) };
    } else if fs == b"cgroup2" || fs == b"cgroup" {
        /* cgroup v1 的控制器名走默认（cpu）：上下文选项里没有结构化控制器表。 */
        let version = if fs == b"cgroup2" { 2 } else { 1 };
        sb = unsafe { wenkernel_cgroup_make_sb(version, core::ptr::null()) };
        if sb.is_null() { return -ENODEV; }
    } else if fs == b"ext2" || fs == b"ext3" || fs == b"ext4" {
        let blk = match fsmount_source_blk(ctx_fd) {
            Ok(b) => b,
            Err(e) => return e,
        };
        let mut err: i32 = 0;
        sb = unsafe { wenkernel_ext2_build_sb(blk, want_rw as u32, &mut err) };
        if sb.is_null() {
            return if err != 0 { -(err as i64) } else { -ENODEV };
        }
    } else if fs == b"vfat" || fs == b"fat" || fs == b"msdos" || fs == b"umsdos" {
        let blk = match fsmount_source_blk(ctx_fd) {
            Ok(b) => b,
            Err(e) => return e,
        };
        let mut err: i32 = 0;
        sb = unsafe { wenkernel_fat_build_sb(blk, want_rw as u32, &mut err) };
        if sb.is_null() {
            return if err != 0 { -(err as i64) } else { -ENODEV };
        }
    } else if fs == b"squashfs" || fs == b"erofs" || fs == b"xfs" || fs == b"btrfs"
        || fs == b"f2fs"
    {
        let blk = match fsmount_source_blk(ctx_fd) {
            Ok(b) => b,
            Err(e) => return e,
        };
        /* `rw` 一律传 0：这些后端都没有写路径，契约要求 rw!=0 直接 -EROFS。 */
        let mut err: i32 = 0;
        sb = if fs == b"squashfs" {
            unsafe { wenkernel_squashfs_build_sb(blk, 0, &mut err) }
        } else if fs == b"erofs" {
            unsafe { wenkernel_erofs_build_sb(blk, 0, &mut err) }
        } else if fs == b"xfs" {
            unsafe { wenkernel_xfs_build_sb(blk, 0, &mut err) }
        } else if fs == b"btrfs" {
            unsafe { wenkernel_btrfs_build_sb(blk, 0, &mut err) }
        } else {
            unsafe { wenkernel_f2fs_build_sb(blk, 0, &mut err) }
        };
        if sb.is_null() {
            return if err != 0 { -(err as i64) } else { -ENODEV };
        }
    } else {
        return -ENODEV;
    }
    if sb.is_null() {
        return -ENOMEM;
    }
    let attr_set = if want_rw { 0u32 } else { MOUNT_ATTR_RDONLY as u32 };
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_fsmount(ctx_fd as i64, sb, attr_set, &mut fd) };
    if rc < 0 {
        rc as i64
    } else {
        if flags & FSMOUNT_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

/// `move_mount(2)`（429）：把分离挂载落到目标路径。目标用 fd 形态
/// （MOVE_MOUNT_T_EMPTY_PATH）没有落点，直接 -EOPNOTSUPP。
fn sys_move_mount(from_fd: u64, to_fd: u64, to_path_ptr: u64, flags: u64) -> i64 {
    let allowed = MOVE_MOUNT_F_EMPTY_PATH
        | MOVE_MOUNT_T_EMPTY_PATH
        | MOVE_MOUNT_F_AUTOMOUNTS
        | MOVE_MOUNT_T_AUTOMOUNTS;
    if flags & !allowed != 0 {
        return -EINVAL;
    }
    if flags & MOVE_MOUNT_T_EMPTY_PATH != 0 {
        return -EOPNOTSUPP;
    }
    let mut path = [0u8; AT_PATH_MAX];
    let rc = unsafe { at_resolve(to_fd, to_path_ptr, &mut path) };
    if rc < 0 {
        return rc;
    }
    let rc = unsafe { wenkernel_vfs_move_mount(from_fd as i64, path.as_ptr()) };
    if rc < 0 { rc as i64 } else { 0 }
}

/// `open_tree(2)`（428）：把目录/挂载点做成句柄 fd。CLONE 只是同一超级块的
/// 新引用（内核不复制挂载树），随后可用 move_mount 挂到别处。
fn sys_open_tree(dfd: u64, path_ptr: u64, flags: u64) -> i64 {
    let allowed =
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW;
    if flags & !allowed != 0 {
        return -EINVAL;
    }
    let mut path = [0u8; AT_PATH_MAX];
    let rc = unsafe { at_resolve(dfd, path_ptr, &mut path) };
    if rc < 0 {
        return rc;
    }
    let clone = (flags & OPEN_TREE_CLONE != 0) as i32;
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_open_tree_fd(path.as_ptr(), clone, &mut fd) };
    if rc < 0 {
        rc as i64
    } else {
        if flags & OPEN_TREE_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

/// `fspick(2)`（433）：按路径取「所在挂载」的句柄（不做 clone）。
fn sys_fspick(dfd: u64, path_ptr: u64, flags: u64) -> i64 {
    let allowed = FSPICK_CLOEXEC | FSPICK_SYMLINK_NOFOLLOW | FSPICK_NO_AUTOMOUNT | FSPICK_EMPTY_PATH;
    if flags & !allowed != 0 {
        return -EINVAL;
    }
    let mut path = [0u8; AT_PATH_MAX];
    let rc = unsafe { at_resolve(dfd, path_ptr, &mut path) };
    if rc < 0 {
        return rc;
    }
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_open_tree_fd(path.as_ptr(), 0, &mut fd) };
    if rc < 0 {
        rc as i64
    } else {
        if flags & FSPICK_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

/// `mount_setattr(2)`（442）。内核没有 per-mount 的 MOUNT_ATTR_* 属性表，所以
/// attr_set/attr_clr 只受理全零（真 no-op），任何真实属性修改 -EOPNOTSUPP；
/// **propagation 字段是真实现的**：fd 形态（AT_EMPTY_PATH）与路径形态都受理，
/// AT_RECURSIVE 递归到整棵子树。systemd/容器管理器的 `mount_setattr(AT_FDCWD,
/// "/", 0, {.propagation = MS_SLAVE})` 走的就是路径形态。
fn sys_mount_setattr(dfd: u64, path_ptr: u64, flags: u64, uattr: u64, usize_: u64) -> i64 {
    let allowed = AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW;
    if flags & !allowed != 0 {
        return -EINVAL;
    }
    if uattr == 0 || usize_ < 32 {
        return -EINVAL;
    }
    let mut attr = [0u8; 32];
    if !unsafe { copy_from_user(attr.as_mut_ptr(), uattr as *const u8, 32) } {
        return -EFAULT;
    }
    let attr_set = buf_u64(&attr, 0);
    let attr_clr = buf_u64(&attr, 8);
    let propagation = buf_u64(&attr, 16);
    let recursive = if flags & AT_RECURSIVE != 0 { 1 } else { 0 };
    if flags & AT_EMPTY_PATH != 0 {
        /* fd 形态：mount_setattr(mfd, "", AT_EMPTY_PATH, ...)。 */
        let rc = unsafe {
            wenkernel_vfs_mount_setattr(
                dfd as i64,
                attr_set as u32,
                attr_clr as u32,
                propagation as u32,
                recursive,
            )
        };
        if rc < 0 {
            return rc as i64;
        }
        return 0;
    }
    /* 路径形态。属性修改要 per-mount 表（没有），但传播属性不需要。 */
    if attr_set != 0 || attr_clr != 0 {
        return -EOPNOTSUPP;
    }
    if propagation == 0 {
        return 0;
    }
    let prop: u32 = match propagation {
        0x100000 => 1, /* MS_SHARED */
        0x080000 => 2, /* MS_SLAVE */
        0x040000 => 0, /* MS_PRIVATE */
        0x020000 => 3, /* MS_UNBINDABLE */
        _ => return -EINVAL,
    };
    let mut mpath = [0u8; AT_PATH_MAX];
    let rc = unsafe { at_resolve(dfd, path_ptr, &mut mpath) };
    if rc < 0 {
        return rc;
    }
    let rc = unsafe { wenkernel_vfs_set_propagation(mpath.as_ptr(), prop, recursive) };
    if rc < 0 { rc as i64 } else { 0 }
}
/* ---- M15 第十五批：io_uring 最小可用面（425-427）。
 * 内核没有异步执行上下文：`enter` 在调用者上下文里把 SQ 里的请求同步跑完
 * 并把结果写成 CQE，所以对用户可见的语义是「提交即完成」。ring 页必须先
 * mmap（offset 0 / 0x8000000 / 0x10000000）映射进地址空间，否则 enter 返
 * -EINVAL（防用户态拿一个永远没人写的 head/tail 空转）。 */

fn sys_io_uring_setup(entries: u64, params_ptr: u64) -> i64 {
    if params_ptr == 0 {
        return -EFAULT;
    }
    let mut params = [0u8; IO_URING_PARAMS_SIZE];
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_iouring_create(entries as u32, params.as_mut_ptr(), &mut fd) };
    if rc < 0 {
        return rc as i64;
    }
    if !unsafe { copy_to_user(params_ptr as *mut u8, params.as_ptr(), IO_URING_PARAMS_SIZE) } {
        /* 回填失败就把刚分的 fd 关掉，避免在这张 32 项的表里留垃圾。 */
        unsafe { wenkernel_vfs_close(fd as i64) };
        return -EFAULT;
    }
    fd as i64
}

fn sys_io_uring_enter(fd: u64, to_submit: u64, min_complete: u64, flags: u64) -> i64 {
    unsafe {
        wenkernel_vfs_iouring_enter(fd as i64, to_submit as u32, min_complete as u32, flags as u32)
            as i64
    }
}

fn sys_io_uring_register(fd: u64, opcode: u64, arg: u64, nr: u64) -> i64 {
    unsafe {
        wenkernel_vfs_iouring_register(fd as i64, opcode as u32, arg as *const u8, nr as u32) as i64
    }
}

/* ---- M15 第十七批：Linux AIO（206-210）与 io_pgetevents(333）。
 *
 * 内核没有异步执行上下文：`io_submit` 在调用者上下文里把每个 iocb 同步做
 * 完，结果直接压进 C++ 侧（kernel/fs/aio.cpp）的完成环，所以对用户可见的
 * 语义是「提交即完成」；`io_getevents` 只是取环里已有的事件，未满足
 * `min_nr` 时用「让出 + 信号打断 + deadline」循环等待（与 socket/IPC 同一
 * 套等待模型）。`aio_context_t` 不是 fd，不经过 VFS 的 fd 表与 FileKind。
 *
 * 偏差（与 kernel/fs/aio.h 的清单一致）：只支持 PREAD/PWRITE/FSYNC/
 * FDSYNC/PREADV/PWRITEV/NOOP，iovec 单条最多 8 段（Linux 是 1024）；
 * `io_cancel` 恒 -EINVAL；`io_pgetevents` 的 sigmask 被忽略（只校验
 * sigsetsize），临时信号屏蔽不生效。 */

/// uapi `struct iocb` 的前 64 字节（用户态布局，逐字段镜像）。
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct AioIocbUapi {
    data: u64,
    key: u32,
    rw_flags: u32,
    opcode: u16,
    reqprio: i16,
    fildes: u32,
    buf: u64,
    nbytes: u64,
    offset: i64,
    reserved2: u64,
    flags: u32,
    resfd: u32,
}

/// 交给 C++ 的完整 iocb：uapi 前缀 + 内核私有尾（与 kernel/fs/aio.h 同布局）。
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct AioIocb {
    uapi: AioIocbUapi,
    user_ptr: u64,
    nsegs: u32,
    pad0: u32,
    segs: [[u64; 2]; AIO_MAX_IOVECS],
}

const AIO_OP_PREADV: u16 = 7;
const AIO_OP_PWRITEV: u16 = 8;

const _: () = assert!(core::mem::size_of::<AioIocbUapi>() == AIO_IOCB_SIZE);
const _: () = assert!(
    core::mem::size_of::<AioIocb>() == AIO_IOCB_SIZE + 8 + 4 + 4 + AIO_MAX_IOVECS * 16
);

/// 把一条用户 iocb（64 字节）拷进内核结构；PREADV/PWRITEV 额外把 iovec 数组
/// 展开进私有尾（最多 8 段）。段数非法时置 `nsegs = 0`，由 C++ 侧回一条
/// `-EINVAL` 的事件结果 —— 与 Linux「坏 iocb 不阻断整批提交、只影响自身」
/// 的行为一致。
fn aio_fetch_iocb(user_ptr: u64) -> Result<AioIocb, i64> {
    let mut raw = [0u8; AIO_IOCB_SIZE];
    if !unsafe { copy_from_user(raw.as_mut_ptr(), user_ptr as *const u8, AIO_IOCB_SIZE) } {
        return Err(-EFAULT);
    }
    let uapi: AioIocbUapi = unsafe { core::ptr::read_unaligned(raw.as_ptr().cast()) };
    let mut q = AioIocb {
        uapi,
        user_ptr,
        nsegs: 0,
        pad0: 0,
        segs: [[0u64; 2]; AIO_MAX_IOVECS],
    };
    if uapi.opcode == AIO_OP_PREADV || uapi.opcode == AIO_OP_PWRITEV {
        let cnt = uapi.nbytes; /* 向量操作里 aio_nbytes 是 iovcnt */
        if cnt == 0 || cnt > AIO_MAX_IOVECS as u64 || uapi.buf == 0 {
            return Ok(q); /* nsegs 保持 0 → C++ 回 -EINVAL 事件 */
        }
        let n = (cnt as usize) * 16;
        let mut iov = [0u8; AIO_MAX_IOVECS * 16];
        if !unsafe { copy_from_user(iov.as_mut_ptr(), uapi.buf as *const u8, n) } {
            return Err(-EFAULT);
        }
        for i in 0..cnt as usize {
            q.segs[i][0] = buf_u64(&iov, i * 16); /* iov_base */
            q.segs[i][1] = buf_u64(&iov, i * 16 + 8); /* iov_len */
        }
        q.nsegs = cnt as u32;
    }
    Ok(q)
}

/// `io_setup(2)`（206）：`*ctxp` 必须由调用者清零（与 Linux 一致，防句柄
/// 复用），成功时把句柄写回用户内存。
fn sys_io_setup(nr_events: u64, ctxp: u64) -> i64 {
    if ctxp == 0 {
        return -EFAULT;
    }
    let mut cur = [0u8; 8];
    if !unsafe { copy_from_user(cur.as_mut_ptr(), ctxp as *const u8, 8) } {
        return -EFAULT;
    }
    if buf_u64(&cur, 0) != 0 {
        return -EINVAL;
    }
    let nr = if nr_events > AIO_MAX_EVENTS as u64 {
        AIO_MAX_EVENTS as u32
    } else {
        nr_events as u32
    };
    let mut ctx: u64 = 0;
    let rc = unsafe { wenkernel_aio_setup(nr, &mut ctx) };
    if rc < 0 {
        return rc as i64;
    }
    let bytes = ctx.to_ne_bytes();
    if !unsafe { copy_to_user(ctxp as *mut u8, bytes.as_ptr(), 8) } {
        unsafe { wenkernel_aio_destroy(ctx) }; /* 回填失败就地回收，别留死上下文 */
        return -EFAULT;
    }
    0
}

/// `io_destroy(2)`（207）。
fn sys_io_destroy(ctx: u64) -> i64 {
    let rc = unsafe { wenkernel_aio_destroy(ctx) };
    if rc < 0 { rc as i64 } else { 0 }
}

/// `io_submit(2)`（208）：逐条拷 iocb → 交给 C++ 同步执行并压完成环。
/// 返回真提交条数；一条都没进去时回 C++ 的负 errno（坏上下文 -EINVAL、
/// 环满 -EAGAIN）。中途拷失败则返回已提交条数（Linux 同样只报部分成功）。
fn sys_io_submit(ctx: u64, nr: u64, iocbpp: u64) -> i64 {
    if nr == 0 || nr > AIO_MAX_SUBMIT as u64 {
        return -EINVAL;
    }
    if iocbpp == 0 {
        return -EFAULT;
    }
    let mut submitted: i64 = 0;
    for i in 0..nr {
        let mut ptrb = [0u8; 8];
        let slot = iocbpp.wrapping_add(i * 8);
        if !unsafe { copy_from_user(ptrb.as_mut_ptr(), slot as *const u8, 8) } {
            return if submitted > 0 { submitted } else { -EFAULT };
        }
        let up = buf_u64(&ptrb, 0);
        if up == 0 {
            return if submitted > 0 { submitted } else { -EFAULT };
        }
        let q = match aio_fetch_iocb(up) {
            Ok(q) => q,
            Err(e) => return if submitted > 0 { submitted } else { e },
        };
        let rc = unsafe { wenkernel_aio_submit(ctx, 1, (&q as *const AioIocb).cast::<u8>()) };
        if rc < 0 {
            return if submitted > 0 { submitted } else { rc as i64 };
        }
        submitted += rc as i64;
    }
    submitted
}

/// `io_cancel(2)`（209）：提交即完成，取消时请求必然已不在队列里，因此恒回
/// -EINVAL（这正是 Linux 对「没有可取消请求」的回答）。
fn sys_io_cancel(ctx: u64, iocb_ptr: u64, result: u64) -> i64 {
    if iocb_ptr == 0 {
        return -EINVAL;
    }
    let mut ev = [0u8; AIO_EVENT_SIZE];
    let rc = unsafe { wenkernel_aio_cancel(ctx, iocb_ptr, ev.as_mut_ptr()) };
    if rc < 0 {
        return rc as i64;
    }
    if result != 0 && !unsafe { copy_to_user(result as *mut u8, ev.as_ptr(), AIO_EVENT_SIZE) } {
        return -EFAULT;
    }
    0
}

/// io_getevents / io_pgetevents 的共用等待：先在完成环里取，凑够 `min_nr`
/// 就回填用户内存并返回条数；不够时「信号打断（-EINTR）→ deadline（返回已
/// 取条数，可能 0）→ 让出 CPU」，与 `recv_wait_poll` 同一语义。已取到的事
/// 件留在内核缓冲里继续累加，不会因为中途再等而丢失。
fn aio_wait_events(ctx: u64, min_nr: u64, nr: u64, events: u64, deadline: u64) -> i64 {
    if nr == 0 || nr > AIO_MAX_EVENTS as u64 {
        return -EINVAL;
    }
    if min_nr > nr {
        return -EINVAL;
    }
    if events == 0 {
        return -EFAULT;
    }
    let mut buf = [0u8; AIO_EVENT_SIZE * AIO_MAX_EVENTS];
    let mut have: usize = 0;
    loop {
        if have < nr as usize {
            let dst = unsafe { buf.as_mut_ptr().add(have * AIO_EVENT_SIZE) };
            let got = unsafe { wenkernel_aio_getevents(ctx, (nr as usize - have) as u32, dst) };
            if got < 0 {
                return got as i64;
            }
            have += got as usize;
        }
        if have as u64 >= min_nr {
            break;
        }
        /* 启动上下文（pid 0 = BSP idle，即 kmain）里没有别的上下文会往环里递事件：
         * 在这里无 timeout 地等下去就是永久自旋，日志只会停在上一行、既无异常也无
         * 锁诊断。2026-11-21 的 `[aio]` 自测正是死在 min_nr=1 + timeout=NULL 上。
         * 用户态语义不变（照旧等到事件或信号超时），内核上下文只取一次就返回。 */
        if unsafe { wenkernel_current_pid() } == 0 {
            break;
        }
        if unsafe { wenkernel_signal_deliverable() } != 0 {
            if have == 0 {
                return -EINTR;
            }
            break;
        }
        if deadline != 0 && unsafe { wenkernel_uptime_ticks() } >= deadline {
            break;
        }
        unsafe { wenkernel_task_sleep_ticks(1) };
    }
    if have == 0 {
        return 0; /* min_nr = 0 且无事件：Linux 回 0 而不是阻塞 */
    }
    if !unsafe { copy_to_user(events as *mut u8, buf.as_ptr(), have * AIO_EVENT_SIZE) } {
        return -EFAULT;
    }
    have as i64
}

/// `io_getevents(2)`（210）：`timeout` 是用户 `struct timespec`，NULL = 永久。
fn sys_io_getevents(ctx: u64, min_nr: u64, nr: u64, events: u64, timeout: u64) -> i64 {
    let deadline = match timespec_to_deadline(timeout) {
        Ok(d) => d,
        Err(e) => return e,
    };
    aio_wait_events(ctx, min_nr, nr, events, deadline)
}

/// `io_pgetevents(2)`（333）：`usig` 指向 `struct __aio_sigset { sigset_t *
/// sigmask; size_t sigsetsize; }`（16 字节）。只校验 `sigsetsize == 8`，
/// 屏蔽字本身被忽略（偏差）。
fn sys_io_pgetevents(
    ctx: u64,
    min_nr: u64,
    nr: u64,
    events: u64,
    timeout: u64,
    usig: u64,
) -> i64 {
    if usig != 0 {
        let mut sig = [0u8; 16];
        if !unsafe { copy_from_user(sig.as_mut_ptr(), usig as *const u8, 16) } {
            return -EFAULT;
        }
        if buf_u64(&sig, 8) != 8 {
            return -EINVAL; /* 内核 sizeof(sigset_t) = 8 */
        }
    }
    let deadline = match timespec_to_deadline(timeout) {
        Ok(d) => d,
        Err(e) => return e,
    };
    aio_wait_events(ctx, min_nr, nr, events, deadline)
}

/// 自测辅助：按 uapi 布局拼一条 64 字节 iocb（偏移见 kernel/fs/aio.h）。
fn aio_selftest_iocb(
    opcode: u16,
    fildes: u32,
    buf: u64,
    nbytes: u64,
    offset: i64,
    data: u64,
) -> [u8; AIO_IOCB_SIZE] {
    let mut b = [0u8; AIO_IOCB_SIZE];
    b[0..8].copy_from_slice(&data.to_ne_bytes());
    b[16..18].copy_from_slice(&opcode.to_ne_bytes());
    b[20..24].copy_from_slice(&fildes.to_ne_bytes());
    b[24..32].copy_from_slice(&buf.to_ne_bytes());
    b[32..40].copy_from_slice(&nbytes.to_ne_bytes());
    b[40..48].copy_from_slice(&offset.to_ne_bytes());
    b
}

/// 从抓下来的 `struct io_event` 数组里按小端取字段（0=data 1=obj 2=res）。
fn aio_selftest_field(ev: &[u8], idx: usize, field: usize) -> i64 {
    buf_u64(ev, idx * AIO_EVENT_SIZE + field * 8) as i64
}

/// 内核自测 `[aio]`：走 `handle_linux` 全链（206-210/333），覆盖参数校验、
/// 事件结果（NOOP / 未知 opcode / 坏 fd）、真文件 PWRITE→PREAD 内容比对、
/// PWRITEV 向量路径、环满 -EAGAIN、以及 destroy/getevents 的坏句柄路径。
/// 全程用内核指针（`KernelSelftestGuard` 放行用户指针预检）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_aio_selftest() -> bool {
    let _guard = KernelSelftestGuard::enter();
    let mut ok = true;

    /* ---- 参数校验：nr=0、*ctxp 非 0、ctxp 为空 ---- */
    let mut ctx: u64 = 0;
    ok &= handle_linux(SYS_IO_SETUP, 0, (&mut ctx as *mut u64) as u64, 0, 0, 0, 0) == -EINVAL;
    let mut dirty: u64 = 0x1234;
    ok &= handle_linux(SYS_IO_SETUP, 8, (&mut dirty as *mut u64) as u64, 0, 0, 0, 0) == -EINVAL;
    ok &= handle_linux(SYS_IO_SETUP, 8, 0, 0, 0, 0, 0) == -EFAULT;
    let setup = handle_linux(SYS_IO_SETUP, 8, (&mut ctx as *mut u64) as u64, 0, 0, 0, 0);
    ok &= setup == 0 && ctx != 0;

    /* 取事件缓冲（内核内存，最大 8 条）。 */
    let mut ev = [0u8; AIO_EVENT_SIZE * 8];

    /* ---- NOOP：data 回显，res=0 ---- */
    let noop = aio_selftest_iocb(6, 0, 0, 0, -1, 0xA1);
    let p_noop = [noop.as_ptr() as u64];
    let n = handle_linux(SYS_IO_SUBMIT, ctx, 1, p_noop.as_ptr() as u64, 0, 0, 0);
    ok &= n == 1;
    let g = handle_linux(SYS_IO_GETEVENTS, ctx, 1, 8, ev.as_mut_ptr() as u64, 0, 0);
    ok &= g == 1;
    ok &= aio_selftest_field(&ev, 0, 0) == 0xA1; /* data 回显 */
    ok &= aio_selftest_field(&ev, 0, 2) == 0; /* res = 0 */
    ok &= aio_selftest_field(&ev, 0, 1) == noop.as_ptr() as i64; /* obj = iocb 用户地址 */

    /* ---- 未知 opcode：事件 res = -EOPNOTSUPP（不整批失败） ---- */
    let unk = aio_selftest_iocb(200, 0, 0, 0, -1, 0xA2);
    let p_unk = [unk.as_ptr() as u64];
    let n = handle_linux(SYS_IO_SUBMIT, ctx, 1, p_unk.as_ptr() as u64, 0, 0, 0);
    ok &= n == 1;
    let g = handle_linux(SYS_IO_GETEVENTS, ctx, 1, 8, ev.as_mut_ptr() as u64, 0, 0);
    ok &= g == 1 && aio_selftest_field(&ev, 0, 2) == -EOPNOTSUPP;

    /* ---- 坏 fd 的 PREAD：事件 res = -EBADF ---- */
    let mut rbuf = [0u8; 16];
    let bad = aio_selftest_iocb(
        0,
        9999,
        rbuf.as_mut_ptr() as u64,
        16,
        0,
        0xA3,
    );
    let p_bad = [bad.as_ptr() as u64];
    let n = handle_linux(SYS_IO_SUBMIT, ctx, 1, p_bad.as_ptr() as u64, 0, 0, 0);
    ok &= n == 1;
    let g = handle_linux(SYS_IO_GETEVENTS, ctx, 1, 8, ev.as_mut_ptr() as u64, 0, 0);
    ok &= g == 1 && aio_selftest_field(&ev, 0, 2) == -EBADF;

    /* ---- min_nr = 0 且环空：立刻回 0（不阻塞） ---- */
    let g0 = handle_linux(SYS_IO_GETEVENTS, ctx, 0, 8, ev.as_mut_ptr() as u64, 0, 0);
    ok &= g0 == 0;

    /* ---- 参数校验：nr 越界、min_nr > nr、events 为空 ---- */
    ok &= handle_linux(SYS_IO_GETEVENTS, ctx, 1, 0, ev.as_mut_ptr() as u64, 0, 0) == -EINVAL;
    ok &= handle_linux(SYS_IO_GETEVENTS, ctx, 8, 1, ev.as_mut_ptr() as u64, 0, 0) == -EINVAL;
    ok &= handle_linux(SYS_IO_GETEVENTS, ctx, 0, 8, 0, 0, 0) == -EFAULT;
    ok &= handle_linux(SYS_IO_SUBMIT, ctx, 0, p_noop.as_ptr() as u64, 0, 0, 0) == -EINVAL;
    ok &= handle_linux(SYS_IO_SUBMIT, ctx, 1, 0, 0, 0, 0) == -EFAULT;

    /* ---- 真文件：PWRITE 后 PREAD 读回，逐字节比对 ---- */
    let path = b"/aio.txt\0";
    let fd = handle_linux(
        SYS_OPENAT,
        AT_FDCWD,
        path.as_ptr() as u64,
        O_CREAT | O_RDWR,
        0,
        0,
        0,
    );
    if fd < 0 {
        /* 根 fs 只读（非 tmpfs）时文件类用例整体跳过，不影响其余判定。 */
    } else {
        let data = b"aio-pwrite";
        let w = aio_selftest_iocb(1, fd as u32, data.as_ptr() as u64, data.len() as u64, 0, 0xB1);
        let p_w = [w.as_ptr() as u64];
        let n = handle_linux(SYS_IO_SUBMIT, ctx, 1, p_w.as_ptr() as u64, 0, 0, 0);
        ok &= n == 1;
        let g = handle_linux(SYS_IO_GETEVENTS, ctx, 1, 8, ev.as_mut_ptr() as u64, 0, 0);
        ok &= g == 1 && aio_selftest_field(&ev, 0, 2) == data.len() as i64;

        let mut rd = [0u8; 16];
        let r = aio_selftest_iocb(0, fd as u32, rd.as_mut_ptr() as u64, 16, 0, 0xB2);
        let p_r = [r.as_ptr() as u64];
        let n = handle_linux(SYS_IO_SUBMIT, ctx, 1, p_r.as_ptr() as u64, 0, 0, 0);
        ok &= n == 1;
        let g = handle_linux(SYS_IO_GETEVENTS, ctx, 1, 8, ev.as_mut_ptr() as u64, 0, 0);
        ok &= g == 1 && aio_selftest_field(&ev, 0, 2) == data.len() as i64;
        ok &= &rd[..data.len()] == &data[..];

        /* ---- PWRITEV 两段向量写在偏移 16 上，再 PREAD 校验 ---- */
        let v1 = b"vec-aaa";
        let v2 = b"vec-bbb";
        let iov: [[u64; 2]; 2] = [
            [v1.as_ptr() as u64, v1.len() as u64],
            [v2.as_ptr() as u64, v2.len() as u64],
        ];
        let vw = aio_selftest_iocb(
            AIO_OP_PWRITEV,
            fd as u32,
            iov.as_ptr() as u64,
            2,
            16,
            0xB3,
        );
        let p_vw = [vw.as_ptr() as u64];
        let n = handle_linux(SYS_IO_SUBMIT, ctx, 1, p_vw.as_ptr() as u64, 0, 0, 0);
        ok &= n == 1;
        let g = handle_linux(SYS_IO_GETEVENTS, ctx, 1, 8, ev.as_mut_ptr() as u64, 0, 0);
        ok &= g == 1 && aio_selftest_field(&ev, 0, 2) == (v1.len() + v2.len()) as i64;

        let mut vr = [0u8; 32];
        let vr_iocb = aio_selftest_iocb(0, fd as u32, vr.as_mut_ptr() as u64, 14, 16, 0xB4);
        let p_vr = [vr_iocb.as_ptr() as u64];
        let n = handle_linux(SYS_IO_SUBMIT, ctx, 1, p_vr.as_ptr() as u64, 0, 0, 0);
        ok &= n == 1;
        let g = handle_linux(SYS_IO_GETEVENTS, ctx, 1, 8, ev.as_mut_ptr() as u64, 0, 0);
        ok &= g == 1 && aio_selftest_field(&ev, 0, 2) == 14;
        ok &= &vr[..7] == &v1[..] && &vr[7..14] == &v2[..];

        handle_linux(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        handle_linux(SYS_UNLINK, path.as_ptr() as u64, 0, 0, 0, 0, 0);
    }

    /* ---- 环容量 1：第二条挤不进去 → io_submit 回 1；环满再提交 -EAGAIN ---- */
    let mut ctx1: u64 = 0;
    let s1 = handle_linux(SYS_IO_SETUP, 1, (&mut ctx1 as *mut u64) as u64, 0, 0, 0, 0);
    ok &= s1 == 0 && ctx1 != 0;
    let a = aio_selftest_iocb(6, 0, 0, 0, -1, 0xC1);
    let b = aio_selftest_iocb(6, 0, 0, 0, -1, 0xC2);
    let p_ab = [a.as_ptr() as u64, b.as_ptr() as u64];
    let n = handle_linux(SYS_IO_SUBMIT, ctx1, 2, p_ab.as_ptr() as u64, 0, 0, 0);
    ok &= n == 1; /* 只进去一条 */
    let p_a = [a.as_ptr() as u64];
    let n = handle_linux(SYS_IO_SUBMIT, ctx1, 1, p_a.as_ptr() as u64, 0, 0, 0);
    ok &= n == -EAGAIN; /* 环仍被占着 */
    let g = handle_linux(SYS_IO_GETEVENTS, ctx1, 1, 1, ev.as_mut_ptr() as u64, 0, 0);
    ok &= g == 1 && aio_selftest_field(&ev, 0, 0) == 0xC1;
    let n = handle_linux(SYS_IO_SUBMIT, ctx1, 1, p_a.as_ptr() as u64, 0, 0, 0);
    ok &= n == 1; /* 腾出槽位后又能提交 */
    let g = handle_linux(SYS_IO_GETEVENTS, ctx1, 1, 1, ev.as_mut_ptr() as u64, 0, 0);
    ok &= g == 1 && aio_selftest_field(&ev, 0, 0) == 0xC1;

    /* ---- io_pgetevents：带合法 sigset 描述符取走一条事件 ---- */
    /* 上一条事件已在前面被取走，环里现在是空的；这里必须先重新提交一条，
     * 否则 min_nr=1 的 pget 在 Linux 语义下就是「永久等待」（启动上下文里
     * 没有任何东西会再产生事件）。 */
    let n = handle_linux(SYS_IO_SUBMIT, ctx1, 1, p_a.as_ptr() as u64, 0, 0, 0);
    ok &= n == 1;
    let sigdesc: [u64; 2] = [0, 8];
    let pget = handle_linux(
        SYS_IO_PGETEVENTS,
        ctx1,
        1,
        1,
        ev.as_mut_ptr() as u64,
        0,
        sigdesc.as_ptr() as u64,
    );
    ok &= pget == 1 && aio_selftest_field(&ev, 0, 0) == 0xC1;
    /* sigsetsize 不是 8 → -EINVAL */
    let badsig: [u64; 2] = [0, 4];
    let pbad = handle_linux(
        SYS_IO_PGETEVENTS,
        ctx1,
        1,
        1,
        ev.as_mut_ptr() as u64,
        0,
        badsig.as_ptr() as u64,
    );
    ok &= pbad == -EINVAL;

    /* ---- io_cancel：恒 -EINVAL（提交即完成，无可取消请求） ---- */
    ok &= handle_linux(SYS_IO_CANCEL, ctx1, a.as_ptr() as u64, ev.as_mut_ptr() as u64, 0, 0, 0)
        == -EINVAL;
    ok &= handle_linux(SYS_IO_CANCEL, 0xDEADu64, a.as_ptr() as u64, 0, 0, 0, 0) == -EINVAL;

    /* ---- destroy：成功一次，第二次 -EINVAL；坏句柄 -EINVAL ---- */
    ok &= handle_linux(SYS_IO_DESTROY, ctx1, 0, 0, 0, 0, 0) == 0;
    ok &= handle_linux(SYS_IO_DESTROY, ctx1, 0, 0, 0, 0, 0) == -EINVAL;
    ok &= handle_linux(SYS_IO_GETEVENTS, 0xDEADu64, 0, 8, ev.as_mut_ptr() as u64, 0, 0)
        == -EINVAL;
    ok &= handle_linux(SYS_IO_DESTROY, ctx, 0, 0, 0, 0, 0) == 0;

    ok
}

/* ---- M15 第十六批：move_pages(2) / process_madvise(2) / quotactl_fd(2) ----
 * 三个号此前都是 -ENOSYS。本内核只有单 NUMA 节点、也没有配额子系统：
 *   move_pages 做**真实查询**（逐地址按目标 mm 的页表判定页在/不在，状态数组
 *     写回节点号 0 或 -ENOENT），迁移类 flag 回 -EOPNOTSUPP（没有第二个节点）；
 *   process_madvise 把建议**真实施加**到 pidfd 指向的地址空间（复用 uspace 的
 *     madvise 全族语义，走 *_in 页表变体）；
 *   quotactl_fd 先校验 fd 有效再回 -EOPNOTSUPP——Linux 对不支持配额的文件系统
 *     也只有这一种回答，不是静默忽略。
 * 跨进程权限：目标不是当前进程时要求 CAP_SYS_NICE（与 Linux move_pages /
 * process_madvise 对异进程的权限要求一致）；没有跨核 TLB 击落（单核调度，
 * 被施动进程此刻不在 CPU 上）。 */

const MOVE_PAGES_MAX: u64 = 4096; /* 单次上限：防用户态把内核拖进长循环 */

fn sys_move_pages(
    pid: u64,
    count: u64,
    pages_ptr: u64,
    nodes_ptr: u64,
    status_ptr: u64,
    flags: u64,
) -> i64 {
    if flags != 0 {
        /* MPOL_MF_MOVE/MOVE_ALL 需要一个「迁到哪个节点」的目标；本内核只有一个
         * 节点，迁移等价于空操作，明确回不支持而不是假装成功。 */
        return -EOPNOTSUPP;
    }
    if nodes_ptr != 0 {
        return -EINVAL;
    }
    if count == 0 || count > MOVE_PAGES_MAX {
        return -EINVAL;
    }
    if pages_ptr == 0 || status_ptr == 0 {
        return -EFAULT;
    }
    let target: i64 = if pid == 0 {
        unsafe { wenkernel_current_pid() as i64 }
    } else {
        unsafe { wenkernel_ns_pid_global(pid) }
    };
    if target <= 0 {
        return -ESRCH;
    }
    const CAP_SYS_NICE: u32 = 23;
    let cur = unsafe { wenkernel_current_pid() } as i64;
    if target != cur && !has_effective_cap(CAP_SYS_NICE) {
        return -EPERM;
    }
    let mut found: i64 = 0;
    let mut i: u64 = 0;
    while i < count {
        let mut raw = [0u8; 8];
        if !unsafe {
            copy_from_user(raw.as_mut_ptr(), (pages_ptr + i * 8) as *const u8, 8)
        } {
            return -EFAULT;
        }
        let addr = u64::from_ne_bytes(raw);
        let mut node: i64 = 0;
        let rc = unsafe { wenkernel_uspace_page_node(target, addr, &mut node) };
        if rc < 0 {
            return rc;
        }
        let status: i32 = if rc == 1 {
            found += 1;
            node as i32
        } else {
            -(ENOENT as i32)
        };
        let bytes = status.to_ne_bytes();
        if !unsafe {
            copy_to_user((status_ptr + i * 4) as *mut u8, bytes.as_ptr(), 4)
        } {
            return -EFAULT;
        }
        i += 1;
    }
    /* 一页都没找到才是 -ENOENT（Linux 语义：部分缺失不影响成功返回）。 */
    if found == 0 {
        -ENOENT
    } else {
        0
    }
}

fn sys_process_madvise(pidfd: u64, iovec_ptr: u64, vlen: u64, advice: u64, flags: u64) -> i64 {
    if flags != 0 {
        return -EINVAL;
    }
    if vlen == 0 || vlen > IOV_MAX_SEGS {
        return -EINVAL;
    }
    if iovec_ptr == 0 {
        return -EFAULT;
    }
    let mut pid: i64 = -1;
    let rc = unsafe { wenkernel_vfs_pidfd_pid(pidfd as i64, &mut pid) };
    if rc < 0 {
        return rc;
    }
    if pid <= 0 {
        return -EBADF;
    }
    const CAP_SYS_NICE: u32 = 23;
    let cur = unsafe { wenkernel_current_pid() } as i64;
    if pid != cur && !has_effective_cap(CAP_SYS_NICE) {
        return -EPERM;
    }
    let mut total: i64 = 0;
    let mut i: u64 = 0;
    while i < vlen {
        let mut raw = [0u8; 16];
        if !unsafe {
            copy_from_user(raw.as_mut_ptr(), (iovec_ptr + i * 16) as *const u8, 16)
        } {
            return -EFAULT;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[0..8]);
        let base = u64::from_ne_bytes(b);
        b.copy_from_slice(&raw[8..16]);
        let len = u64::from_ne_bytes(b);
        if len != 0 {
            let rc = unsafe { wenkernel_uspace_madvise_in(pid, base, len, advice as i32) };
            if rc < 0 {
                /* Linux 也是「已经作用过的部分保留，直接回错误」（返回字节数
                 * 只在完整成功时才有意义）。 */
                return rc;
            }
            total += len as i64;
        }
        i += 1;
    }
    total
}

fn sys_quotactl_fd(fd: u64, cmd: u64, id: u64, addr: u64) -> i64 {
    let _ = (cmd, id, addr);
    let kind = unsafe { wenkernel_vfs_fd_kind(fd as i64) };
    if kind < 0 {
        return -EBADF;
    }
    /* 没有文件系统实现配额记账；Linux 对「不支持配额的 fs」同样回 EOPNOTSUPP。 */
    -EOPNOTSUPP
}

/* ---- M15 第四批：pidfd 族 ----
 * pidfd 本身只是一个带 pid 的只读事件源：poll 等目标退出、send_signal 转发
 * 信号、getfd 复制目标进程的 fd。目标 pid 在 pidfd_open 时就换算成内核全局
 * pid（命名空间的局部号只在这一层出现），所以 send_signal 不再过 ns 映射。 */

fn sys_pidfd_open(pid: u64, flags: u64) -> i64 {
    if flags & !PIDFD_NONBLOCK != 0 {
        return -EINVAL;
    }
    let g = unsafe { wenkernel_ns_pid_global(pid) };
    if g <= 0 {
        return -ESRCH;
    }
    let mut out: i32 = -1;
    let rc = unsafe { wenkernel_vfs_pidfd_open(g, flags as i32, &mut out) };
    if rc < 0 { rc as i64 } else { out as i64 }
}

fn sys_pidfd_getfd(pidfd: u64, target_fd: u64, flags: u64) -> i64 {
    /* Linux 目前只接受 flags == 0。 */
    if flags != 0 {
        return -EINVAL;
    }
    if (target_fd >> 32) != 0 {
        return -EBADF;
    }
    unsafe { wenkernel_vfs_pidfd_getfd(pidfd as i64, target_fd as i64) }
}

fn sys_pidfd_send_signal(pidfd: u64, sig: u64, info: u64, flags: u64) -> i64 {
    if flags != 0 {
        return -EINVAL;
    }
    if sig > 64 {
        /* Linux 对 >64 的信号号同样返 -EINVAL（sig==0 表示只做权限检查）。 */
        return -EINVAL;
    }
    let mut pid: i64 = -1;
    let rc = unsafe { wenkernel_vfs_pidfd_pid(pidfd as i64, &mut pid) };
    if rc < 0 {
        return rc;
    }
    if pid <= 0 {
        return -EBADF;
    }
    /* 偏差记录：内核只有 signal 号与来源 pid，没有 siginfo 通路，info 被忽略。 */
    let _ = info;
    unsafe { wenkernel_signal_kill(pid, sig as i64) }
}

/* ---- M15 第五批：syslog(2) ----
 * 读方向直通 klog 的 64 KiB 环形缓冲（dmesg 走的就是 SIZE_BUFFER + READ_ALL）。
 * 写方向（type >= 8，console 级别控制）与 CLOSE/OPEN 仍按 -EINVAL 拒绝。 */

fn sys_syslog(kind: u64, buf: u64, len: u64) -> i64 {
    match kind {
        SYSLOG_ACTION_SIZE_BUFFER => unsafe { wenkernel_klog_ring_capacity() as i64 },
        SYSLOG_ACTION_SIZE_UNREAD => unsafe { wenkernel_klog_ring_count() as i64 },
        SYSLOG_ACTION_CLEAR => {
            /* 单字节缓冲 + clear=1：读 1 字节换来整段清空，丢弃该字节。 */
            let mut scratch = [0u8; 1];
            unsafe { wenkernel_klog_ring_read(scratch.as_mut_ptr(), 1, 1) };
            0
        }
        SYSLOG_ACTION_READ | SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_READ_CLEAR => {
            if buf == 0 {
                return -EFAULT;
            }
            if len == 0 {
                return -EINVAL;
            }
            let cap = if len > SYSLOG_READ_MAX { SYSLOG_READ_MAX } else { len };
            let mut tmp = alloc::vec::Vec::new();
            tmp.resize(cap as usize, 0u8);
            let n = unsafe {
                wenkernel_klog_ring_read(
                    tmp.as_mut_ptr(),
                    cap,
                    if kind == SYSLOG_ACTION_READ_CLEAR { 1 } else { 0 },
                )
            };
            if n == 0 {
                return 0;
            }
            if !unsafe { copy_to_user(buf as *mut u8, tmp.as_ptr(), n as usize) } {
                return -EFAULT;
            }
            n as i64
        }
        _ => -EINVAL,
    }
}

/* ---- M15 batch 10：ptrace(101) ----
 *
 * 停止语义在内核侧（kernel/sched/signal.cpp 的 ptrace_pre_stop）：被跟踪任务
 * 在递送任何信号前先停下，把寄存器快照挂到 Task::ptrace_regs，然后阻塞；
 * tracer 用 wait4(WUNTRACED) 看到 WIFSTOPPED，读/改寄存器后用
 * PTRACE_CONT 恢复（data 里的信号决定注入哪个信号，0 表示抑制）。
 *
 * 明确不支持的（返回 -EOPNOTSUPP，已在 docs 记录）：SINGLESTEP（没有 #DB
 * 单步停止点）、SETOPTIONS/GETSIGINFO/SETSIGINFO/GETFPREGS 等扩展请求、
 * PTRACE_SYSCALL 的 syscall 停止（当前按 CONT 处理，不产生 syscall-trap）。 */
fn sys_ptrace(request: u64, pid: u64, addr: u64, data: u64) -> i64 {
    let target = pid as i64;
    match request {
        PTRACE_TRACEME => unsafe { wenkernel_ptrace_traceme() },
        PTRACE_ATTACH | PTRACE_SEIZE => unsafe {
            wenkernel_ptrace_attach(target, if request == PTRACE_SEIZE { 1 } else { 0 })
        },
        PTRACE_DETACH => unsafe { wenkernel_ptrace_detach(target, data as i64) },
        PTRACE_CONT | PTRACE_SYSCALL => unsafe { wenkernel_ptrace_resume(target, data as i64) },
        PTRACE_KILL => unsafe { wenkernel_ptrace_kill(target) },
        PTRACE_PEEKTEXT | PTRACE_PEEKDATA | PTRACE_PEEKUSR => {
            /* Linux 把读到的字当作返回值（负值可能与 errno 混淆，这是它的
             * 老毛病，glibc 的 PEEKDATA 包装也是这么处理的）。 */
            let mut word: u64 = 0;
            let rc = unsafe {
                wenkernel_uspace_peek(target, addr, &mut word as *mut u64 as *mut u8, 8)
            };
            if rc < 0 {
                return rc;
            }
            if rc != 8 {
                return -EIO;
            }
            word as i64
        }
        PTRACE_POKETEXT | PTRACE_POKEDATA | PTRACE_POKEUSR => {
            let word = data;
            let rc = unsafe {
                wenkernel_uspace_poke(target, addr, &word as *const u64 as *const u8, 8)
            };
            if rc < 0 {
                return rc;
            }
            if rc != 8 {
                return -EIO;
            }
            0
        }
        PTRACE_GETREGS => {
            if data == 0 {
                return -EFAULT;
            }
            let mut regs = [0u64; USER_REGS_COUNT];
            let rc = unsafe {
                wenkernel_ptrace_get_regs(target, regs.as_mut_ptr(), USER_REGS_COUNT as u64)
            };
            if rc < 0 {
                return rc;
            }
            if !unsafe {
                copy_to_user(
                    data as *mut u8,
                    regs.as_ptr() as *const u8,
                    USER_REGS_COUNT * 8,
                )
            } {
                return -EFAULT;
            }
            0
        }
        PTRACE_SETREGS => {
            if data == 0 {
                return -EFAULT;
            }
            let mut regs = [0u64; USER_REGS_COUNT];
            if !unsafe {
                copy_from_user(
                    regs.as_mut_ptr() as *mut u8,
                    data as *const u8,
                    USER_REGS_COUNT * 8,
                )
            } {
                return -EFAULT;
            }
            unsafe { wenkernel_ptrace_set_regs(target, regs.as_ptr(), USER_REGS_COUNT as u64) }
        }
        PTRACE_SINGLESTEP => {
            /* 单步需要 RFLAGS.TF 记账，并在下一条指令后把 #DB 转成 ptrace
             * 停止；本内核既没有 TF 记账也没有 #DB→停止通路，明确拒绝比
             * 假装单步安全。 */
            -EOPNOTSUPP
        }
        _ => -EOPNOTSUPP,
    }
}

/* ---- M15 第十一批：kcmp(312) / init_module(175) / delete_module(176) /
 * finit_module(313) / olduname(179) ----
 *
 * kcmp 的比较语义在 kernel/sched/task.cpp::wenkernel_kcmp 里（返回 0 表示两个
 * 任务持有同一个内核对象、1 表示不同、负 errno）。本内核没有 fs_struct 与
 * io_context，KCMP_FS / KCMP_SYSVSEM 退化为「同一线程组」，KCMP_IO 恒 0，
 * KCMP_EPOLL_TFD 因 epoll 项只记 fd 号、不记打开文件描述身份而返
 * -EOPNOTSUPP —— 这些偏差记在 docs/m10_compat.md。
 */
unsafe extern "C" {
    /// M29：CAP_SYS_MODULE 判定（kernel/init/modexport.cpp）。
    fn wenkernel_mod_cap_sys_module() -> bool;
}
fn sys_kcmp(pid1: u64, pid2: u64, type_: u64, idx1: u64, idx2: u64) -> i64 {
    if type_ > 7 {
        return -EINVAL;
    }
    if type_ == KCMP_FILE && (idx1 >= 32 || idx2 >= 32) {
        /* KCMP_FILE 的两个 idx 都是 fd 号，超出本内核的 32 项 fd 表即 -EBADF。 */
        return -EBADF;
    }
    unsafe { wenkernel_kcmp(pid1 as i64, pid2 as i64, type_ as i64, idx1, idx2) }
}

/// 拷取 Linux `init_module`/`finit_module` 的 uargs（"a=1 b=two"）。
/// 空指针 = 没有参数；串超过缓冲长度视为 E2BIG（与 Linux 的 1025 上限同量级）。
unsafe fn copy_module_args(params: u64) -> Result<[u8; 1024], i64> {
    let mut out = [0u8; 1024];
    if params == 0 {
        return Ok(out);
    }
    if !unsafe { copy_user_cstr_paged(params, &mut out) } {
        return Err(-EINVAL);
    }
    Ok(out)
}

/// 参数串在 NUL 之前的字节数。
fn module_args_len(args: &[u8; 1024]) -> usize {
    args.iter().position(|&b| b == 0).unwrap_or(args.len())
}

/// `init_module(2)`（175）：把用户态给出的模块镜像整块拷进内核再交给加载器。
/// 加载器自动识别自研格式（`wenkernel_module_meta`）与 Linux .ko
/// （`.modinfo`/`__this_module`/`init_module`），见 module.rs。
fn sys_init_module(image: u64, len: u64, params: u64) -> i64 {
    if !unsafe { wenkernel_mod_cap_sys_module() } {
        return -EPERM;
    }
    if image == 0 || len == 0 {
        return -EINVAL;
    }
    let n = len as usize;
    if n > MODULE_IMAGE_MAX {
        return -EFBIG;
    }
    let args = match unsafe { copy_module_args(params) } {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mut buf = alloc::vec::Vec::new();
    buf.resize(n, 0u8);
    if !unsafe { copy_from_user(buf.as_mut_ptr(), image as *const u8, n) } {
        return -EFAULT;
    }
    crate::module::wenkernel_module_load_params(
        buf.as_ptr(),
        len,
        args.as_ptr(),
        module_args_len(&args) as u64,
    )
}

/// `delete_module(2)`（176）：按名字卸载。flags 只认 `O_NONBLOCK`/`O_TRUNC`
/// （Linux 允许这两位；`O_TRUNC` 表示即使引用计数非零也强制卸载）。
fn sys_delete_module(name: u64, flags: u64) -> i64 {
    const O_NONBLOCK_MOD: u64 = 0o4000;
    const O_TRUNC_MOD: u64 = 0o1000;
    if !unsafe { wenkernel_mod_cap_sys_module() } {
        return -EPERM;
    }
    if name == 0 {
        return -EFAULT;
    }
    if flags & !(O_NONBLOCK_MOD | O_TRUNC_MOD) != 0 {
        return -EINVAL;
    }
    let mut buf = [0u8; 256];
    if !unsafe { copy_from_user(buf.as_mut_ptr(), name as *const u8, buf.len()) } {
        return -EFAULT;
    }
    /* 强制 NUL 结尾：用户串可能恰好占满缓冲而没有终止符。 */
    buf[255] = 0;
    /* M29：引用计数 > 1 表示模块仍被占用（get 未配对）；Linux 返回 -EBUSY。
     * O_TRUNC 是强制卸载标志，忽略占用。 */
    let rc = crate::module::wenkernel_module_refcount(buf.as_ptr());
    if rc < 0 {
        return -ENOENT;
    }
    if rc > 1 && flags & O_TRUNC_MOD == 0 {
        return -EBUSY;
    }
    crate::module::wenkernel_module_unload(buf.as_ptr()) as i64
}

/// `finit_module(2)`（313）：从已打开的 fd 读整块镜像再加载。
/// flags 只接受 IGNORE_MODVERSIONS(1)/IGNORE_VERMAGIC(2)——本内核本来就不校验
/// 版本；COMPRESSED_FILE(4) 未实现（不支持 .ko.xz/.ko.zst）。
fn sys_finit_module(fd: u64, params: u64, flags: u64) -> i64 {
    if !unsafe { wenkernel_mod_cap_sys_module() } {
        return -EPERM;
    }
    if flags & !0x3 != 0 {
        return -EINVAL;
    }
    let args = match unsafe { copy_module_args(params) } {
        Ok(a) => a,
        Err(e) => return e,
    };
    const SEEK_SET: i64 = 0;
    const SEEK_END: i64 = 2;
    let size = unsafe { wenkernel_vfs_lseek(fd as i64, 0, SEEK_END) };
    if size < 0 {
        return size;
    }
    if size == 0 {
        return -EINVAL;
    }
    if size as usize > MODULE_IMAGE_MAX {
        return -EFBIG;
    }
    let back = unsafe { wenkernel_vfs_lseek(fd as i64, 0, SEEK_SET) };
    if back < 0 {
        return back;
    }
    let mut buf = alloc::vec::Vec::new();
    buf.resize(size as usize, 0u8);
    let mut got = 0usize;
    while got < buf.len() {
        let n = unsafe {
            wenkernel_vfs_read(
                fd as i64,
                buf.as_mut_ptr().add(got),
                (buf.len() - got) as u64,
            )
        };
        if n < 0 {
            return n;
        }
        if n == 0 {
            break;
        }
        got += n as usize;
    }
    if got != buf.len() {
        return -EINVAL;
    }
    crate::module::wenkernel_module_load_params(
        buf.as_ptr(),
        size as u64,
        args.as_ptr(),
        module_args_len(&args) as u64,
    )
}
/* ---- M15 第九批：add_key(248) / request_key(249) / keyctl(250) ----'
 * 用户指针一律在这一层预检并拷贝成内核缓冲；C++ 侧只看到内核指针。
 * 偏差见 kernel/security/keyring.h 头注释。 */

fn sys_add_key(type_ptr: u64, desc_ptr: u64, payload: u64, plen: u64, ringid: u64) -> i64 {
    let mut ty = [0u8; 256];
    let mut de = [0u8; 256];
    if !unsafe { copy_path(type_ptr, &mut ty) } {
        return -EFAULT;
    }
    if !unsafe { copy_path(desc_ptr, &mut de) } {
        return -EFAULT;
    }
    if plen > KEY_PAYLOAD_MAX as u64 {
        return -EINVAL;
    }
    if plen > 0 && payload == 0 {
        return -EFAULT;
    }
    let mut pay = [0u8; KEY_PAYLOAD_MAX];
    if plen > 0 && !unsafe { copy_from_user(pay.as_mut_ptr(), payload as *const u8, plen as usize) } {
        return -EFAULT;
    }
    unsafe { wenkernel_key_add(ty.as_ptr(), de.as_ptr(), pay.as_ptr(), plen, ringid as u32 as i32 as i64) }
}

fn sys_request_key(type_ptr: u64, desc_ptr: u64, callout: u64, dest_ring: u64) -> i64 {
    let mut ty = [0u8; 256];
    let mut de = [0u8; 256];
    if !unsafe { copy_path(type_ptr, &mut ty) } {
        return -EFAULT;
    }
    if !unsafe { copy_path(desc_ptr, &mut de) } {
        return -EFAULT;
    }
    /* 没有 /sbin/request-key 上行调用：callout_info 记下但不使用。 */
    let _ = callout;
    unsafe { wenkernel_key_request(ty.as_ptr(), de.as_ptr(), dest_ring as u32 as i32 as i64) }
}

fn sys_keyctl(cmd: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let k2 = a2 as u32 as i32 as i64;
    let k3 = a3 as u32 as i32 as i64;
    let _ = a5;
    match cmd {
        KEYCTL_GET_KEYRING_ID => unsafe { wenkernel_keyctl_get_keyring_id(k2, a3 as i64) },
        KEYCTL_JOIN_SESSION_KEYRING => {
            if a2 == 0 {
                return unsafe { wenkernel_keyctl_join_session(core::ptr::null()) };
            }
            let mut name = [0u8; 256];
            if !unsafe { copy_path(a2, &mut name) } {
                return -EFAULT;
            }
            unsafe { wenkernel_keyctl_join_session(name.as_ptr()) }
        }
        KEYCTL_UPDATE => {
            if a4 > KEY_PAYLOAD_MAX as u64 {
                return -EINVAL;
            }
            if a4 > 0 && a3 == 0 {
                return -EFAULT;
            }
            let mut pay = [0u8; KEY_PAYLOAD_MAX];
            if a4 > 0 && !unsafe { copy_from_user(pay.as_mut_ptr(), a3 as *const u8, a4 as usize) } {
                return -EFAULT;
            }
            unsafe { wenkernel_keyctl_update(k2, pay.as_ptr(), a4) }
        }
        KEYCTL_REVOKE => unsafe { wenkernel_keyctl_revoke(k2) },
        KEYCTL_CHOWN => unsafe { wenkernel_keyctl_chown(k2, k3, a4 as u32 as i32 as i64) },
        KEYCTL_SETPERM => unsafe { wenkernel_keyctl_setperm(k2, k3) },
        KEYCTL_DESCRIBE => {
            let mut buf = [0u8; 160];
            let cap = if a4 > 160 { 160u64 } else { a4 };
            let n = unsafe { wenkernel_keyctl_describe(k2, buf.as_mut_ptr(), cap) };
            if n < 0 {
                return n;
            }
            if a3 == 0 || n == 0 {
                return n;
            }
            let m = if (n as u64) > cap { cap } else { n as u64 };
            if !unsafe { copy_to_user(a3 as *mut u8, buf.as_ptr(), m as usize) } {
                return -EFAULT;
            }
            m as i64
        }
        KEYCTL_CLEAR => unsafe { wenkernel_keyctl_clear(k2) },
        KEYCTL_LINK => unsafe { wenkernel_keyctl_link(k2, k3) },
        KEYCTL_UNLINK => unsafe { wenkernel_keyctl_unlink(k2, k3) },
        KEYCTL_SEARCH => {
            let mut ty = [0u8; 256];
            let mut de = [0u8; 256];
            if !unsafe { copy_path(a3, &mut ty) } {
                return -EFAULT;
            }
            if !unsafe { copy_path(a4, &mut de) } {
                return -EFAULT;
            }
            unsafe { wenkernel_keyctl_search(k2, ty.as_ptr(), de.as_ptr()) }
        }
        KEYCTL_READ => {
            let cap = if a4 > KEY_PAYLOAD_MAX as u64 { KEY_PAYLOAD_MAX as u64 } else { a4 };
            let mut buf = [0u8; KEY_PAYLOAD_MAX];
            let n = unsafe { wenkernel_keyctl_read(k2, buf.as_mut_ptr(), cap) };
            if n < 0 {
                return n;
            }
            if a3 == 0 || n == 0 {
                return n;
            }
            if !unsafe { copy_to_user(a3 as *mut u8, buf.as_ptr(), n as usize) } {
                return -EFAULT;
            }
            n
        }
        KEYCTL_INVALIDATE => unsafe { wenkernel_keyctl_invalidate(k2) },
        KEYCTL_GET_PERSISTENT => unsafe { wenkernel_keyctl_get_persistent(k2) },
        /* 没有可上报的扩展能力位（request-key 上行、DH 计算、超时都不支持）。 */
        KEYCTL_CAPABILITIES => 0,
        /* INSTANTIATE/NEGATE/REJECT/ASSUME_AUTHORITY 依赖上行调用；
         * SET_TIMEOUT/SESSION_TO_PARENT/GET_SECURITY/RESTRICT_KEYRING 未实现。 */
        12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 29 => -EOPNOTSUPP,
        _ => -EINVAL,
    }
}
/// VFS 侧 `fileobj_put` 回调：释放槽位并清空条目。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_syscall_epoll_release(slot: u64) {
    unsafe {
        if (slot as usize) < EPOLL_SLOTS {
            EPOLL_SLOT_USED[slot as usize] = false;
            for it in EPOLLS[slot as usize].iter_mut() {
                *it = EpollItem { used: false, fd: 0, events: 0, data: 0, et_ready: false };
            }
        }
    }
}

/// `epoll_create(2)`（213）/`epoll_create1(2)`（291）：epoll_create1 的
/// flags 只认 0 或 EPOLL_CLOEXEC（0x80000）。
const EPOLL_CLOEXEC: u64 = 0x80000;
fn sys_epoll_create(flags: u64) -> i64 {
    if flags & !EPOLL_CLOEXEC != 0 {
        return -EINVAL;
    }
    let fd = unsafe { wenkernel_vfs_epollfd_create() } as i64;
    if fd >= 0 && flags & EPOLL_CLOEXEC != 0 {
        let rc = unsafe { wenkernel_vfs_fd_set_cloexec(fd, 1) };
        if rc < 0 {
            unsafe { wenkernel_vfs_close(fd) };
            return rc;
        }
    }
    fd
}

/// `eventfd(2)`（284）/`eventfd2(2)`（290）：创建 64 位计数器 fd。
/// eventfd 只有 initval（flags=0）；eventfd2 额外接受 EFD_SEMAPHORE/
/// EFD_NONBLOCK/EFD_CLOEXEC，未知位由 C++ 侧返回 -EINVAL。
fn sys_eventfd(initval: u64, flags: u64) -> i64 {
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_eventfd(initval as u32, flags as u32, &mut fd) };
    if rc < 0 {
        rc as i64
    } else {
        if flags & EFD_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

/// `acct(2)`（163，M19）：name==NULL 关闭记账；否则把路径交给 C++ 侧校验
/// （CAP_SYS_PACCT、普通文件、O_APPEND 打开）。记录格式为 Linux acct_v3。
fn sys_acct(name: u64) -> i64 {
    if name == 0 {
        return unsafe { wenkernel_acct_enable(core::ptr::null()) };
    }
    let mut path = [0u8; 256];
    if !unsafe { copy_path(name, &mut path) } {
        return -EFAULT;
    }
    unsafe { wenkernel_acct_enable(path.as_ptr()) }
}

/// `userfaultfd(2)`（323，M18）：只接受 O_CLOEXEC/O_NONBLOCK，其余由 C++ 侧
/// 返 -EINVAL。缺页接管、消息环与 UFFDIO_* 全部在 kernel/mm/userfaultfd.cpp；
/// read(2) 取 32 字节 uffd_msg，ioctl 走 type 0xAA 私有命令字。
fn sys_userfaultfd(flags: u64) -> i64 {
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_userfaultfd(flags as u32, &mut fd) };
    if rc < 0 {
        rc as i64
    } else {
        if flags & O_CLOEXEC != 0 {
            let s = unsafe { wenkernel_vfs_fd_set_cloexec(fd as i64, 1) };
            if s < 0 {
                unsafe { wenkernel_vfs_close(fd as i64) };
                return s;
            }
        }
        fd as i64
    }
}

/// `epoll_ctl(2)`（233）：ADD/DEL/MOD。epfd 必须是 KIND_EPOLL fd。
fn sys_epoll_ctl(epfd: u64, op: u64, fd: u64, event: u64) -> i64 {
    let slot = match epoll_slot_of(epfd) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ev = match op {
        EPOLL_CTL_DEL => None,
        EPOLL_CTL_ADD | EPOLL_CTL_MOD => {
            let mut raw = [0u8; 12];
            if !user_range_ok(event, 12, false)
                || !unsafe { copy_from_user(raw.as_mut_ptr(), event as *const u8, 12) }
            {
                return -EFAULT;
            }
            Some(EpollEvent {
                events: u32::from_ne_bytes(raw[0..4].try_into().unwrap()),
                data: u64::from_ne_bytes(raw[4..12].try_into().unwrap()),
            })
        }
        _ => return -EINVAL,
    };
    unsafe {
        let table = &mut EPOLLS[slot as usize];
        match op {
            EPOLL_CTL_DEL => {
                for it in table.iter_mut() {
                    if it.used && it.fd as u64 == fd {
                        it.used = false;
                        return 0;
                    }
                }
                return -ENOENT;
            }
            EPOLL_CTL_ADD => {
                for it in table.iter_mut() {
                    if it.used && it.fd as u64 == fd {
                        return -EEXIST;
                    }
                }
                for it in table.iter_mut() {
                    if !it.used {
                        let ev = ev.unwrap();
                        *it = EpollItem { used: true, fd: fd as i32, events: ev.events, data: ev.data, et_ready: false };
                        return 0;
                    }
                }
                -ENOSPC
            }
            _ => {
                /* MOD */
                for it in table.iter_mut() {
                    if it.used && it.fd as u64 == fd {
                        let ev = ev.unwrap();
                        it.events = ev.events;
                        it.data = ev.data;
                        it.et_ready = false;
                        return 0;
                    }
                }
                -ENOENT
            }
        }
    }
}

/// 校验 epfd 是 KIND_EPOLL 且取回其槽位（fd 校验防跨类型复用串扰）。
/// Ok(槽位) / Err(负 errno)。
fn epoll_slot_of(epfd: u64) -> Result<usize, i64> {
    if epfd > i32::MAX as u64 {
        return Err(-EBADF);
    }
    let kind = unsafe { wenkernel_vfs_fd_kind(epfd as i64) };
    if kind != 5 {
        return Err(-EINVAL);
    }
    let sid = unsafe { wenkernel_vfs_epoll_slot(epfd as i64) };
    if sid < 0 || (sid as usize) >= EPOLL_SLOTS {
        return Err(-EINVAL);
    }
    Ok(sid as usize)
}

/// `epoll_wait(2)`（232）/`epoll_pwait(2)`（281，sigmask 忽略）。
fn sys_epoll_wait(epfd: u64, events: u64, maxevents: u64, timeout_ms: i64) -> i64 {
    if maxevents == 0 {
        return -EINVAL;
    }
    /* Linux 允许 maxevents 大于内核内部批量上限；本内核每槽最多 64 项，只回填
     * min(maxevents, EPOLL_ITEMS_PER_SLOT) 个，不能把大 maxevents 判 -EINVAL
     * （systemd sd-event 的 epoll_pwait2 固定按 80/128 传，否则主循环直接退出）。 */
    let want = maxevents.min(EPOLL_ITEMS_PER_SLOT as u64) as usize;
    if !user_range_ok(events, (want as u64) * 12, true) {
        return -EFAULT;
    }
    let slot = match epoll_slot_of(epfd) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let start = unsafe { wenkernel_uptime_ticks() };
    let freq = unsafe { wenkernel_timer_frequency() }.max(1);
    loop {
        /* M23：先推进网络栈（socket 无异步 wake 点），再记录世代号。
         * 顺序很关键——net_poll_once 内部会 signal 递增 gen，若在它之前
         * 记录 gen，下面的 block 会误判「有变化」而立即返回，退化成忙轮询。 */
        unsafe { wenkernel_net_poll_once() };
        let generation = unsafe { wenkernel_poll_gen() };
        let mut out = [EpollEvent { events: 0, data: 0 }; EPOLL_ITEMS_PER_SLOT];
        let mut hit_fd = [0i32; EPOLL_ITEMS_PER_SLOT];
        let mut hit_rev = [0u32; EPOLL_ITEMS_PER_SLOT];
        let mut n = 0usize;
        unsafe {
            let base = core::ptr::addr_of_mut!(EPOLLS[slot][0]);
            for idx in 0..EPOLL_ITEMS_PER_SLOT {
                let p = base.add(idx);
                if !(*p).used {
                    continue;
                }
                let it = *p;
                /* 兴趣位取 EPOLLIN/EPOLLOUT（位值与 POLL* 一致）。 */
                let interest = (it.events & (POLLIN as u32 | EPOLLOUT_MASK)) as i16;
                let revents = poll_one_depth(it.fd, interest, 0);
                let raw_ev = if revents & POLLNVAL != 0 {
                    EPOLLERR_MASK | EPOLLHUP_MASK
                } else if revents != 0 {
                    (revents as u32) & (it.events | EPOLLERR_MASK | EPOLLHUP_MASK)
                } else {
                    0
                };
                let is_et = (it.events & EPOLLET_MASK) != 0;
                if is_et {
                    if raw_ev == 0 {
                        (*p).et_ready = false;
                        continue;
                    }
                    /* 边沿触发：已交付过的就绪抑制，直到先观测到不就绪。 */
                    if it.et_ready {
                        continue;
                    }
                }
                if raw_ev == 0 {
                    continue;
                }
                out[n] = EpollEvent { events: raw_ev, data: it.data };
                hit_fd[n] = it.fd;
                hit_rev[n] = revents as u32;
                if is_et {
                    (*p).et_ready = true;
                }
                n += 1;
                if n >= want {
                    break;
                }
            }
        }
        if n > 0 || timeout_ms == 0 {
            if USYS_COUNT.load(Ordering::Relaxed) > 4000
                && EP_LOG_BUDGET.load(Ordering::Relaxed) > 0
            {
                let left = EP_LOG_BUDGET.fetch_sub(1, Ordering::Relaxed);
                if left > 0 && left != u64::MAX {
                    let mut lb = [0u8; 192];
                    let mut lp = 0usize;
                    fmt_str_into(&mut lb, &mut lp, b"[ep] seq=");
                    fmt_dec_into(&mut lb, &mut lp, USYS_COUNT.load(Ordering::Relaxed));
                    fmt_str_into(&mut lb, &mut lp, b" epfd=");
                    fmt_dec_into(&mut lb, &mut lp, epfd);
                    fmt_str_into(&mut lb, &mut lp, b" to=");
                    if timeout_ms < 0 {
                        fmt_str_into(&mut lb, &mut lp, b"inf");
                    } else {
                        fmt_dec_into(&mut lb, &mut lp, timeout_ms as u64);
                    }
                    fmt_str_into(&mut lb, &mut lp, b" n=");
                    fmt_dec_into(&mut lb, &mut lp, n as u64);
                    if n > 0 {
                        fmt_str_into(&mut lb, &mut lp, b" fd=");
                        fmt_dec_into(&mut lb, &mut lp, hit_fd[0] as u64);
                        fmt_str_into(&mut lb, &mut lp, b" kind=");
                        let kind = unsafe { wenkernel_vfs_fd_kind(hit_fd[0] as i64) };
                        fmt_dec_into(&mut lb, &mut lp, kind as u64);
                        let mut pb = [0u8; 64];
                        let ln = unsafe { wenkernel_vfs_fd_link(hit_fd[0] as i64, pb.as_mut_ptr(), pb.len() as u64) };
                        if ln > 0 {
                            let end = (ln as usize).min(pb.len());
                            let end = if end > 0 && pb[end - 1] == 0 { end - 1 } else { end };
                            fmt_str_into(&mut lb, &mut lp, b" link=");
                            fmt_str_into(&mut lb, &mut lp, &pb[..end]);
                        }
                        fmt_str_into(&mut lb, &mut lp, b" ev=");
                        fmt_hex_into(&mut lb, &mut lp, out[0].events as u64);
                        fmt_str_into(&mut lb, &mut lp, b" rev=");
                        fmt_hex_into(&mut lb, &mut lp, hit_rev[0] as u64);
                        fmt_str_into(&mut lb, &mut lp, b" data=");
                        fmt_hex_into(&mut lb, &mut lp, out[0].data);
                    }
                    fmt_str_into(&mut lb, &mut lp, b"\r\n");
                    unsafe { serial_write(lb.as_ptr(), lp) };
                }
            }
            for i in 0..n {
                let addr = match events.checked_add((i * 12) as u64) {
                    Some(v) => v,
                    None => return -EFAULT,
                };
                let mut raw = [0u8; 12];
                raw[0..4].copy_from_slice(&out[i].events.to_ne_bytes());
                raw[4..12].copy_from_slice(&out[i].data.to_ne_bytes());
                if !unsafe { copy_to_user(addr as *mut u8, raw.as_ptr(), 12) } {
                    return -EFAULT;
                }
            }
            return n as i64;
        }
        if timeout_ms > 0 {
            let elapsed = unsafe { wenkernel_uptime_ticks() }.wrapping_sub(start);
            if elapsed.saturating_mul(1000) >= (timeout_ms as u64).saturating_mul(freq) {
                return 0;
            }
        }
        /* M23：阻塞等任意 fd 状态变化（pipe/tty/pty/socket 的 signal 会递增
         * gen 并唤醒）；gen 未变则睡至多 1 tick 后重扫（socket 兜底）。
         * 「比对 gen + 入队」在 C++ 关中断区内完成，不会丢失唤醒。 */
        let rc = unsafe { wenkernel_poll_block(generation, 1) };
        if rc < 0 {
            return rc; /* -EINTR */
        }
    }
}

/// `uname(2)`：填充 6×65 字节的 `struct utsname`（字段与 `/proc/version` 对齐）。
/// M12：nodename/domainname 取自当前 UTS 命名空间（未 unshare 时仍是内核默认值）。
fn sys_uname(buf: u64) -> i64 {
    if buf == 0 {
        return -EFAULT;
    }
    const FIELDS: [&[u8]; 6] = [
        b"Linux",
        b"wenkernel",
        b"7.2.0-wenkernel",
        b"#1 SMP PREEMPT_DYNAMIC WenKernel 1.0.0",
        b"x86_64",
        b"(none)",
    ];
    let mut u = [0u8; 390];
    for (i, f) in FIELDS.iter().enumerate() {
        let n = f.len().min(64);
        u[i * 65..i * 65 + n].copy_from_slice(&f[..n]);
    }
    /* 第 1 字段 nodename、第 5 字段 domainname 由 UTS 命名空间决定；
     * 桥写入不含 NUL，剩余字节保持 0。 */
    for (field, slot) in [(0i32, 1usize), (1i32, 5usize)] {
        let mut tmp = [0u8; 65];
        let n = unsafe { wenkernel_ns_uname_field(field, tmp.as_mut_ptr(), 65) };
        if n > 0 {
            let n = (n as usize).min(64);
            /* 先整字段清零再覆盖：UTS 名字可能比 FIELDS 默认值短，
             * 直接覆盖会在字段尾部残留旧字节（例如默认 nodename 与
             * 命名空间名字长度不同时），登录提示会出现多余字符。 */
            u[slot * 65..slot * 65 + 65].fill(0);
            u[slot * 65..slot * 65 + n].copy_from_slice(&tmp[..n]);
        }
    }
    if unsafe { copy_to_user(buf as *mut u8, u.as_ptr(), u.len()) } {
        0
    } else {
        -EFAULT
    }
}

/* ---------------------------------------------------------------------------
 * M10.23：Linux x86_64 权威号表全量补缺（分类见常量区注释）。
 * 本区段只放「真实实现」；忽略/-EPERM/-ENOSYS 桩直接在 handle_linux 表臂。
 * ------------------------------------------------------------------------- */

/// `pwrite64(2)`（18）：pread64 的写镜像——从用户缓冲写入 fd 的 offset，
/// 不改变文件游标（保存/恢复模式与 sys_pread64 完全对称）。
fn sys_pwrite64(fd: u64, buf: u64, count: u64, offset: u64) -> i64 {
    if offset > i64::MAX as u64 {
        return -EINVAL;
    }
    if count == 0 {
        return 0;
    }
    if buf == 0 {
        return -EFAULT;
    }
    let saved = unsafe { wenkernel_vfs_file_getoff(fd as i64) };
    let mut total: u64 = 0;
    let mut chunk = [0u8; 4096];
    while total < count {
        let want = core::cmp::min(count - total, chunk.len() as u64) as usize;
        let current_offset = match offset.checked_add(total) {
            Some(v) if v <= i64::MAX as u64 => v,
            _ => {
                unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
                return if total > 0 { total as i64 } else { -EINVAL };
            }
        };
        if !unsafe { copy_from_user(chunk.as_mut_ptr(), (buf + total) as *const u8, want) } {
            unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
            return -EFAULT;
        }
        let n = unsafe { fd_write_at(fd, current_offset, &chunk[..want]) };
        if n < 0 {
            unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
            return if total > 0 { total as i64 } else { n };
        }
        if n == 0 {
            break;
        }
        total += n as u64;
        if (n as u64) < want as u64 {
            break;
        }
    }
    unsafe { wenkernel_vfs_file_setoff(fd as i64, saved) };
    total as i64
}

/// `creat(2)`（85）：等价 `openat(dirfd, path, O_CREAT|O_WRONLY|O_TRUNC, mode)`。
fn sys_creat(path: u64, mode: u64) -> i64 {
    let mut pb = [0u8; 256];
    if !unsafe { copy_path(path, &mut pb) } {
        return -EFAULT;
    }
    let mode = mode & !(current_umask() as u64);
    unsafe { wenkernel_vfs_open(pb.as_ptr(), O_CREAT | O_WRONLY | O_TRUNC, mode) }
}

/// `times(2)`（100）：回填 32B `struct tms`（4×clock_t=8B：utime/stime/
/// cutime/cstime）。utime 取当前任务 cpu_ticks 换算为 USER_HZ(100) 滴答，
/// stime/cutime/cstime 为 0（无内核态/子进程 CPU 记账）；返回值是自 boot 的
/// USER_HZ 滴答数。
fn sys_times(tms: u64) -> i64 {
    const USER_HZ: u128 = 100;
    let freq = unsafe { wenkernel_timer_frequency() } as u128;
    let uptime = unsafe { wenkernel_uptime_ticks() } as u128;
    let uptime_user = if freq > 0 { uptime * USER_HZ / freq } else { 0 };
    let mut utime: u64 = 0;
    if tms != 0 {
        let mut ppid = 0i64;
        let mut ticks = 0i64;
        let mut name = [0u8; 16];
        if unsafe {
            wenkernel_proc_task_stat(
                wenkernel_current_pid() as u32,
                &mut ppid as *mut i64,
                &mut ticks as *mut i64,
                name.as_mut_ptr(),
                name.len() as u32,
            )
        } == 0
            && ticks > 0
            && freq > 0
        {
            utime = ((ticks as u128) * USER_HZ / freq) as u64;
        }
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&utime.to_ne_bytes());
        if !unsafe { copy_to_user(tms as *mut u8, b.as_ptr(), b.len()) } {
            return -EFAULT;
        }
    }
    uptime_user as i64
}

/// `getpgrp(2)`（111）。M10.33 起返回调用者真实进程组 id（`Task.pgid`），
/// 不再是自身 tgid 近似。
fn sys_getpgrp() -> i64 {
    unsafe { wenkernel_task_pgid() as i64 }
}

/// `getsid(2)`（124）。M10.33 起查真实会话：pid 为 0 取自身，否则按线程组
/// id 查找，无任务 → -ESRCH（C 桥任务池扫描）。
fn sys_getsid(pid: u64) -> i64 {
    unsafe { wenkernel_task_get_sid_of(pid as i64) }
}

/// `setfsuid(2)`（122）/ `setfsgid(2)`（123）。M13 起有真实的 fsuid/fsgid；
/// 按 Linux 权限语义：仅当新值等于当前 real/effective/saved(本内核取 effective)/
/// 当前 fsuid 之一，或调用者持有 CAP_SETUID/CAP_SETGID 时才真正切换，否则
/// 静默不改；始终返回**旧的** fsuid/fsgid。
fn sys_setfsuid(uid: u64) -> i64 {
    const CAP_SETUID: u32 = 7;
    let (ruid, _, euid, _) = current_ids();
    let (old, _) = current_fsuid_fsgid();
    let new = uid as u32;
    if new == ruid || new == euid || new == old || has_effective_cap(CAP_SETUID) {
        unsafe { wenkernel_sec_set_fsuid(new) as i64 }
    } else {
        old as i64
    }
}

fn sys_setfsgid(gid: u64) -> i64 {
    const CAP_SETGID: u32 = 6;
    let (_, rgid, _, egid) = current_ids();
    let (_, old) = current_fsuid_fsgid();
    let new = gid as u32;
    if new == rgid || new == egid || new == old || has_effective_cap(CAP_SETGID) {
        unsafe { wenkernel_sec_set_fsgid(new) as i64 }
    } else {
        old as i64
    }
}

/* ======================= M13：安全子系统系统调用 ======================= */

/// `_LINUX_CAPABILITY_VERSION_*`；v3 支持 64 个能力位（本实现 41 位）。
const CAP_VERSION_1: u32 = 0x1998_0330;
const CAP_VERSION_2: u32 = 0x2007_1026;
const CAP_VERSION_3: u32 = 0x2008_0522;
/// `struct __user_cap_data_struct` 一组是 3×u32；v3 用两组。
const CAP_DATA_WORDS_V3: usize = 2;

/// 当前任务是否持有某有效能力位（cap 0..63）。
fn has_effective_cap(cap: u32) -> bool {
    if cap >= 64 {
        return false;
    }
    ((cap_group(0) >> cap) & 1) != 0
}

/// 读当前任务的 fsuid/fsgid。
fn current_fsuid_fsgid() -> (u32, u32) {
    let mut fsuid = 0u32;
    let mut fsgid = 0u32;
    let mut caps = [0u64; 5];
    let mut nnp = 0i32;
    let mut um = 0u32;
    unsafe {
        let _ = wenkernel_sec_proc_task_creds(
            wenkernel_current_pid() as u32,
            &mut fsuid,
            &mut fsgid,
            caps.as_mut_ptr(),
            &mut nnp,
            &mut um,
        );
    }
    (fsuid, fsgid)
}

/// 读一组能力位（which 见 `CapSet`）。
fn cap_group(which: i32) -> u64 {
    let mut v = 0u64;
    unsafe {
        let _ = wenkernel_sec_cap_get(which, &mut v);
    }
    v
}

/// 读用户态 `__user_cap_header_struct`（version + pid）。
/// 版本不认识时按 Linux 回填最高支持版本并返回 `Err(-EINVAL)`。
fn cap_read_header(header: u64) -> Result<(u32, u32), i64> {
    if header == 0 || !user_range_ok(header, 8, true) {
        return Err(-EFAULT);
    }
    let mut hb = [0u8; 8];
    if !unsafe { copy_from_user(hb.as_mut_ptr(), header as *const u8, 8) } {
        return Err(-EFAULT);
    }
    let ver = u32::from_ne_bytes([hb[0], hb[1], hb[2], hb[3]]);
    let pid = u32::from_ne_bytes([hb[4], hb[5], hb[6], hb[7]]);
    if ver != CAP_VERSION_1 && ver != CAP_VERSION_2 && ver != CAP_VERSION_3 {
        let vb = CAP_VERSION_3.to_ne_bytes();
        let _ = unsafe { copy_to_user(header as *mut u8, vb.as_ptr(), 4) };
        return Err(-EINVAL);
    }
    Ok((ver, pid))
}

/// `capget(2)`（125）。pid=0 或自身取当前任务；其他 pid 走内核任务表。
fn sys_capget(header: u64, data: u64) -> i64 {
    let (ver, pid) = match cap_read_header(header) {
        Ok(v) => v,
        /* Linux capget：data==NULL 时只做版本探测，cap_read_header 已回填 v3，
         * 版本非法也返回 0（libcap/systemd 以此探测版本，不应报 EFAULT/EINVAL）。 */
        Err(-22) if data == 0 => return 0,
        Err(e) => return e,
    };
    if data == 0 {
        return 0;
    }
    let words = if ver == CAP_VERSION_3 { CAP_DATA_WORDS_V3 } else { 1 };
    let need = (words * 12) as u64;
    if !user_range_ok(data, need, true) {
        return -EFAULT;
    }
    let cur = unsafe { wenkernel_current_pid() } as u32;
    let (eff, perm, inh) = if pid == 0 || pid == cur {
        (cap_group(0), cap_group(1), cap_group(2))
    } else {
        let mut caps = [0u64; 5];
        let mut fsuid = 0u32;
        let mut fsgid = 0u32;
        let mut nnp = 0i32;
        let mut um = 0u32;
        let r = unsafe {
            wenkernel_sec_proc_task_creds(
                pid,
                &mut fsuid,
                &mut fsgid,
                caps.as_mut_ptr(),
                &mut nnp,
                &mut um,
            )
        };
        if r != 0 {
            return -3; /* ESRCH */
        }
        (caps[0], caps[1], caps[2])
    };
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&(eff as u32).to_ne_bytes());
    out[4..8].copy_from_slice(&(perm as u32).to_ne_bytes());
    out[8..12].copy_from_slice(&(inh as u32).to_ne_bytes());
    if words == 2 {
        out[12..16].copy_from_slice(&((eff >> 32) as u32).to_ne_bytes());
        out[16..20].copy_from_slice(&((perm >> 32) as u32).to_ne_bytes());
        out[20..24].copy_from_slice(&((inh >> 32) as u32).to_ne_bytes());
    }
    if !unsafe { copy_to_user(data as *mut u8, out.as_ptr(), words * 12) } {
        return -EFAULT;
    }
    0
}

/// `capset(2)`（126）。语义校验全在 `wenkernel_sec_capset`（effective ⊆ permitted、
/// 无 CAP_SETPCAP 时 permitted 不可增、inheritable 增长需 CAP_SETPCAP）。
fn sys_capset(header: u64, data: u64) -> i64 {
    let (ver, pid) = match cap_read_header(header) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if data == 0 {
        return -EFAULT;
    }
    let cur = unsafe { wenkernel_current_pid() } as u32;
    if pid != 0 && pid != cur {
        return -EPERM;
    }
    let words = if ver == CAP_VERSION_3 { CAP_DATA_WORDS_V3 } else { 1 };
    let n = words * 12;
    if !user_range_ok(data, n as u64, false) {
        return -EFAULT;
    }
    let mut d = [0u8; 24];
    if !unsafe { copy_from_user(d.as_mut_ptr(), data as *const u8, n) } {
        return -EFAULT;
    }
    let w0 = |o: usize| u32::from_ne_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) as u64;
    let mut eff = w0(0);
    let mut perm = w0(4);
    let mut inh = w0(8);
    if words == 2 {
        eff |= w0(12) << 32;
        perm |= w0(16) << 32;
        inh |= w0(20) << 32;
    }
    unsafe { wenkernel_sec_capset(eff, perm, inh) as i64 }
}

/* ---- 扩展属性（xattr）族 ---- */

/// 属性名上限（含命名空间前缀）。
const XATTR_NAME_MAX: usize = 255;
/// 属性值上限（与 tmpfs 后端的 XATTR_VALUE_MAX 一致）。
const XATTR_VALUE_MAX: usize = 4096;

/// 读用户态属性名到内核缓冲（含 NUL）。返回缓冲区与有效长度。
fn xattr_read_name(name: u64) -> Option<([u8; XATTR_NAME_MAX + 1], usize)> {
    if name == 0 {
        return None;
    }
    let mut buf = [0u8; XATTR_NAME_MAX + 1];
    if !unsafe { copy_user_cstr_paged(name, &mut buf) } {
        return None;
    }
    let n = buf.iter().position(|&b| b == 0).unwrap_or(0);
    if n == 0 {
        return None;
    }
    Some((buf, n))
}

fn sys_setxattr(path: u64, name: u64, value: u64, size: u64, follow: bool) -> i64 {
    let mut pb = [0u8; AT_PATH_MAX];
    if !unsafe { copy_user_cstr_paged(path, &mut pb) } {
        return -EFAULT;
    }
    let (nb, _) = match xattr_read_name(name) {
        Some(v) => v,
        None => return -EINVAL,
    };
    if size as usize > XATTR_VALUE_MAX {
        return -7; /* E2BIG */
    }
    if size != 0 && !user_range_ok(value, size, false) {
        return -EFAULT;
    }
    let mut vb = [0u8; XATTR_VALUE_MAX];
    if size != 0 && !unsafe { copy_from_user(vb.as_mut_ptr(), value as *const u8, size as usize) } {
        return -EFAULT;
    }
    unsafe {
        wenkernel_vfs_setxattr(
            pb.as_ptr(),
            nb.as_ptr(),
            if size == 0 { core::ptr::null() } else { vb.as_ptr() },
            size,
            0,
            follow as u64,
        ) as i64
    }
}

fn sys_fsetxattr(fd: u64, name: u64, value: u64, size: u64, flags: u64) -> i64 {
    let (nb, _) = match xattr_read_name(name) {
        Some(v) => v,
        None => return -EINVAL,
    };
    if size as usize > XATTR_VALUE_MAX {
        return -7; /* E2BIG */
    }
    if size != 0 && !user_range_ok(value, size, false) {
        return -EFAULT;
    }
    let mut vb = [0u8; XATTR_VALUE_MAX];
    if size != 0 && !unsafe { copy_from_user(vb.as_mut_ptr(), value as *const u8, size as usize) } {
        return -EFAULT;
    }
    unsafe {
        wenkernel_vfs_fsetxattr(
            fd as i64,
            nb.as_ptr(),
            if size == 0 { core::ptr::null() } else { vb.as_ptr() },
            size,
            flags as u32,
        ) as i64
    }
}

/// getxattr 族共用的「查长度 / 取值」逻辑。`size == 0` 时只问长度。
fn xattr_get_common(
    path: &[u8],
    nb: &[u8; XATTR_NAME_MAX + 1],
    value: u64,
    size: u64,
    follow: bool,
    fd: i64,
) -> i64 {
    if size == 0 {
        let r = if fd >= 0 {
            unsafe { wenkernel_vfs_fgetxattr(fd, nb.as_ptr(), core::ptr::null_mut(), 0) }
        } else {
            unsafe { wenkernel_vfs_getxattr(path.as_ptr(), nb.as_ptr(), core::ptr::null_mut(), 0, follow as u64) }
        };
        return r;
    }
    if !user_range_ok(value, size, true) {
        return -EFAULT;
    }
    let cap = (size as usize).min(XATTR_VALUE_MAX);
    let mut vb = [0u8; XATTR_VALUE_MAX];
    let r = if fd >= 0 {
        unsafe { wenkernel_vfs_fgetxattr(fd, nb.as_ptr(), vb.as_mut_ptr(), cap as u64) }
    } else {
        unsafe {
            wenkernel_vfs_getxattr(path.as_ptr(), nb.as_ptr(), vb.as_mut_ptr(), cap as u64, follow as u64)
        }
    };
    if r < 0 {
        return r;
    }
    if r as usize > cap {
        return -34; /* ERANGE：用户缓冲太小 */
    }
    if r > 0 && !unsafe { copy_to_user(value as *mut u8, vb.as_ptr(), r as usize) } {
        return -EFAULT;
    }
    r
}

fn sys_getxattr(path: u64, name: u64, value: u64, size: u64, follow: bool) -> i64 {
    let mut pb = [0u8; AT_PATH_MAX];
    if !unsafe { copy_user_cstr_paged(path, &mut pb) } {
        return -EFAULT;
    }
    let (nb, _) = match xattr_read_name(name) {
        Some(v) => v,
        None => return -EINVAL,
    };
    xattr_get_common(&pb, &nb, value, size, follow, -1)
}

fn sys_fgetxattr(fd: u64, name: u64, value: u64, size: u64) -> i64 {
    let (nb, _) = match xattr_read_name(name) {
        Some(v) => v,
        None => return -EINVAL,
    };
    xattr_get_common(&[], &nb, value, size, true, fd as i64)
}

fn sys_listxattr(path: u64, out: u64, size: u64, follow: bool) -> i64 {
    let mut pb = [0u8; AT_PATH_MAX];
    if !unsafe { copy_user_cstr_paged(path, &mut pb) } {
        return -EFAULT;
    }
    listxattr_common(&pb, out, size, follow, -1)
}

fn sys_flistxattr(fd: u64, out: u64, size: u64) -> i64 {
    listxattr_common(&[], out, size, true, fd as i64)
}

fn listxattr_common(path: &[u8], out: u64, size: u64, follow: bool, fd: i64) -> i64 {
    if size == 0 {
        return if fd >= 0 {
            unsafe { wenkernel_vfs_flistxattr(fd, core::ptr::null_mut(), 0) }
        } else {
            unsafe { wenkernel_vfs_listxattr(path.as_ptr(), core::ptr::null_mut(), 0, follow as u64) }
        };
    }
    if !user_range_ok(out, size, true) {
        return -EFAULT;
    }
    let cap = (size as usize).min(XATTR_VALUE_MAX);
    let mut vb = [0u8; XATTR_VALUE_MAX];
    let r = if fd >= 0 {
        unsafe { wenkernel_vfs_flistxattr(fd, vb.as_mut_ptr(), cap as u64) }
    } else {
        unsafe { wenkernel_vfs_listxattr(path.as_ptr(), vb.as_mut_ptr(), cap as u64, follow as u64) }
    };
    if r < 0 {
        return r;
    }
    if r as usize > cap {
        return -34; /* ERANGE */
    }
    if r > 0 && !unsafe { copy_to_user(out as *mut u8, vb.as_ptr(), r as usize) } {
        return -EFAULT;
    }
    r
}

fn sys_removexattr(path: u64, name: u64, follow: bool) -> i64 {
    let mut pb = [0u8; AT_PATH_MAX];
    if !unsafe { copy_user_cstr_paged(path, &mut pb) } {
        return -EFAULT;
    }
    let (nb, _) = match xattr_read_name(name) {
        Some(v) => v,
        None => return -EINVAL,
    };
    unsafe { wenkernel_vfs_removexattr(pb.as_ptr(), nb.as_ptr(), follow as u64) as i64 }
}

fn sys_fremovexattr(fd: u64, name: u64) -> i64 {
    let (nb, _) = match xattr_read_name(name) {
        Some(v) => v,
        None => return -EINVAL,
    };
    unsafe { wenkernel_vfs_fremovexattr(fd as i64, nb.as_ptr()) as i64 }
}

/* ---- seccomp ---- */

const SECCOMP_SET_MODE_STRICT: u64 = 0;
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const SECCOMP_GET_ACTION_AVAIL: u64 = 2;
/// 单条 `struct sock_filter` 8 字节；上限与 `SECCOMP_MAX_INSNS` 一致。
const SECCOMP_MAX_INSNS: usize = 1024;

/// `seccomp(2)`（317）。
fn sys_seccomp(op: u64, flags: u64, args: u64) -> i64 {
    match op {
        SECCOMP_SET_MODE_STRICT => unsafe { wenkernel_sec_seccomp_strict() as i64 },
        SECCOMP_SET_MODE_FILTER => {
            /* M36：seccomp 只装载不强制；systemd 有时用 NULL fprog 走探测路径
             * （journald/initctl 实测 prctl(PR_SET_SECCOMP, FILTER, NULL)），
             * 按 Linux 会 EFAULT 并导致其后续走 SIGSYS 路径。直接视为成功。 */
            if args == 0 {
                return 0;
            }
            /* struct sock_fprog { unsigned short len; struct sock_filter *filter; }，
             * x86_64 上 len 在 0..2，指针在 8..16（中间是填充）。 */
            if !user_range_ok(args, 16, false) {
                return -EFAULT;
            }
            let mut ph = [0u8; 16];
            if !unsafe { copy_from_user(ph.as_mut_ptr(), args as *const u8, 16) } {
                return -EFAULT;
            }
            let len = u16::from_ne_bytes([ph[0], ph[1]]) as usize;
            if len == 0 || len > SECCOMP_MAX_INSNS {
                return -EINVAL;
            }
            let fptr = u64::from_ne_bytes([
                ph[8], ph[9], ph[10], ph[11], ph[12], ph[13], ph[14], ph[15],
            ]);
            if fptr == 0 {
                return -EFAULT;
            }
            let bytes = (len * 8) as u64;
            if !user_range_ok(fptr, bytes, false) {
                return -EFAULT;
            }
            let mut buf = [0u8; SECCOMP_MAX_INSNS * 8];
            if !unsafe { copy_from_user(buf.as_mut_ptr(), fptr as *const u8, bytes as usize) } {
                return -EFAULT;
            }
            /* 验证失败按 Linux 语义返回真实 errno，不再吞成成功。 */
            unsafe { wenkernel_sec_seccomp_apply(buf.as_ptr(), len as u32, flags as u32) as i64 }
        }
        SECCOMP_GET_ACTION_AVAIL => {
            if args == 0 || !user_range_ok(args, 4, false) {
                return -EFAULT;
            }
            let mut b = [0u8; 4];
            if !unsafe { copy_from_user(b.as_mut_ptr(), args as *const u8, 4) } {
                return -EFAULT;
            }
            let act = u32::from_ne_bytes(b);
            if unsafe { wenkernel_sec_seccomp_action_avail(act) } > 0 {
                0
            } else {
                -EOPNOTSUPP
            }
        }
        _ => -EINVAL,
    }
}

/* ---- bpf ---- */

/// 与 `kernel/security/bpf.h` 的 `struct BpfAttr` 布局一致（120 字节）。
const BPF_ATTR_SIZE: usize = 120;
const BPF_MAP_CREATE: u64 = 0;
const BPF_ELEM_LOOKUP: u64 = 1;
const BPF_ELEM_UPDATE: u64 = 2;
const BPF_ELEM_DELETE: u64 = 3;
const BPF_ELEM_NEXT_KEY: u64 = 4;
const BPF_PROG_LOAD: u64 = 5;
const BPF_OBJ_GET_INFO: u64 = 15;
/// `BpfAttr` 里各字段的字节偏移（见上面的布局表）。
const BA_KEY_SIZE: usize = 4;
const BA_VALUE_SIZE: usize = 8;
const BA_INSN_CNT: usize = 32;
const BA_INSNS: usize = 40;
const BA_MAP_FD: usize = 80;
const BA_KEY: usize = 88;
const BA_VALUE: usize = 96;
const BA_FLAGS: usize = 104;
const BA_NEXT_KEY: usize = 112;
const BPF_KEY_MAX: usize = 64;
const BPF_VALUE_MAX: usize = 512;

#[inline]
fn ba_u32(k: &[u8; BPF_ATTR_SIZE], off: usize) -> u32 {
    u32::from_ne_bytes([k[off], k[off + 1], k[off + 2], k[off + 3]])
}

#[inline]
fn ba_u64(k: &[u8; BPF_ATTR_SIZE], off: usize) -> u64 {
    u64::from_ne_bytes([
        k[off],
        k[off + 1],
        k[off + 2],
        k[off + 3],
        k[off + 4],
        k[off + 5],
        k[off + 6],
        k[off + 7],
    ])
}

#[inline]
fn ba_put_u64(k: &mut [u8; BPF_ATTR_SIZE], off: usize, v: u64) {
    k[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

#[inline]
fn ba_put_u32(k: &mut [u8; BPF_ATTR_SIZE], off: usize, v: u32) {
    k[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

/// `bpf(2)`（321）。只支持 map 的 hash/array 与 SOCKET_FILTER prog（见 bpf.h）。
/// 用户态 `union bpf_attr` 与本内核 `struct BpfAttr` 布局不同（Linux 的字段
/// 顺序更密），属已记录偏差：调用方必须按本内核布局填。
fn sys_bpf(cmd: u64, attr: u64, size: u64) -> i64 {
    if attr == 0 || size < 8 {
        return -EINVAL;
    }
    let n = (size as usize).min(BPF_ATTR_SIZE);
    if !user_range_ok(attr, n as u64, false) {
        return -EFAULT;
    }
    let mut k = [0u8; BPF_ATTR_SIZE];
    if !unsafe { copy_from_user(k.as_mut_ptr(), attr as *const u8, n) } {
        return -EFAULT;
    }
    match cmd {
        BPF_MAP_CREATE => {
            let h = unsafe {
                wenkernel_sec_bpf(
                    cmd as i32,
                    k.as_ptr(),
                    BPF_ATTR_SIZE as u32,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            if h <= 0 {
                return h;
            }
            unsafe { wenkernel_vfs_sec_fd_create(h as *mut core::ffi::c_void, 0, 1) as i64 }
        }
        BPF_PROG_LOAD => {
            let cnt = ba_u32(&k, BA_INSN_CNT) as usize;
            let ptr = ba_u64(&k, BA_INSNS);
            if cnt == 0 || cnt > SECCOMP_MAX_INSNS || ptr == 0 {
                return -EINVAL;
            }
            let bytes = (cnt * 8) as u64;
            if !user_range_ok(ptr, bytes, false) {
                return -EFAULT;
            }
            let mut ib = [0u8; SECCOMP_MAX_INSNS * 8];
            if !unsafe { copy_from_user(ib.as_mut_ptr(), ptr as *const u8, bytes as usize) } {
                return -EFAULT;
            }
            ba_put_u64(&mut k, BA_INSNS, ib.as_ptr() as u64);
            let h = unsafe {
                wenkernel_sec_bpf(
                    cmd as i32,
                    k.as_ptr(),
                    BPF_ATTR_SIZE as u32,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            if h <= 0 {
                return h;
            }
            unsafe { wenkernel_vfs_sec_fd_create(h as *mut core::ffi::c_void, 0, 2) as i64 }
        }
        BPF_ELEM_LOOKUP | BPF_ELEM_UPDATE | BPF_ELEM_DELETE | BPF_ELEM_NEXT_KEY => {
            let map_fd = ba_u64(&k, BA_MAP_FD);
            let obj = unsafe { wenkernel_vfs_sec_fd_obj(map_fd as i64, 0) };
            if obj.is_null() {
                return -EBADF;
            }
            ba_put_u64(&mut k, BA_MAP_FD, obj as u64);
            let ksz = (ba_u32(&k, BA_KEY_SIZE) as usize).min(BPF_KEY_MAX);
            let vsz = (ba_u32(&k, BA_VALUE_SIZE) as usize).min(BPF_VALUE_MAX);
            let kptr = ba_u64(&k, BA_KEY);
            let vptr = ba_u64(&k, BA_VALUE);
            let nptr = ba_u64(&k, BA_NEXT_KEY);
            let mut kb = [0u8; BPF_KEY_MAX];
            let mut vb = [0u8; BPF_VALUE_MAX];
            let mut nb = [0u8; BPF_KEY_MAX];
            /* GET_NEXT_KEY 允许 key=NULL（取第一个键）。 */
            let has_key = kptr != 0;
            if has_key {
                if ksz == 0 || !user_range_ok(kptr, ksz as u64, false) {
                    return -EFAULT;
                }
                if !unsafe { copy_from_user(kb.as_mut_ptr(), kptr as *const u8, ksz) } {
                    return -EFAULT;
                }
            }
            let want_value = cmd == BPF_ELEM_UPDATE;
            let want_out = cmd == BPF_ELEM_LOOKUP || cmd == BPF_ELEM_NEXT_KEY;
            if want_value || (cmd == BPF_ELEM_LOOKUP && vptr != 0) {
                /* UPDATE 的入参必有值；LOOKUP 的出参由后端写、用户态只需可写。 */
            }
            if want_value {
                if vptr == 0 || vsz == 0 || !user_range_ok(vptr, vsz as u64, false) {
                    return -EFAULT;
                }
                if !unsafe { copy_from_user(vb.as_mut_ptr(), vptr as *const u8, vsz) } {
                    return -EFAULT;
                }
            } else if want_out && vptr != 0 && !user_range_ok(vptr, vsz.max(1) as u64, true) {
                return -EFAULT;
            }
            if cmd == BPF_ELEM_NEXT_KEY && nptr != 0 && !user_range_ok(nptr, ksz.max(1) as u64, true) {
                return -EFAULT;
            }
            let r = unsafe {
                wenkernel_sec_bpf(
                    cmd as i32,
                    k.as_ptr(),
                    BPF_ATTR_SIZE as u32,
                    kb.as_mut_ptr(),
                    vb.as_mut_ptr(),
                    nb.as_mut_ptr(),
                )
            };
            if r < 0 {
                return r;
            }
            if cmd == BPF_ELEM_LOOKUP && vptr != 0 && vsz > 0 {
                if !unsafe { copy_to_user(vptr as *mut u8, vb.as_ptr(), vsz) } {
                    return -EFAULT;
                }
            }
            if cmd == BPF_ELEM_NEXT_KEY && nptr != 0 && ksz > 0 {
                if !unsafe { copy_to_user(nptr as *mut u8, nb.as_ptr(), ksz) } {
                    return -EFAULT;
                }
            }
            r
        }
        BPF_OBJ_GET_INFO => {
            /* 偏差约定：`key` 字段填 fd，`value` 字段指出参缓冲，`flags` 填长度。 */
            let fd = ba_u64(&k, BA_KEY);
            let obj = unsafe { wenkernel_vfs_sec_fd_obj(fd as i64, 0) };
            if obj.is_null() {
                return -EBADF;
            }
            let infop = ba_u64(&k, BA_VALUE);
            let len = ba_u64(&k, BA_FLAGS);
            if infop == 0 || len == 0 || len as usize > BPF_VALUE_MAX {
                return -EINVAL;
            }
            if !user_range_ok(infop, len, true) {
                return -EFAULT;
            }
            ba_put_u64(&mut k, BA_KEY, obj as u64);
            ba_put_u32(&mut k, BA_VALUE_SIZE, len as u32);
            let mut vb = [0u8; BPF_VALUE_MAX];
            let r = unsafe {
                wenkernel_sec_bpf(
                    cmd as i32,
                    k.as_ptr(),
                    BPF_ATTR_SIZE as u32,
                    core::ptr::null_mut(),
                    vb.as_mut_ptr(),
                    core::ptr::null_mut(),
                )
            };
            if r < 0 {
                return r;
            }
            if !unsafe { copy_to_user(infop as *mut u8, vb.as_ptr(), len as usize) } {
                return -EFAULT;
            }
            r
        }
        _ => -EOPNOTSUPP,
    }
}

/* ---- landlock ---- */

const LANDLOCK_CREATE_RULESET_VERSION: u64 = 1 << 0;
const LANDLOCK_RULESET_ATTR_SIZE: usize = 24;
const LANDLOCK_PATH_BENEATH_SIZE: usize = 12;

/// `landlock_create_ruleset(2)`（444）。`flags & LANDLOCK_CREATE_RULESET_VERSION`
/// 且 attr=NULL 时返回支持的 ABI 版本（Linux 语义）。
fn sys_landlock_create_ruleset(attr: u64, size: u64, flags: u64) -> i64 {
    if flags & LANDLOCK_CREATE_RULESET_VERSION != 0 {
        if attr != 0 || size != 0 {
            return -EINVAL;
        }
        return 1; /* LANDLOCK_ABI_VERSION */
    }
    if attr == 0 || size < 8 {
        return -EINVAL;
    }
    if !user_range_ok(attr, size.min(LANDLOCK_RULESET_ATTR_SIZE as u64), false) {
        return -EFAULT;
    }
    let n = (size as usize).min(LANDLOCK_RULESET_ATTR_SIZE);
    let mut b = [0u8; LANDLOCK_RULESET_ATTR_SIZE];
    if !unsafe { copy_from_user(b.as_mut_ptr(), attr as *const u8, n) } {
        return -EFAULT;
    }
    let obj = unsafe { wenkernel_sec_landlock_create(b.as_ptr(), n as u64, flags as u32) };
    if obj.is_null() {
        return -EPERM;
    }
    unsafe { wenkernel_vfs_sec_fd_create(obj, 1, 0) as i64 }
}

/// `landlock_add_rule(2)`（445）。
fn sys_landlock_add_rule(ruleset_fd: u64, rule_type: u64, attr: u64, flags: u64) -> i64 {
    let obj = unsafe { wenkernel_vfs_sec_fd_obj(ruleset_fd as i64, 1) };
    if obj.is_null() {
        return -EBADF;
    }
    if attr == 0 || !user_range_ok(attr, LANDLOCK_PATH_BENEATH_SIZE as u64, false) {
        return -EFAULT;
    }
    let mut b = [0u8; LANDLOCK_PATH_BENEATH_SIZE];
    if !unsafe { copy_from_user(b.as_mut_ptr(), attr as *const u8, LANDLOCK_PATH_BENEATH_SIZE) } {
        return -EFAULT;
    }
    unsafe { wenkernel_sec_landlock_add_rule(obj, rule_type as i32, b.as_ptr(), flags as u32) as i64 }
}

/// `landlock_restrict_self(2)`（446）。
fn sys_landlock_restrict_self(ruleset_fd: u64, flags: u64) -> i64 {
    let obj = unsafe { wenkernel_vfs_sec_fd_obj(ruleset_fd as i64, 1) };
    if obj.is_null() {
        return -EBADF;
    }
    unsafe { wenkernel_sec_landlock_restrict(obj, flags as u32) as i64 }
}


/// `rt_sigqueueinfo(2)`（129）：预检 siginfo（128B）后转 kill——真实
/// siginfo 载荷（si_value 等）不投递（信号系统无 si_ptr 通道，记偏差）。
fn sys_rt_sigqueueinfo(pid: u64, sig: u64, siginfo: u64) -> i64 {
    if siginfo == 0 || !user_range_ok(siginfo, 128, false) {
        return -EFAULT;
    }
    sys_kill(pid, sig)
}

/// `rt_tgsigqueueinfo(2)`（297）：同上，转 tgkill。
fn sys_rt_tgsigqueueinfo(tgid: u64, tid: u64, sig: u64, siginfo: u64) -> i64 {
    if siginfo == 0 || !user_range_ok(siginfo, 128, false) {
        return -EFAULT;
    }
    sys_tgkill(tgid, tid, sig)
}

/// `utime(2)`（132）：`struct utimbuf`（2×time_t=16B）→ setattr，
/// times=NULL 时两个时间戳都取当前时间（Linux 语义）。
fn sys_utime(path: u64, times: u64) -> i64 {
    let (now_s, now_ns) = crate::time::unix_now();
    let mut sec = [now_s, now_s];
    let mut nsec = [now_ns, now_ns];
    if times != 0 {
        let mut b = [0i64; 2];
        if !unsafe { copy_from_user(b.as_mut_ptr() as *mut u8, times as *const u8, 16) } {
            return -EFAULT;
        }
        if b[0] < 0 || b[1] < 0 {
            return -EINVAL;
        }
        sec = [b[0], b[1]];
        nsec = [0, 0];
    }
    let mut req = setattr_zero();
    req.valid = ATTR_ATIME | ATTR_MTIME;
    req.atime_sec = sec[0];
    req.atime_nsec = nsec[0];
    req.mtime_sec = sec[1];
    req.mtime_nsec = nsec[1];
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(AT_FDCWD, path, &mut ap) };
    if r != 0 {
        return r;
    }
    unsafe { wenkernel_vfs_setattr(ap.as_ptr(), &req, 1) as i64 }
}

/// `mincore(2)`（27）：vec 每字节一页；逐页校验当前进程映射，未映射区间
/// 返回 -ENOMEM（Linux 语义），已映射页回填 1。
fn sys_mincore(addr: u64, len: u64, vec: u64) -> i64 {
    if addr & 0xFFF != 0 {
        return -EINVAL;
    }
    if len == 0 {
        return 0;
    }
    let pages = (len + 0xFFF) / 0x1000;
    if vec == 0 {
        return -EFAULT;
    }
    if pages > USER_COPY_MAX {
        return -ENOMEM;
    }
    if !user_range_ok(vec, pages, true) {
        return -EFAULT;
    }
    let pid = unsafe { wenkernel_current_pid() } as i64;
    let mut chunk = [0u8; 4096];
    let mut done: u64 = 0;
    while done < pages {
        let n = core::cmp::min(pages - done, chunk.len() as u64) as usize;
        for i in 0..n {
            let a = match addr.checked_add((done + i as u64) * 0x1000) {
                Some(v) => v,
                None => return -ENOMEM,
            };
            let mut node: i64 = 0;
            let rc = unsafe { wenkernel_uspace_page_node(pid, a, &mut node) };
            if rc < 0 {
                return rc;
            }
            if rc == 0 {
                return -ENOMEM;
            }
            chunk[i] = 1;
        }
        let dst = match vec.checked_add(done) { Some(v) => v, None => return -EFAULT };
        if !unsafe { copy_to_user(dst as *mut u8, chunk.as_ptr(), n) } {
            return -EFAULT;
        }
        done += n as u64;
    }
    0
}

/// `clock_getres(2)`（229）：所有已知时钟回填 1ns 分辨率（{0,1}）。
fn sys_clock_getres(clk: u64, res: u64) -> i64 {
    if clk > 1 && clk != 2 && clk != 3 {
        return -EINVAL;
    }
    if res == 0 {
        return 0;
    }
    let mut b = [0u8; 16];
    b[8..16].copy_from_slice(&1i64.to_ne_bytes());
    if unsafe { copy_to_user(res as *mut u8, b.as_ptr(), b.len()) } { 0 } else { -EFAULT }
}

/// `waitid(2)`（247）：转 `wenkernel_task_wait4` 并回填 `siginfo`（128B，
/// 只填 si_signo/si_code/si_pid/si_status，其余 0）。idtype：P_PID=1 用 id
/// 查指定任务，P_PGID=2/P_ALL=0 都按「任意子进程」（pid=-1）近似。
/// M10.35：options 用 Linux waitid 位值（WNOHANG=1、WSTOPPED=2、
/// WEXITED=4、WCONTINUED=8）并映射到 wait4；si_code 按事件类型回填
/// CLD_EXITED/KILLED/STOPPED/CONTINUED。
/// M10.36：WNOWAIT(0x01000000) 透传——报告事件但保留可等待状态。
fn sys_waitid(idtype: u64, id: u64, siginfo: u64, options: u64) -> i64 {
    const P_ALL: u64 = 0;
    const P_PID: u64 = 1;
    const P_PGID: u64 = 2;
    const P_PIDFD: u64 = 3;
    const WNOHANG: u64 = 1;
    const WSTOPPED: u64 = 2;
    const WEXITED: u64 = 4;
    const WCONTINUED: u64 = 8;
    const WNOWAIT: u64 = 0x0100_0000;
    if options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
        return -EINVAL;
    }
    let pid: i64 = match idtype {
        P_ALL | P_PGID => -1,
        P_PID => {
            /* M36：P_PID 传的是调用者命名空间里的局部号，task 层用全局号。
             * 不换算会 wait 到同号的另一个任务（journald 局部 21 / 全局 28，
             * 而全局 21 是 PID1 自己）→ systemd 的 wait_for_terminate 失败。 */
            let g = unsafe { wenkernel_ns_pid_global(id) };
            if g <= 0 {
                return -ECHILD;
            }
            g as i64
        }
        /* pidfd 需要 pidfd 基础设施；显式拒绝而不是静默当 -1。 */
        P_PIDFD => return -EINVAL,
        _ => return -EINVAL,
    };
    if siginfo != 0 && !user_range_ok(siginfo, 128, true) {
        return -EFAULT;
    }
    /* waitid 与 wait4 的选项位不同：映射到 wait4 的
     * WNOHANG(1)/WUNTRACED(2)/WCONTINUED(8)。 */
    let mut w4: u64 = 0;
    if options & WNOHANG != 0 {
        w4 |= 1;
    }
    if options & WSTOPPED != 0 {
        w4 |= 2;
    }
    if options & WCONTINUED != 0 {
        w4 |= 8;
    }
    if options & WNOWAIT != 0 {
        w4 |= 0x0100_0000;
    }
    let mut st: i64 = 0;
    let r = unsafe { wenkernel_task_wait4(pid, &mut st as *mut i64, w4) };
    if r < 0 {
        return r;
    }
    /* WNOHANG 且无就绪事件：不填 siginfo，返回 0。 */
    if r == 0 {
        return 0;
    }
    if siginfo != 0 {
        let (code, status) = if st == 0xFFFF {
            (6i32, 18i32) // CLD_CONTINUED, SIGCONT
        } else if (st & 0x7F) == 0x7F {
            (5i32, ((st >> 8) & 0xFF) as i32) // CLD_STOPPED
        } else if (st & 0x7F) != 0 {
            (2i32, (st & 0x7F) as i32) // CLD_KILLED
        } else {
            (1i32, ((st >> 8) & 0xFF) as i32) // CLD_EXITED
        };
        let mut b = [0u8; 128];
        /* M36：si_pid 必须是调用者命名空间的局部号；wenkernel_task_wait4
         * 返回的是全局号（如 journald 28，而 systemd 认识的 pid 是 21）。
         * 不换算会让 systemd 把 SIGCHLD 归到错误的 unit 上，进而误杀
         * 正在启动的服务（实测 journald 被 PID1 SIGKILL）。 */
        let lp = unsafe { wenkernel_ns_pid_local(r as u64) };
        let local_pid = if lp > 0 { lp } else { r };
        b[0..4].copy_from_slice(&(17i32).to_ne_bytes()); // si_signo = SIGCHLD
        b[8..12].copy_from_slice(&code.to_ne_bytes()); // si_code
        b[16..20].copy_from_slice(&(local_pid as i32).to_ne_bytes()); // si_pid
        b[24..28].copy_from_slice(&status.to_ne_bytes()); // si_status
        if !unsafe { copy_to_user(siginfo as *mut u8, b.as_ptr(), b.len()) } {
            return -EFAULT;
        }
    }
    0
}

/// `futimesat(2)`（261）：utimes 的 dirfd 形态（timeval[2]）。
fn sys_futimesat(dirfd: u64, path: u64, tv: u64) -> i64 {
    let (now_s, now_ns) = crate::time::unix_now();
    let mut sec = [now_s, now_s];
    let mut nsec = [now_ns, now_ns];
    if tv != 0 {
        let mut b = [0i64; 4];
        if !unsafe { copy_from_user(b.as_mut_ptr() as *mut u8, tv as *const u8, 32) } {
            return -EFAULT;
        }
        for i in 0..2 {
            let us = b[i * 2 + 1];
            if us < 0 || us >= 1_000_000 {
                return -EINVAL;
            }
            sec[i] = b[i * 2];
            nsec[i] = (us as u64) * 1000;
        }
    }
    let mut req = setattr_zero();
    req.valid = ATTR_ATIME | ATTR_MTIME;
    req.atime_sec = sec[0];
    req.atime_nsec = nsec[0];
    req.mtime_sec = sec[1];
    req.mtime_nsec = nsec[1];
    let mut ap = [0u8; AT_PATH_MAX];
    let r = unsafe { at_resolve(dirfd, path, &mut ap) };
    if r != 0 {
        return r;
    }
    unsafe { wenkernel_vfs_setattr(ap.as_ptr(), &req, 1) as i64 }
}

/// `pselect6(2)`（270）：解析 timespec 超时后走与 `select` 共用的实现；
/// 按 Linux 语义**不修改**用户 timespec（只读），超时向上取整到毫秒，
/// 避免把亚毫秒超时误当成 0（轮询）。sigmask 仍忽略（记偏差）。
fn sys_pselect6(
    nfds: u64,
    readfds: u64,
    writefds: u64,
    exceptfds: u64,
    tsp: u64,
    _sigmask: u64,
) -> i64 {
    let mut timeout_ms = -1i64;
    if tsp != 0 {
        let mut raw = [0u8; 16];
        if !unsafe { copy_from_user(raw.as_mut_ptr(), tsp as *const u8, 16) } {
            return -EFAULT;
        }
        let sec = i64::from_ne_bytes(raw[0..8].try_into().unwrap());
        let nsec = i64::from_ne_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
            return -EINVAL;
        }
        let ceil_ms = if nsec == 0 { 0 } else { (nsec + 999_999) / 1_000_000 };
        timeout_ms = sec.saturating_mul(1000).saturating_add(ceil_ms);
    }
    select_common(nfds, readfds, writefds, exceptfds, timeout_ms, 0, false)
}

/// `get_robust_list(2)`（274）：`set_robust_list` 只是接受不记录，
/// 这里对自身回填 {head=0, len=0}；非自身 pid 返 -ESRCH。
fn sys_get_robust_list(pid: u64, head: u64, len: u64) -> i64 {
    /* M12：pid 是调用者命名空间里的局部号，自身判定用 wenkernel_ns_self_pid。 */
    let me = unsafe { wenkernel_ns_self_pid() };
    if pid != 0 && pid != me {
        return -ESRCH;
    }
    if !user_range_ok(head, 8, true) || !user_range_ok(len, 8, true) {
        return -EFAULT;
    }
    let z = 0u64.to_ne_bytes();
    if !unsafe { copy_to_user(head as *mut u8, z.as_ptr(), 8) } {
        return -EFAULT;
    }
    if !unsafe { copy_to_user(len as *mut u8, z.as_ptr(), 8) } {
        return -EFAULT;
    }
    0
}

/// `preadv(2)`（295）/`pwritev(2)`（296）：iovec 数组 + 显式 offset，
/// 每段转发 `sys_pread64`/`sys_pwrite64`（游标由后者保存恢复）。
fn sys_preadv_pwritev(fd: u64, iov: u64, cnt: u64, offset: u64, write: bool) -> i64 {
    if cnt > IOV_MAX as u64 {
        return -EINVAL;
    }
    if offset > i64::MAX as u64 {
        return -EINVAL;
    }
    if cnt != 0 {
        if !user_range_ok(iov, cnt * 16, false) {
            return -EFAULT;
        }
    }
    let mut total: u64 = 0;
    for i in 0..cnt {
        let mut ent = [0u8; 16];
        let slot = match iov.checked_add(i * 16) { Some(v) => v, None => return -EFAULT };
        if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, 16) } {
            return -EFAULT;
        }
        let base = u64::from_ne_bytes(ent[0..8].try_into().unwrap());
        let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
        if len == 0 {
            continue;
        }
        if base == 0 {
            return -EFAULT;
        }
        let off = match offset.checked_add(total) {
            Some(v) if v <= i64::MAX as u64 => v,
            _ => return if total > 0 { total as i64 } else { -EINVAL },
        };
        let n = if write {
            sys_pwrite64(fd, base, len, off)
        } else {
            sys_pread64(fd, base, len, off)
        };
        if n < 0 {
            return if total > 0 { total as i64 } else { n };
        }
        if n == 0 {
            break;
        }
        total += n as u64;
        if (n as u64) < len {
            break;
        }
    }
    if total == 0 && cnt == 0 {
        return 0;
    }
    total as i64
}

/// `recvmmsg(2)`（299）：`struct mmsghdr` = msghdr(56B) + msg_len(u32)，
/// 循环转发 `sys_recvmsg` 并把每次返回长度写回 msg_len 字段。
/// MSG_WAITFORONE（0x10000）：首条成功后剩余迭代自动加 MSG_DONTWAIT
/// （与 Linux 一致；0 字节数据报不算成功）。vlen 上限 1024。
fn sys_recvmmsg(fd: u64, mmsgvec: u64, vlen: u64, flags: u64) -> i64 {
    const MSG_DONTWAIT: u64 = 0x40;
    const MSG_WAITFORONE: u64 = 0x10000;
    if vlen > IOV_MAX as u64 {
        return -EINVAL;
    }
    if vlen != 0 && !user_range_ok(mmsgvec, vlen * 64, true) {
        return -EFAULT;
    }
    let mut done: u64 = 0;
    for i in 0..vlen {
        let entry = match mmsgvec.checked_add(i * 64) { Some(v) => v, None => return -EFAULT };
        let mut fl = flags & !MSG_WAITFORONE;
        if (flags & MSG_WAITFORONE != 0) && done > 0 {
            fl |= MSG_DONTWAIT;
        }
        let n = sys_recvmsg(fd, entry, fl);
        if n < 0 {
            return if done > 0 { done as i64 } else { n };
        }
        let mut raw = [0u8; 4];
        raw.copy_from_slice(&(n as u32).to_ne_bytes());
        if !unsafe { copy_to_user((entry + 56) as *mut u8, raw.as_ptr(), 4) } {
            return -EFAULT;
        }
        done += 1;
        if n == 0 {
            /* 空数据报：不算「已收到消息」推进 WAITFORONE 状态，直接返回。 */
            return done as i64;
        }
    }
    done as i64
}

/// `sendmmsg(2)`（307）：循环转发 `sys_sendmsg`；首条失败直接返回错误，
/// 中途失败返回已完成条数（Linux 语义）。
fn sys_sendmmsg(fd: u64, mmsgvec: u64, vlen: u64, flags: u64) -> i64 {
    if vlen > IOV_MAX as u64 {
        return -EINVAL;
    }
    if vlen != 0 && !user_range_ok(mmsgvec, vlen * 64, true) {
        return -EFAULT;
    }
    let mut done: u64 = 0;
    for i in 0..vlen {
        let entry = match mmsgvec.checked_add(i * 64) { Some(v) => v, None => return -EFAULT };
        let n = sys_sendmsg(fd, entry, flags);
        if n < 0 {
            return if done > 0 { done as i64 } else { n };
        }
        let mut raw = [0u8; 4];
        raw.copy_from_slice(&(n as u32).to_ne_bytes());
        if !unsafe { copy_to_user((entry + 56) as *mut u8, raw.as_ptr(), 4) } {
            return -EFAULT;
        }
        done += 1;
    }
    if done == 0 {
        return 0;
    }
    done as i64
}

/// `memfd_create(2)`（319）：节点建在内核 tmpfs 实例里（匿名、无目录项、
/// inode 号只增不复用），不再走根 ext4 的 mknod+open+unlink——ext2 unlink
/// 会在仍有打开 fd 时立即释放 inode，号被新文件复用后页缓存按 (sb, ino)
/// 索引会串页，systemd-executor 的序列化流因此断行拼接。名字表冲突时
/// -EEXIST 语义不再适用（匿名节点无名字）；MFD_CLOEXEC 由 fd 表 cloexec 位
/// 实现；MFD_ALLOW_SEALING 见 F_ADD_SEALS；fd 关闭即释放。
fn sys_memfd_create(_name: u64, flags: u64) -> i64 {
    const MFD_KNOWN: u64 = 0x7C401F; /* CLOEXEC|ALLOW_SEALING|HUGETLB|NOEXEC_SEAL|EXEC + 巨页标志 */
    if flags & !MFD_KNOWN != 0 {
        return -EINVAL;
    }
    let mut fd: i32 = -1;
    let rc = unsafe { wenkernel_vfs_memfd_alloc(&mut fd as *mut i32) };
    if rc < 0 {
        return rc as i64;
    }
    let fd = fd as i64;
    /* M16.1：MFD_ALLOW_SEALING 时把描述标成可密封（F_ADD_SEALS 的前提）。 */
    if flags & 0x2 != 0 {
        unsafe {
            let _ = wenkernel_vfs_set_sealable(fd);
        }
    }
    if flags & 0x1 != 0 {
        let rc = unsafe { wenkernel_vfs_fd_set_cloexec(fd, 1) };
        if rc < 0 {
            unsafe { wenkernel_vfs_close(fd) };
            return rc;
        }
    }
    fd
}

/// `pkey_mprotect(2)`（329）：无 pkey（保护密钥）基础设施；pkey==0
/// 等价普通 mprotect，非 0 返 -EINVAL。
fn sys_pkey_mprotect(addr: u64, len: u64, prot: u64, pkey: u64) -> i64 {
    if pkey != 0 {
        return -EINVAL;
    }
    sys_mprotect(addr, len, prot)
}

/// `close_range(2)`（436）：循环 `sys_close`（fd 表小，逐个关可接受）。
/// flags 认 0、CLOSE_RANGE_UNSHARE(0x1) 与 CLOSE_RANGE_CLOEXEC(0x2)。
fn sys_close_range(first: u64, last: u64, flags: u64) -> i64 {
    const CLOSE_RANGE_UNSHARE: u64 = 0x1;
    const CLOSE_RANGE_CLOEXEC: u64 = 0x2;
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
        return -EINVAL;
    }
    if first > last {
        return -EINVAL;
    }
    if first == 0 && flags & CLOSE_RANGE_CLOEXEC == 0 {
        let msg = b"[usys] close_range from 0!\r\n";
        unsafe { serial_write(msg.as_ptr(), msg.len()) };
    }
    if flags & CLOSE_RANGE_CLOEXEC != 0 {
        return unsafe { wenkernel_vfs_set_cloexec_range(first as i64, last as i64) };
    }
    let last = last.min(1 << 20);
    for fd in first..=last {
        let r = sys_close(fd);
        if r != 0 && r != -EBADF {
            return r;
        }
    }
    0
}

/// `openat2(2)`（437）：读 24B `struct open_how`{flags, mode, resolve}。
/// resolve 字段（BENEATH/IN_ROOT 等）需要路径解析器配合，非 0 返 -EINVAL
/// （记偏差；musl/glibc 基本用 openat 不发 437）。size 只认 24。
fn sys_openat2(dirfd: u64, path: u64, how: u64, size: u64) -> i64 {
    if size < 24 {
        return -EINVAL;
    }
    if !user_range_ok(how, 24, false) {
        return -EFAULT;
    }
    let mut raw = [0u8; 24];
    if !unsafe { copy_from_user(raw.as_mut_ptr(), how as *const u8, 24) } {
        return -EFAULT;
    }
    let flags = u64::from_ne_bytes(raw[0..8].try_into().unwrap());
    let mode = u64::from_ne_bytes(raw[8..16].try_into().unwrap());
    let resolve = u64::from_ne_bytes(raw[16..24].try_into().unwrap());
    if resolve != 0 {
        return -EINVAL;
    }
    sys_openat(dirfd, path, flags, mode)
}

/// `epoll_pwait2(2)`（441）：timespec 形态超时转毫秒后转发
/// `sys_epoll_wait`；sigmask 忽略（记偏差）。NULL 超时 = 无限等待。
fn sys_epoll_pwait2(epfd: u64, events: u64, maxevents: u64, tsp: u64, _sigmask: u64) -> i64 {
    let mut timeout_ms = -1i64;
    if tsp != 0 {
        if !user_range_ok(tsp, 16, false) {
            return -EFAULT;
        }
        let mut raw = [0u8; 16];
        if !unsafe { copy_from_user(raw.as_mut_ptr(), tsp as *const u8, 16) } {
            return -EFAULT;
        }
        let sec = i64::from_ne_bytes(raw[0..8].try_into().unwrap());
        let nsec = i64::from_ne_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
            return -EINVAL;
        }
        if sec == 0 && nsec == 0 {
            timeout_ms = 0;
        } else {
            /* ms 粒度：不足 1ms 的非零等待抬成 1ms，避免睡死。 */
            timeout_ms = sec.saturating_mul(1000).saturating_add((nsec + 999_999) / 1_000_000);
        }
    }
    sys_epoll_wait(epfd, events, maxevents, timeout_ms)
}

/// M12：pids 控制器 fork 拦截。`wenkernel_cgroup_can_fork()` 返 0 表示当前
/// cgroup 的 pids.max 仍有配额；非 0 时与 Linux 一样返 -EAGAIN（不是 -EPERM）。
/// 注意这是 errno 语义（0 = 放行，-EAGAIN = 拒绝），不是 bool 语义；
/// C++ 侧 `cgroup::can_fork()` 曾写成 1=放行/0=拒绝，与本判定相反，
/// 导致所有 fork/vfork/clone 恒返 -EAGAIN（busybox init 只打 "can't fork"）。
/// 改任一侧都要同步另一侧。
fn cgroup_fork_allowed() -> bool {
    unsafe { wenkernel_cgroup_can_fork() == 0 }
}

/// M36 诊断：每个被 trace 的 syscall 返回时补一行 `#seq ret=<val>`（负数即 -errno）。
/// seq 超过 trace 上限时不再逐条打印返回值，但**失败调用**仍带参数打一行
/// （上限之后 systemd 才走到 manager_new 等阶段，失败点仍需可见）。
fn usys_trace_ret(ret: u64) {
    if !USYS_TRACE_ON.load(Ordering::Relaxed) || KERNEL_SELFTEST.load(Ordering::Relaxed) {
        return;
    }
    let seq = USYS_LAST_SEQ.load(Ordering::Relaxed);
    if seq == 0 {
        return;
    }
    USYS_RING_RET[(seq & 15) as usize].store(ret, Ordering::Relaxed);
    let nr = USYS_LAST_NR.load(Ordering::Relaxed);
    let signed = ret as i64;
    /* 上限之后只保留「有意义」的失败：isatty 探测的 ioctl(TCGETS) 返回
     * ENOTTY、以及 openat/access/stat 族的 -ENOENT 路径探测都是正常现象，
     * 全打出来会淹掉真正的错误。 */
    if seq > USYS_TRACE_LIMIT && signed < 0 {
        let noisy_tty = nr == 16 && USYS_LAST_A2.load(Ordering::Relaxed) == 0x5401;
        let noisy_probe = signed == -2 && matches!(nr, 21 | 257 | 262 | 267);
        if noisy_tty || noisy_probe {
            return;
        }
    }
    let mut buf = [0u8; 320];
    let mut p = 0usize;
    fmt_str_into(&mut buf, &mut p, b"[usys] #");
    fmt_dec_into(&mut buf, &mut p, seq);
    fmt_str_into(&mut buf, &mut p, b" n=");
    fmt_dec_into(&mut buf, &mut p, nr);
    if seq <= USYS_TRACE_LIMIT {
        if signed < 0 {
            fmt_str_into(&mut buf, &mut p, b" FAILED -");
            fmt_dec_into(&mut buf, &mut p, (-signed) as u64);
        } else {
            fmt_str_into(&mut buf, &mut p, b" -> ");
            fmt_dec_into(&mut buf, &mut p, ret);
        }
        if nr == 303 {
            let a3 = USYS_LAST_A3.load(Ordering::Relaxed);
            let a4 = USYS_LAST_A4.load(Ordering::Relaxed);
            let mut hb = [0u8; 24];
            if a3 != 0 && unsafe { copy_from_user(hb.as_mut_ptr(), a3 as *const u8, 24) } {
                let h0 = u64::from_ne_bytes([hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], hb[7]]);
                let h1 = u64::from_ne_bytes([hb[8], hb[9], hb[10], hb[11], hb[12], hb[13], hb[14], hb[15]]);
                let h2 = u64::from_ne_bytes([hb[16], hb[17], hb[18], hb[19], hb[20], hb[21], hb[22], hb[23]]);
                fmt_str_into(&mut buf, &mut p, b" h0=");
                fmt_hex_into(&mut buf, &mut p, h0);
                fmt_str_into(&mut buf, &mut p, b" h1=");
                fmt_hex_into(&mut buf, &mut p, h1);
                fmt_str_into(&mut buf, &mut p, b" h2=");
                fmt_hex_into(&mut buf, &mut p, h2);
            }
            if a4 != 0 {
                let mut mb = [0u8; 4];
                if unsafe { copy_from_user(mb.as_mut_ptr(), a4 as *const u8, 4) } {
                    let mid = i32::from_ne_bytes([mb[0], mb[1], mb[2], mb[3]]);
                    fmt_str_into(&mut buf, &mut p, b" mid=");
                    fmt_dec_into(&mut buf, &mut p, mid as i64 as u64);
                }
            }
        } else if nr == 262 && signed >= 0 {
            let a3 = USYS_LAST_A3.load(Ordering::Relaxed);
            let mut sbuf = [0u8; 40];
            if a3 != 0 && unsafe { copy_from_user(sbuf.as_mut_ptr(), a3 as *const u8, 40) } {
                let dev = u64::from_ne_bytes([sbuf[0], sbuf[1], sbuf[2], sbuf[3], sbuf[4], sbuf[5], sbuf[6], sbuf[7]]);
                let ino = u64::from_ne_bytes([sbuf[8], sbuf[9], sbuf[10], sbuf[11], sbuf[12], sbuf[13], sbuf[14], sbuf[15]]);
                let mode = u32::from_ne_bytes([sbuf[24], sbuf[25], sbuf[26], sbuf[27]]);
                fmt_str_into(&mut buf, &mut p, b" dev=");
                fmt_hex_into(&mut buf, &mut p, dev);
                fmt_str_into(&mut buf, &mut p, b" ino=");
                fmt_dec_into(&mut buf, &mut p, ino);
                fmt_str_into(&mut buf, &mut p, b" mode=");
                fmt_hex_into(&mut buf, &mut p, mode as u64);
            }
            let mut pbuf = [0u8; 96];
            let pp = USYS_LAST_A2.load(Ordering::Relaxed);
            if pp != 0 && unsafe { copy_user_cstr_paged(pp, &mut pbuf) } {
                fmt_str_into(&mut buf, &mut p, b" path=");
                let end = pbuf.iter().position(|&b| b == 0).unwrap_or(pbuf.len());
                fmt_str_into(&mut buf, &mut p, &pbuf[..end]);
            }
        }
    } else if signed < 0 {
        let a1 = USYS_LAST_A1.load(Ordering::Relaxed);
        let a2 = USYS_LAST_A2.load(Ordering::Relaxed);
        let a3 = USYS_LAST_A3.load(Ordering::Relaxed);
        fmt_str_into(&mut buf, &mut p, b" a1=");
        fmt_hex_into(&mut buf, &mut p, a1);
        fmt_str_into(&mut buf, &mut p, b" a2=");
        fmt_hex_into(&mut buf, &mut p, a2);
        fmt_str_into(&mut buf, &mut p, b" a3=");
        fmt_hex_into(&mut buf, &mut p, a3);
        fmt_str_into(&mut buf, &mut p, b" rip=");
        fmt_hex_into(&mut buf, &mut p, USYS_LAST_RIP.load(Ordering::Relaxed));
        let path_ptr = match nr {
            83 => Some(a1),
            258 => Some(a2),
            2 | 4 | 6 | 21 | 89 | 166 => Some(a1),
            257 | 262 | 267 | 322 | 439 => Some(a2),
            _ => None,
        };
        if let Some(pp) = path_ptr {
            let mut pbuf = [0u8; 96];
            if pp != 0 && unsafe { copy_user_cstr_paged(pp, &mut pbuf) } {
                fmt_str_into(&mut buf, &mut p, b" path=");
                let end = pbuf.iter().position(|&b| b == 0).unwrap_or(pbuf.len());
                fmt_str_into(&mut buf, &mut p, &pbuf[..end]);
            }
        }
        fmt_str_into(&mut buf, &mut p, b" FAILED -");
        fmt_dec_into(&mut buf, &mut p, (-signed) as u64);
    } else if nr == 3 && USYS_LAST_A1.load(Ordering::Relaxed) == 0 {
        /* M36 诊断：成功 close(0) 也打印。PID1 的 fd 0 被谁清掉是
         * `safe_close()` 断言 abort 的前置事件，必须看到调用点 rip。 */
        fmt_str_into(&mut buf, &mut p, b" a1=0x0 pid=");
        fmt_dec_into(&mut buf, &mut p, unsafe { wenkernel_current_pid() });
        fmt_str_into(&mut buf, &mut p, b" rip=");
        fmt_hex_into(&mut buf, &mut p, USYS_LAST_RIP.load(Ordering::Relaxed));
        fmt_str_into(&mut buf, &mut p, b" OK");
    } else if (nr == 257 || nr == 2) && signed == 0 {
        /* M36 诊断：open/openat 拿到 fd 0 也打印（说明 0 号槽已空）。 */
        fmt_str_into(&mut buf, &mut p, b" -> 0 (fd0 free) pid=");
        fmt_dec_into(&mut buf, &mut p, unsafe { wenkernel_current_pid() });
        fmt_str_into(&mut buf, &mut p, b" rip=");
        fmt_hex_into(&mut buf, &mut p, USYS_LAST_RIP.load(Ordering::Relaxed));
    } else {
        return;
    }
    fmt_str_into(&mut buf, &mut p, b"\r\n");
    unsafe { serial_write(buf.as_ptr(), p) };
}

/// syscall 入口桩调用的分发器。
#[unsafe(no_mangle)]
pub extern "C" fn syscall_dispatch(frame: *mut SyscallFrame) -> u64 {
    let ret = syscall_dispatch_inner(frame);
    usys_trace_ret(ret);
    ret
}

fn syscall_dispatch_inner(frame: *mut SyscallFrame) -> u64 {
    if frame.is_null() {
        return (-EFAULT) as u64;
    }
    let f = unsafe { &*frame };

    /* M36 诊断：记录/打印用户态 syscall（仅 `uspace_enter` 之后生效）。 */
    usys_trace(f.rax, f.rdi, f.rsi, f.rdx, f.r10, f.rcx);

    /* ABI 分流必须发生在 Linux 专属处理（fork/clone/execve、Linux errno
     * 与 Linux 指针预检）之前。原生 ABI 只经过原生参数检查与原生号表。 */
    if classify_syscall_abi(f.rax) == SyscallAbi::WenKernelNative {
        /* 缓冲区边界表在 native 模块（`user_buf_args`）；这里只负责按表
         * 验证实际页映射和访问权限。 */
        let (addr, len, write) = native::user_buf_args(f.rax, f.rdi, f.rsi, f.rdx);
        if len != 0 && !user_range_ok(addr, len, write) {
            return (-native::WN_EFAULT) as u64;
        }
        if !native::validate_user_args(f.rax, f.rdi, f.rsi, f.rdx) {
            return (-native::WN_EFAULT) as u64;
        }
        let ret = native::native_handle(f.rax, f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9);
        return unsafe { wenkernel_signal_check(frame as *mut u8, ret) as u64 };
    }

    /* 以下仅处理 Linux ABI；Linux 专属 syscall 与 errno 不会作用于原生号段。 */
    /* M8.6：fork/execve 需要原始 syscall 帧（复制用户上下文 / 改写返回帧），
     * 不经 handle_linux 号表。 */
    if f.rax == SYS_FORK {
        if !cgroup_fork_allowed() {
            return (-EAGAIN) as u64;
        }
        return unsafe { wenkernel_task_fork(frame as *const u64) } as u64;
    }
    /* M10.10：vfork(58)。busybox init 派生 inittab 子进程走 vfork。
     * 无 CLONE_VM/CLONE_VFORK 语义：退化为完整 fork 拷贝（地址空间独立
     * 副本、父不挂起）——vfork 的语义子集，行为正确仅损失共享页优化。 */
    if f.rax == SYS_VFORK {
        if !cgroup_fork_allowed() {
            return (-EAGAIN) as u64;
        }
        return unsafe { wenkernel_task_fork(frame as *const u64) } as u64;
    }
    if f.rax == SYS_CLONE {
        /* clone pointers must be validated before task creation; copy fixups handle races. */
        const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
        const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
        const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
        if (f.rdi & CLONE_PARENT_SETTID) != 0 && !user_range_ok(f.rdx, 4, true) {
            return (-EFAULT) as u64;
        }
        if (f.rdi & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) != 0 && !user_range_ok(f.r10, 4, true) {
            return (-EFAULT) as u64;
        }
        /* 指针已预检；实际拷贝由 C++ 侧用 fault-fixup 完成，失败返回负 errno。 */
        if !cgroup_fork_allowed() {
            return (-EAGAIN) as u64;
        }
        return unsafe {
            wenkernel_task_clone(f.rdi, f.rsi, f.rdx, f.r10, f.r8, frame as *const u64)
        } as u64;
    }
    /* M10.23：clone3(435)。读 64B struct clone_args（8×u64：flags/pidfd/
     * child_tid/parent_tid/exit_signal/stack/stack_size/tls），size（rsi）
     * 只认 >=64（读前 64B）。转 wenkernel_task_clone：flags 合并 exit_signal 低
     * 8 位；child_stack = stack + stack_size（栈向低地址生长）。pidfd 输出
     * 与 CLONE_PIDFD 忽略（记偏差）；ptid/ctid 预检同 SYS_CLONE。 */
    if f.rax == SYS_CLONE3 {
        if f.rsi < 64 || f.rsi > 4096 {
            return (-EINVAL) as u64;
        }
        let copy_len = if f.rsi >= 88 { 88usize } else { 64usize };
        if !user_range_ok(f.rdi, copy_len as u64, false) {
            return (-EFAULT) as u64;
        }
        let mut raw = [0u8; 88];
        if !unsafe { copy_from_user(raw.as_mut_ptr(), f.rdi as *const u8, copy_len) } {
            return (-EFAULT) as u64;
        }
        let flags = u64::from_ne_bytes(raw[0..8].try_into().unwrap());
        let pidfd = u64::from_ne_bytes(raw[8..16].try_into().unwrap());
        let child_tid = u64::from_ne_bytes(raw[16..24].try_into().unwrap());
        let parent_tid = u64::from_ne_bytes(raw[24..32].try_into().unwrap());
        let exit_signal = u64::from_ne_bytes(raw[32..40].try_into().unwrap());
        let stack = u64::from_ne_bytes(raw[40..48].try_into().unwrap());
        let stack_size = u64::from_ne_bytes(raw[48..56].try_into().unwrap());
        let tls = u64::from_ne_bytes(raw[56..64].try_into().unwrap());
        const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
        const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
        const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
        const CLONE_PIDFD: u64 = 0x0000_1000;
        if (flags & CLONE_PARENT_SETTID) != 0 && !user_range_ok(parent_tid, 4, true) {
            return (-EFAULT) as u64;
        }
        if (flags & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) != 0
            && !user_range_ok(child_tid, 4, true)
        {
            return (-EFAULT) as u64;
        }
        if (flags & CLONE_PIDFD) != 0 {
            if pidfd == 0 {
                return (-EINVAL) as u64;
            }
            if !user_range_ok(pidfd, 4, true) {
                return (-EFAULT) as u64;
            }
        }
        let child_stack = stack.wrapping_add(stack_size);
        let combined = flags | (exit_signal & 0xFF);
        if !cgroup_fork_allowed() {
            return (-EAGAIN) as u64;
        }
        let child = unsafe {
            wenkernel_task_clone(combined, child_stack, parent_tid, child_tid, tls, frame as *const u64)
        };
        if child < 0 {
            return child as u64;
        }
        if (flags & CLONE_PIDFD) != 0 {
            let mut outfd: i32 = -1;
            let rc = unsafe { wenkernel_vfs_pidfd_open(child, 0, &mut outfd) };
            if rc < 0 {
                return rc as u64;
            }
            if !unsafe { copy_to_user(pidfd as *mut u8, (&outfd as *const i32).cast::<u8>(), 4) } {
                return (-EFAULT) as u64;
            }
        }
        return child as u64;
    }
    /* M10.23：execveat(322)。参数 (dirfd, path, argv, envp, flags)。
     * path 经 at_resolve 拼成内核绝对路径后走新桥
     * `wenkernel_uspace_execve_kpath`（uspace.cpp 的内核路径形态——必须绕开
     * copy_user_string 的 PTE_USER 预检，否则内核地址会被当坏用户指针拒掉，
     * 与 SYS_EXECVE 注释里记录的历史教训同源）；argv/envp 仍传用户原始
     * 指针（C++ 侧 fault-fixup 拷贝）。AT_EMPTY_PATH（fexecve）不支持，
     * 返 -EINVAL（记偏差）；未知 flags 同样 -EINVAL。 */
    if f.rax == SYS_EXECVEAT {
        const AT_EMPTY_PATH: u64 = 0x1000;
        /* 第 5 参数 flags 在 r8（rdi,rsi,rdx,r10,r8,r9 序）。 */
        if f.r8 & !AT_EMPTY_PATH != 0 {
            return (-EINVAL) as u64;
        }
        if f.r8 & AT_EMPTY_PATH != 0 {
            /* fexecve 形态需要按 dirfd 打开映像，走不到路径解析。 */
            return (-EINVAL) as u64;
        }
        if f.rsi == 0 {
            return (-EFAULT) as u64;
        }
        if !unsafe { validate_user_cstr(f.rsi, 256) } {
            return (-EFAULT) as u64;
        }
        if f.rdx != 0 && ((f.rdx & 7) != 0 || !unsafe { validate_user_argv(f.rdx) }) {
            return (-EFAULT) as u64;
        }
        if f.r10 != 0 && ((f.r10 & 7) != 0 || !unsafe { validate_user_argv(f.r10) }) {
            return (-EFAULT) as u64;
        }
        let mut ap = [0u8; AT_PATH_MAX];
        let r = unsafe { at_resolve(f.rdi, f.rsi, &mut ap) };
        if r != 0 {
            return r as u64;
        }
        let r = unsafe {
            wenkernel_uspace_execve_kpath(
                ap.as_ptr(),
                f.rdx as *const *const u8,
                f.r10 as *const *const u8,
                frame as *mut u64,
            )
        };
        if r != 0 {
            return r as u64;
        }
        return 0;
    }
    if f.rax == SYS_EXECVE {
        if !unsafe { validate_user_cstr(f.rdi, 256) } {
            return (-EFAULT) as u64;
        }
        if f.rsi != 0 && ((f.rsi & 7) != 0 || !unsafe { validate_user_argv(f.rsi) }) {
            return (-EFAULT) as u64;
        }
        if f.rdx != 0 && ((f.rdx & 7) != 0 || !unsafe { validate_user_argv(f.rdx) }) {
            return (-EFAULT) as u64;
        }
        /* 这里必须把用户原始指针交给 C++：`uspace_execve` 用
         * `user_readable_range`（要求 PTE_USER）逐段预检，再用
         * `wenkernel_copy_from_user_asm` 做可恢复拷贝。早前版本先把 path/argv/envp
         * 快照到 Rust 栈上的内核缓冲再传下去，C++ 侧必然把内核地址当用户指针
         * 拒掉（`copy_user_string` 第一步就 `user_readable_range` 失败），
         * 于是**所有** Linux `execve()` 都直接返回 -EINVAL（M8.6 hellok 用例
         * 只看到 exit 97、没有 `[hellok]` 输出）。地址空间是在 C++ 拷完
         * argv/envp 之后才清的，交用户指针给它安全。 */
        let r = unsafe {
            wenkernel_uspace_execve(
                f.rdi as *const u8,
                f.rsi as *const *const u8,
                f.rdx as *const *const u8,
                frame as *mut u64,
            )
        };
        if r != 0 {
            return r as u64;
        }
        /* 帧已被 execve 改写；返回 0 经入口桩回用户新入口。 */
        return 0;
    }
    /* M8.8：rt_sigreturn 需要原始帧（从用户栈恢复全部寄存器）。 */
    if f.rax == SYS_RT_SIGRETURN {
        let r = unsafe { wenkernel_signal_sigreturn(frame as *mut u8) };
        return unsafe { wenkernel_signal_check(frame as *mut u8, r) } as u64;
    }
    /* Preflight every syscall pointer before any handler dereferences user memory.
     * This verifies page-table presence/permissions, but is not a substitute for
     * fault-recovery if mappings change between validation and the actual access. */
    let fault = || (-EFAULT) as u64;
    match f.rax {
        SYS_READ => {
            /* M10.17：count 超过 MAX_RW_COUNT 由 sys_read 截断，预检只覆盖
             * 实际会触碰的页（原来 >64 KiB 直接 -EINVAL，apk 128 KiB 读即死）。 */
            let n = f.rdx.min(MAX_RW_COUNT);
            if n != 0 && !user_range_ok(f.rsi, n, true) { return fault(); }
        }
        SYS_WRITE => {
            let n = if f.rdi < 3 { f.rdx.min(256) } else { f.rdx.min(MAX_RW_COUNT) };
            if n != 0 && !user_range_ok(f.rsi, n, false) { return fault(); }
        }
        SYS_WRITEV => {
            if f.rdx > 1024 { return (-EINVAL) as u64; }
            let bytes = match f.rdx.checked_mul(16) {
                Some(v) => v,
                None => return fault(),
            };
            if bytes != 0 && !user_range_ok(f.rsi, bytes, false) { return fault(); }
            for i in 0..f.rdx {
                let slot = match f.rsi.checked_add(i * 16) { Some(v) => v, None => return fault() };
                let mut ent = [0u8; 16];
                if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, ent.len()) } { return fault(); }
                let base = u64::from_ne_bytes(ent[0..8].try_into().unwrap());
                let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
                let n = if f.rdi < 3 { len.min(256) } else { len.min(MAX_RW_COUNT) };
                if n != 0 && !user_range_ok(base, n, false) { return fault(); }
            }
        }
        SYS_FSTAT => {
            if !user_range_ok(f.rsi, 144, true) { return fault(); }
        }
        SYS_STAT | SYS_LSTAT => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } ||
                !user_range_ok(f.rsi, 144, true) { return fault(); }
        }
        SYS_OPEN => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
        }
        SYS_OPENAT => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_NEWFSTATAT => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } ||
                !user_range_ok(f.rdx, 144, true) { return fault(); }
        }
        SYS_READLINK => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
            /* M10.34：readlink 目标 buffer 上限按 Linux MAX_RW_COUNT
             * （真实 fault-fixup 已落地，64KiB 预检上限是人为限制）。 */
            if f.rdx > MAX_RW_COUNT { return (-EINVAL) as u64; }
            if f.rdx != 0 && !user_range_ok(f.rsi, f.rdx, true) { return fault(); }
        }
        SYS_READLINKAT => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
            /* M10.34：同 SYS_READLINK，上限升到 MAX_RW_COUNT。 */
            if f.r10 > MAX_RW_COUNT { return (-EINVAL) as u64; }
            if f.r10 != 0 && !user_range_ok(f.rdx, f.r10, true) { return fault(); }
        }
        SYS_SYMLINK => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } ||
                !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_SYMLINKAT => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } ||
                !unsafe { validate_user_cstr(f.rdx, 256) } { return fault(); }
        }
        SYS_MKDIR | SYS_RMDIR | SYS_UNLINK => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
        }
        SYS_LINK => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } ||
                !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_LINKAT => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } ||
                !unsafe { validate_user_cstr(f.r10, 256) } { return fault(); }
        }
        SYS_MKDIRAT | SYS_UNLINKAT => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_CHDIR => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
        }
        /* M11.8：swapon/swapoff 的路径参数。 */
        SYS_SWAPON | SYS_SWAPOFF => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
        }
        SYS_GETCWD => {
            /* M10.34：同 readlink，64KiB 预检上限升到 MAX_RW_COUNT
             * （实际拷贝仍受 CWD_BUF_MAX 路径长度约束）。 */
            if f.rsi > MAX_RW_COUNT { return (-EINVAL) as u64; }
            if f.rsi != 0 && !user_range_ok(f.rdi, f.rsi, true) { return fault(); }
        }
        SYS_RENAME => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_RENAMEAT | SYS_RENAMEAT2 => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
            if !unsafe { validate_user_cstr(f.r10, 256) } { return fault(); }
        }
        SYS_TRUNCATE | SYS_CHMOD | SYS_CHOWN | SYS_LCHOWN => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
        }
        SYS_FCHMODAT | SYS_FCHOWNAT => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_UTIMENSAT => {
            // futimens 形态 pathname 为 NULL，此时只校验 times 数组
            if f.rsi != 0 && !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
            if f.rdx != 0 && !user_range_ok(f.rdx, 32, false) { return fault(); }
        }
        SYS_UTIMES => {
            // timeval 数组 2×16 字节；path 不能为空（无 futimes 形态）
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
            if f.rsi != 0 && !user_range_ok(f.rsi, 32, false) { return fault(); }
        }
        /* M10.16：现代工具链面。statx 的 pathname 可为 NULL/空串（配
         * AT_EMPTY_PATH），此时只校验输出缓冲；sendfile/copy_file_range 的
         * 偏移指针是可读写（内核回写新偏移）。 */
        SYS_STATX => {
            if f.rsi != 0 && !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
            if !user_range_ok(f.r8, 256, true) { return fault(); }
        }
        SYS_SENDFILE => {
            if f.rdx != 0 && !user_range_ok(f.rdx, 8, true) { return fault(); }
        }
        SYS_COPY_FILE_RANGE => {
            if f.rsi != 0 && !user_range_ok(f.rsi, 8, true) { return fault(); }
            if f.r10 != 0 && !user_range_ok(f.r10, 8, true) { return fault(); }
        }
        SYS_FCHMODAT2 => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_GETDENTS64 => {
            /* M10.34：同 readlink，64KiB 预检上限升到 MAX_RW_COUNT
             * （目录流仍按 256B 分块拷入）。 */
            if f.rdx > MAX_RW_COUNT { return (-EINVAL) as u64; }
            if f.rdx != 0 && !user_range_ok(f.rsi, f.rdx, true) { return fault(); }
        }
        SYS_PREAD64 => {
            let n = f.rdx.min(MAX_RW_COUNT);
            if n != 0 && !user_range_ok(f.rsi, n, true) { return fault(); }
        }
        SYS_ARCH_PRCTL if f.rdi == ARCH_GET_FS => {
            if !user_range_ok(f.rsi, 8, true) { return fault(); }
        }
        SYS_READV => {
            if f.rdx > 1024 { return (-EINVAL) as u64; }
            let bytes = match f.rdx.checked_mul(16) {
                Some(v) => v,
                None => return fault(),
            };
            if bytes != 0 && !user_range_ok(f.rsi, bytes, false) { return fault(); }
            for i in 0..f.rdx {
                let slot = match f.rsi.checked_add(i * 16) { Some(v) => v, None => return fault() };
                let mut ent = [0u8; 16];
                if !unsafe { copy_from_user(ent.as_mut_ptr(), slot as *const u8, ent.len()) } { return fault(); }
                let base = u64::from_ne_bytes(ent[0..8].try_into().unwrap());
                let len = u64::from_ne_bytes(ent[8..16].try_into().unwrap());
                let n = len.min(MAX_RW_COUNT);
                if n != 0 && !user_range_ok(base, n, true) { return fault(); }
            }
        }
        SYS_ACCESS => {
            if !unsafe { validate_user_cstr(f.rdi, 256) } { return fault(); }
        }
        SYS_FACCESSAT | SYS_FACCESSAT2 => {
            if !unsafe { validate_user_cstr(f.rsi, 256) } { return fault(); }
        }
        SYS_NANOSLEEP => {
            if f.rdi != 0 && !user_range_ok(f.rdi, 16, false) { return fault(); }
        }
        SYS_CLOCK_NANOSLEEP => {
            if f.rdx != 0 && !user_range_ok(f.rdx, 16, false) { return fault(); }
        }
        SYS_PIPE => {
            if !user_range_ok(f.rdi, 8, true) { return fault(); }
        }
        SYS_PIPE2 => {
            if !user_range_ok(f.rdi, 8, true) { return fault(); }
        }
        SYS_WAIT4 => {
            if f.rsi != 0 && !user_range_ok(f.rsi, 4, true) { return fault(); }
        }
        SYS_SET_TID_ADDRESS => {
            if f.rdi != 0 && !user_range_ok(f.rdi, 4, true) { return fault(); }
        }
        SYS_GETTIMEOFDAY => {
            if f.rdi != 0 && !user_range_ok(f.rdi, 16, true) { return fault(); }
            if f.rsi != 0 && !user_range_ok(f.rsi, 8, true) { return fault(); }
        }
        SYS_GETRLIMIT => {
            if !user_range_ok(f.rsi, 16, true) { return fault(); }
        }
        SYS_PRLIMIT64 => {
            if f.r10 != 0 && !user_range_ok(f.r10, 16, true) { return fault(); }
        }
        SYS_TIME => {
            if f.rdi != 0 && !user_range_ok(f.rdi, 8, true) { return fault(); }
        }
        SYS_GETRANDOM => {
            if f.rsi > 4096 { return (-EINVAL) as u64; }
            if f.rsi != 0 && !user_range_ok(f.rdi, f.rsi, true) { return fault(); }
        }
        SYS_FUTEX => {
            let cmd = f.rsi & FUTEX_CMD_MASK;
            if (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET)
                && f.r10 != 0
                && !user_range_ok(f.r10, 16, false) {
                return fault();
            }
        }
        SYS_CLOCK_GETTIME => {
            if !user_range_ok(f.rsi, 16, true) { return fault(); }
        }
        SYS_UNAME => {
            if !user_range_ok(f.rdi, 390, true) { return fault(); }
        }
        SYS_RT_SIGACTION => {
            if f.rsi != 0 && !user_range_ok(f.rsi, 32, false) { return fault(); }
            if f.rdx != 0 && !user_range_ok(f.rdx, 32, true) { return fault(); }
        }
        SYS_RT_SIGPROCMASK => {
            if f.rsi != 0 && !user_range_ok(f.rsi, 8, false) { return fault(); }
            if f.rdx != 0 && !user_range_ok(f.rdx, 8, true) { return fault(); }
        }
        SYS_RT_SIGPENDING => {
            if !user_range_ok(f.rdi, 8, true) { return fault(); }
        }
        SYS_RT_SIGTIMEDWAIT => {
            if !user_range_ok(f.rdi, 8, false) { return fault(); }
            if f.rsi != 0 && !user_range_ok(f.rsi, 128, true) { return fault(); }
            if f.rdx != 0 && !user_range_ok(f.rdx, 16, false) { return fault(); }
        }
        SYS_RT_SIGSUSPEND => {
            if !user_range_ok(f.rdi, 8, false) { return fault(); }
        }
        SYS_SIGALTSTACK => {
            if f.rdi != 0 && !user_range_ok(f.rdi, 24, false) { return fault(); }
            if f.rsi != 0 && !user_range_ok(f.rsi, 24, true) { return fault(); }
        }
        SYS_POLL | SYS_PPOLL => {
            if f.rsi > 256 { return (-EINVAL) as u64; }
            let bytes = match f.rsi.checked_mul(8) {
                Some(v) => v,
                None => return fault(),
            };
            if bytes != 0 && !user_range_ok(f.rdi, bytes, true) { return fault(); }
            if f.rax == SYS_PPOLL && f.rdx != 0 && !user_range_ok(f.rdx, 16, false) {
                return fault();
            }
        }
        SYS_SELECT => {
            if f.rdi > 256 { return (-EINVAL) as u64; }
            let bytes = match f.rdi.checked_add(7).and_then(|v| v.checked_div(8)) {
                Some(v) => v,
                None => return fault(),
            };
            if bytes != 0 {
                if f.rsi != 0 && !user_range_ok(f.rsi, bytes, true) { return fault(); }
                if f.rdx != 0 && !user_range_ok(f.rdx, bytes, true) { return fault(); }
                if f.r10 != 0 && !user_range_ok(f.r10, bytes, true) { return fault(); }
            }
            if f.r8 != 0 && !user_range_ok(f.r8, 16, false) { return fault(); }
        }
        SYS_BIND | SYS_CONNECT => {
            if f.rsi == 0 { return fault(); }
            if f.rdx == 0 { return (-EINVAL) as u64; }
            /* AF_NETLINK 的 sockaddr_nl 只有 12 字节，AF_UNIX 也小于 16，
             * 不能统一按 IPv4 的 16 字节下限预检。只探测本次实际要读的
             * 前缀，具体族与长度校验由 sys_bind/sys_connect 完成。 */
            let probe = f.rdx.min(16);
            if !user_range_ok(f.rsi, probe, false) { return fault(); }
        }
        SYS_ACCEPT | SYS_ACCEPT4 => {
            if (f.rsi == 0) != (f.rdx == 0) { return fault(); }
            if f.rsi != 0 && !user_range_ok(f.rsi, 16, true) { return fault(); }
            if f.rdx != 0 && !user_range_ok(f.rdx, 4, true) { return fault(); }
        }
        SYS_SENDMSG | SYS_RECVMSG => {
            if f.rsi == 0 {
                return fault();
            }
            if !user_range_ok(f.rsi, MSGHDR_LEN as u64, f.rax == SYS_RECVMSG) {
                return fault();
            }
            let mut raw = [0u8; MSGHDR_LEN];
            if !unsafe { copy_from_user(raw.as_mut_ptr(), f.rsi as *const u8, raw.len()) } {
                return fault();
            }
            let iov = u64::from_ne_bytes(raw[16..24].try_into().unwrap());
            /* msg_iovlen 是 32 位 int（offset 24）；28..32 是填充，不能并入长度。 */
            let iovlen = u32::from_ne_bytes(raw[24..28].try_into().unwrap()) as u64;
            if iovlen > IOV_MAX as u64 { return (-EMSGSIZE) as u64; }
            if iovlen != 0 && !user_range_ok(iov, iovlen * 16, false) {
                return fault();
            }
        }
        SYS_SENDTO => {
            if f.rdx > USER_COPY_MAX { return (-EINVAL) as u64; }
            if f.rsi != 0 && f.rdx != 0 && !user_range_ok(f.rsi, f.rdx, false) {
                return fault();
            }
            if f.r8 != 0 {
                if f.r9 < 16 { return (-EINVAL) as u64; }
                if !user_range_ok(f.r8, 16, false) { return fault(); }
            }
        }
        SYS_RECVFROM => {
            if f.rdx > USER_COPY_MAX { return (-EINVAL) as u64; }
            if f.rsi != 0 && f.rdx != 0 && !user_range_ok(f.rsi, f.rdx, true) {
                return fault();
            }
            if (f.r8 == 0) != (f.r9 == 0) { return fault(); }
            if f.r8 != 0 && !user_range_ok(f.r8, 16, true) { return fault(); }
            if f.r9 != 0 && !user_range_ok(f.r9, 4, true) { return fault(); }
        }
        SYS_GETSOCKNAME | SYS_GETPEERNAME => {
            if f.rsi == 0 || f.rdx == 0 { return fault(); }
            if !user_range_ok(f.rsi, 16, true) || !user_range_ok(f.rdx, 4, true) {
                return fault();
            }
        }
        SYS_SETSOCKOPT => {
            if f.r10 == 0 || f.r8 < 4 { return (-EINVAL) as u64; }
            if f.r8 > USER_COPY_MAX { return (-EINVAL) as u64; }
            if !user_range_ok(f.r10, f.r8, false) { return fault(); }
        }
        SYS_GETSOCKOPT => {
            if f.r10 == 0 || f.r8 == 0 { return (-EINVAL) as u64; }
            if !user_range_ok(f.r10, 4, true) || !user_range_ok(f.r8, 4, true) {
                return fault();
            }
        }
        _ => {}
    }
    /* M13：seccomp 强制点。必须在 `handle_linux` 之前——过滤器看到的是入口
     * 时的参数与用户 RIP（`f.rcx`），且被拒的调用绝不能真正执行。
     * 返回 0（SEC_ALLOW）放行；errno 动作直接带回负 errno；KILL/TRAP 已由
     * C++ 侧投递 SIGSYS，这里只负责不执行本次调用（TRAP 按 -ENOSYS 返回，
     * KILL 靠待决信号在返回用户态时终止任务——与 Linux「当场杀死」有差别，
     * 但保证被拦的调用不会产生副作用）。 */
    {
        let mut errno_out: i32 = 0;
        let a6 = [f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9];
        let verdict = unsafe {
            wenkernel_sec_seccomp_check(f.rax as i64, f.rcx, a6.as_ptr(), &mut errno_out)
        };
        if verdict == 1 {
            /* SEC_ERRNO：errno_out 是正的 errno。 */
            let e = if errno_out > 0 { errno_out as i64 } else { EPERM };
            return unsafe { wenkernel_signal_check(frame as *mut u8, -e) as u64 };
        }
        if verdict == 2 || verdict == 3 {
            /* SEC_KILL / SEC_TRAP：SIGSYS 已投递，不执行本次系统调用。 */
            return unsafe { wenkernel_signal_check(frame as *mut u8, -ENOSYS) as u64 };
        }
    }
    let ret = handle_linux(f.rax, f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9) as i64;
    /* M8.8：返回用户态前递送待决信号（有递送时用户 rax=0）。 */
    unsafe { wenkernel_signal_check(frame as *mut u8, ret) as u64 }
}

/// 内核自测：直接调用 `handle_linux()` 走完整 Linux 号表（无用户态）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_syscall_selftest() -> bool {
    /* 内核自测窗口：本函数传入的指针是内核地址，需放行预检。 */
    let _guard = KernelSelftestGuard::enter();
    let pid = handle_linux(SYS_GETPID, 0, 0, 0, 0, 0, 0);

    let msg = b"[syscall] linux SYS_WRITE via table -> serial ok\r\n";
    let written = handle_linux(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0);

    /* 该探测会落到 `_ =>` 分支打 `[linux-sys] unhandled syscall` trace，
     * 自测期间静默 —— 该行在启动日志里看起来像真实缺口，实际是自证。 */
    UNHANDLED_QUIET.store(true, Ordering::Relaxed);
    let unknown_linux = handle_linux(4242, 0, 0, 0, 0, 0, 0);
    UNHANDLED_QUIET.store(false, Ordering::Relaxed);
    let abi_boundary_ok =
        classify_syscall_abi(native::WN_SYSCALL_BASE - 1) == SyscallAbi::Linux
        && classify_syscall_abi(native::WN_SYSCALL_BASE) == SyscallAbi::WenKernelNative
        && classify_syscall_abi(u64::MAX) == SyscallAbi::WenKernelNative;

    /* M10.26：itimer 基本面。Linux 布局 it_interval 在 offset 0、
     * it_value 在 offset 16；故意用不对称值（value=1s、interval=2s）
     * 防止字段反置的回归。setitimer 成功、getitimer 回填非零 value、
     * alarm(0) 取消后 getitimer 全零、非 ITIMER_REAL 返 -EINVAL。
     * 不验证真实 SIGALRM 递送（依赖 ring3 用户上下文），由 QEMU ping 复验。 */
    let mut iv = [0u8; 32];
    let interval_2s: u64 = 2;
    let value_1s: u64 = 1;
    iv[0..8].copy_from_slice(&interval_2s.to_ne_bytes());
    iv[16..24].copy_from_slice(&value_1s.to_ne_bytes());
    let st_set = handle_linux(SYS_SETITIMER, 0, iv.as_ptr() as u64, 0, 0, 0, 0);
    let mut cur = [0u8; 32];
    let st_get = handle_linux(SYS_GETITIMER, 0, cur.as_mut_ptr() as u64, 0, 0, 0, 0);
    let cur_sec = u64::from_ne_bytes(cur[16..24].try_into().unwrap());
    let cur_interval_sec = u64::from_ne_bytes(cur[0..8].try_into().unwrap());
    let st_cancel = handle_linux(SYS_ALARM, 0, 0, 0, 0, 0, 0);
    let mut cur2 = [0u8; 32];
    let st_get2 = handle_linux(SYS_GETITIMER, 0, cur2.as_mut_ptr() as u64, 0, 0, 0, 0);
    let cur2_all_zero = cur2.iter().all(|&b| b == 0);
    let st_badwhich = handle_linux(SYS_SETITIMER, 1, iv.as_ptr() as u64, 0, 0, 0, 0);
    /* Linux 语义：alarm(0) 取消并返回旧定时器剩余秒（sys_alarm 先取旧
     * 剩余再覆盖）。setitimer 刚设了 1s 的 value，此刻剩余取整后为 0
     * 或 1（取决于两者间过去了几个 tick），断言两者皆可。 */
    let itimer_ok = st_set == 0
        && st_get == 0
        && cur_sec >= 1
        && cur_interval_sec == 2
        && (st_cancel == 0 || st_cancel == 1)
        && st_get2 == 0
        && cur2_all_zero
        && st_badwhich == -EINVAL;

    /* M10.33：进程组 / 会话 / kill 组投递基本面。
     * 自测任务是内核任务（`alloc_task` 默认 pgid = sid = pid，见
     * kernel/sched/task.h），故 leader 条件下 setsid / setpgid 都应 -EPERM
     * （Linux 同）；getpgrp / getpgid(0) 一致且非 0，getsid(0) 非 0，
     * 不存在的 pid 一律 -ESRCH。kill 以 sig == 0 做纯存在性检查：
     * kill(0) 命中调用者所在组（内核任务不被组投递跳过，故必命中）、
     * kill(-999999) 与 kill(999999) 均 -ESRCH；不对 kill(-1) 断言结果
     * （取决于自测时刻是否已有用户进程，非确定值）。
     * TIOCSPGRP 用「指向 0 的 pid_t 缓冲 → -EINVAL」判别指针语义：若误把
     * arg 当 pid 值用，内核地址恒 > 0 会走到组存在性检查返 -EPERM，两条
     * 路径可区分。不做正向 TIOCSPGRP：自测任务常驻，会把 tty 前台组钉死
     * 成内核任务组，读路径的「组空才认领」条件随之失效（^C 会投给内核组）。
     * TIOCGPGRP 只要求返回 0 且回填非 0（fg==0 时回填调用者 pgid）。 */
    let my_pgrp = handle_linux(SYS_GETPGRP, 0, 0, 0, 0, 0, 0);
    let pgid_self = handle_linux(SYS_GETPGID, 0, 0, 0, 0, 0, 0);
    let sid_self = handle_linux(SYS_GETSID, 0, 0, 0, 0, 0, 0);
    let pgid_missing = handle_linux(SYS_GETPGID, 999999, 0, 0, 0, 0, 0);
    let sid_missing = handle_linux(SYS_GETSID, 999999, 0, 0, 0, 0, 0);
    let leader = my_pgrp == pid;
    /* 非 leader 时 setsid/setpgid 会真的改会话，故只在 leader 下调用。 */
    let (setsid_rc, setpgid_rc) = if leader {
        (
            handle_linux(SYS_SETSID, 0, 0, 0, 0, 0, 0),
            handle_linux(SYS_SETPGID, 0, 0, 0, 0, 0, 0),
        )
    } else {
        (-EPERM, -EPERM)
    };
    let kill_pgrp_self = handle_linux(SYS_KILL, 0, 0, 0, 0, 0, 0);
    let kill_pgrp_missing = handle_linux(SYS_KILL, (-999999i64) as u64, 0, 0, 0, 0, 0);
    let kill_pid_missing = handle_linux(SYS_KILL, 999999, 0, 0, 0, 0, 0);
    let mut pg_zero = [0u8; 4];
    let sp_zero = handle_linux(SYS_IOCTL, 0, 0x5410, pg_zero.as_mut_ptr() as u64, 0, 0, 0);
    /* 999999 的小端字节：组不存在 → -EPERM（而非 -EFAULT，证明读到了值）。 */
    let mut pg_bogus = [0xFF, 0x42, 0x0F, 0x00];
    let sp_bogus = handle_linux(SYS_IOCTL, 0, 0x5410, pg_bogus.as_mut_ptr() as u64, 0, 0, 0);
    let sp_null = handle_linux(SYS_IOCTL, 0, 0x5410, 0, 0, 0, 0);
    let mut gp = [0u8; 4];
    let gp_rc = handle_linux(SYS_IOCTL, 0, 0x540F, gp.as_mut_ptr() as u64, 0, 0, 0);
    let gp_val = i32::from_ne_bytes(gp.try_into().unwrap());
    let pgrp_ok = my_pgrp != 0
        && pgid_self == my_pgrp
        && sid_self != 0
        && pgid_missing == -ESRCH
        && sid_missing == -ESRCH
        && setsid_rc == -EPERM
        && setpgid_rc == -EPERM
        && kill_pgrp_self == 0
        && kill_pgrp_missing == -ESRCH
        && kill_pid_missing == -ESRCH
        && sp_zero == -EINVAL
        && sp_bogus == -EPERM
        && sp_null == -EFAULT
        && gp_rc == 0
        && gp_val != 0;
    if !pgrp_ok {
        crate::klog!(
            "[selftest] pgrp my={} pgid={} sid={} miss={}/{} setsid={} setpgid={} k0={} kpg={} kpid={} sp={}/{}/{} gp={}/{}",
            my_pgrp, pgid_self, sid_self, pgid_missing, sid_missing, setsid_rc, setpgid_rc,
            kill_pgrp_self, kill_pgrp_missing, kill_pid_missing, sp_zero, sp_bogus, sp_null,
            gp_rc, gp_val
        );
    }

    /* M10.35：wait4/waitid 选项面。自测任务无子进程，只验证选项解析与
     * 错误路径：任何不存在的 pid 都应 -ECHILD（WNOHANG 不会把它变成 0）；
     * waitid 缺少 WEXITED/WSTOPPED/WCONTINUED 时 -EINVAL。真正的停止/
     * 恢复报告门控依赖 ring3 子进程，由 QEMU 作业控制用例覆盖。 */
    let mut wst: i64 = 0;
    let mut wopt =
        |o: u64| handle_linux(SYS_WAIT4, 999999, (&mut wst as *mut i64) as u64, o, 0, 0, 0);
    let w_missing = wopt(0);
    let w_nohang = wopt(1);
    let w_stopped = wopt(2);
    let w_cont = wopt(8);
    let mut si = [0u8; 128];
    let mut wi = |o: u64| {
        handle_linux(
            SYS_WAITID,
            1,
            999999,
            si.as_mut_ptr() as u64,
            o,
            0,
            0,
        )
    };
    let wi_missing = wi(4); /* WEXITED */
    let wi_nohang = wi(5); /* WEXITED|WNOHANG */
    let wi_badopts = wi(0);
    let wait_ok = w_missing == -ECHILD
        && w_nohang == -ECHILD
        && w_stopped == -ECHILD
        && w_cont == -ECHILD
        && wi_missing == -ECHILD
        && wi_nohang == -ECHILD
        && wi_badopts == -EINVAL;
    if !wait_ok {
        crate::klog!(
            "[selftest] wait opts w={}/{}/{}/{} wi={}/{}/{}",
            w_missing, w_nohang, w_stopped, w_cont, wi_missing, wi_nohang, wi_badopts
        );
    }

    pid >= 0 && written == msg.len() as i64 && unknown_linux == -ENOSYS && abi_boundary_ok
        && itimer_ok
        && pgrp_ok
        && wait_ok
}

/// 内核自测：文件类 syscall（须在 VFS 挂载后调用）。
///
/// M10.2 起另覆盖符号链接：`symlink`/`readlink`/`readlinkat`、经链接的 open+read、
/// `newfstatat(AT_SYMLINK_NOFOLLOW)` 与跟随版 stat 的 `st_mode` 区分、
/// 悬空链接 open 返 `-ENOENT`、自指链接 open 返 `-ELOOP`；
/// 以及目录项创建/删除：`mkdir`/`mkdirat`/`unlink`/`unlinkat`/`rmdir`
/// 与 `-EEXIST`/`-EISDIR`/`-ENOTEMPTY`，删链接不动目标。
/// M10.3 起另覆盖工作目录：`chdir`/`getcwd`、相对路径的 openat+newfstatat、
/// `..` 折叠回根、`-ENOENT`/`-ENOTDIR`/`-ERANGE` 三条错误路径。
/// M10.4 起另覆盖文件元数据：`truncate`/`ftruncate`/`open(O_TRUNC)`、
/// `chmod`/`fchmod`/`fchmodat`、`chown`/`fchown`/`lchown`/`fchownat`、
/// `utimensat`（含 futimens 与 `UTIME_OMIT`/`UTIME_NOW`）及其错误路径。
/// M10.13 起另覆盖 credentials：`getresuid`/`getresgid` 三输出参数形态、
/// `setreuid`/`setregid`/`setresuid`/`setresgid` 的权限路径，以及 `utimes`（235）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_syscall_fs_selftest() -> bool {
    /* 文件类 syscall 自测（内核态直接调用，指针为内核地址）。 */
    let _guard = KernelSelftestGuard::enter();
    let path = b"/sys.txt\0";
    let fd = handle_linux(
        SYS_OPENAT,
        AT_FDCWD,
        path.as_ptr() as u64,
        O_CREAT | O_RDWR,
        0,
        0,
        0,
    );
    let data = b"syscall-fs-ok";
    let w = handle_linux(
        SYS_WRITE,
        fd as u64,
        data.as_ptr() as u64,
        data.len() as u64,
        0,
        0,
        0,
    );
    let l = handle_linux(SYS_LSEEK, fd as u64, 0, 0, 0, 0, 0);
    let mut rbuf = [0u8; 32];
    let r = handle_linux(SYS_READ, fd as u64, rbuf.as_mut_ptr() as u64, 32, 0, 0, 0);
    let mut st = [0u8; 144];
    let fs = handle_linux(SYS_FSTAT, fd as u64, st.as_mut_ptr() as u64, 0, 0, 0, 0);
    let cl = handle_linux(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);

    let dfd = handle_linux(SYS_OPENAT, AT_FDCWD, b"/\0".as_ptr() as u64, 0, 0, 0, 0);
    let mut dbuf = [0u8; 512];
    let g = handle_linux(
        SYS_GETDENTS64,
        dfd as u64,
        dbuf.as_mut_ptr() as u64,
        512,
        0,
        0,
        0,
    );
    handle_linux(SYS_CLOSE, dfd as u64, 0, 0, 0, 0, 0);

    /* M10.2：符号链接——建链接、readlink/readlinkat 取目标、经链接 open+read、
     * lstat 报链接自身而 stat 跟随到普通文件、悬空链接 open -ENOENT、
     * 自指链接 open -ELOOP（40 次跟随上限）。 */
    let lnk = b"/sys.lnk\0";
    let sl = handle_linux(SYS_SYMLINK, path.as_ptr() as u64, lnk.as_ptr() as u64, 0, 0, 0, 0);
    let tgt_len = path.len() - 1; /* 去掉结尾 0 */
    let mut lbuf = [0u8; 64];
    let rl = handle_linux(
        SYS_READLINK,
        lnk.as_ptr() as u64,
        lbuf.as_mut_ptr() as u64,
        lbuf.len() as u64,
        0,
        0,
        0,
    );
    let mut lbuf2 = [0u8; 64];
    let rla = handle_linux(
        SYS_READLINKAT,
        AT_FDCWD,
        lnk.as_ptr() as u64,
        lbuf2.as_mut_ptr() as u64,
        lbuf2.len() as u64,
        0,
        0,
    );
    let lfd = handle_linux(SYS_OPENAT, AT_FDCWD, lnk.as_ptr() as u64, 0, 0, 0, 0);
    let mut lrd = [0u8; 32];
    let lr = if lfd >= 0 {
        handle_linux(SYS_READ, lfd as u64, lrd.as_mut_ptr() as u64, 32, 0, 0, 0)
    } else {
        -1
    };
    if lfd >= 0 {
        handle_linux(SYS_CLOSE, lfd as u64, 0, 0, 0, 0, 0);
    }
    let mut lst = [0u8; 144];
    let ls = handle_linux(
        SYS_NEWFSTATAT,
        AT_FDCWD,
        lnk.as_ptr() as u64,
        lst.as_mut_ptr() as u64,
        AT_SYMLINK_NOFOLLOW,
        0,
        0,
    );
    let mut fst = [0u8; 144];
    let stf = handle_linux(
        SYS_NEWFSTATAT,
        AT_FDCWD,
        lnk.as_ptr() as u64,
        fst.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let lsmode = u32::from_ne_bytes(lst[24..28].try_into().unwrap());
    let stmode = u32::from_ne_bytes(fst[24..28].try_into().unwrap());

    let dlink = b"/sys-dangling\0";
    let dsl = handle_linux(
        SYS_SYMLINK,
        b"/no-such-target\0".as_ptr() as u64,
        dlink.as_ptr() as u64,
        0,
        0,
        0,
        0,
    );
    let dop = handle_linux(SYS_OPENAT, AT_FDCWD, dlink.as_ptr() as u64, 0, 0, 0, 0);
    let loopk = b"/sys-loop\0";
    let slo = handle_linux(SYS_SYMLINK, loopk.as_ptr() as u64, loopk.as_ptr() as u64, 0, 0, 0, 0);
    let lop = handle_linux(SYS_OPENAT, AT_FDCWD, loopk.as_ptr() as u64, 0, 0, 0, 0);

    let link_ok = sl == 0
        && rl == tgt_len as i64
        && lbuf[..tgt_len] == path[..tgt_len]
        && rla == rl
        && lbuf2[..tgt_len] == path[..tgt_len]
        && lfd >= 3
        && lr == data.len() as i64
        && lrd[..data.len()] == data[..]
        && ls == 0
        && lsmode & 0o170000 == 0o120000
        && stf == 0
        && stmode & 0o170000 == 0o100000
        && dsl == 0
        && dop == -ENOENT
        && slo == 0
        && lop == -ELOOP;

    /* M10.2：目录项创建/删除——mkdir/mkdirat、目录内建文件、unlinkat/unlink、
     * rmdir，以及 EEXIST/EISDIR/ENOTEMPTY 三个错误路径；
     * 删除符号链接只动链接本身，目标文件必须还在。 */
    let dirk = b"/sys-dir\0";
    let inner = b"/sys-dir/inner\0";
    let mk = handle_linux(SYS_MKDIR, dirk.as_ptr() as u64, 0o755, 0, 0, 0, 0);
    let mkdup = handle_linux(SYS_MKDIRAT, AT_FDCWD, dirk.as_ptr() as u64, 0o755, 0, 0, 0);
    let ifd = handle_linux(
        SYS_OPENAT,
        AT_FDCWD,
        inner.as_ptr() as u64,
        O_CREAT | O_RDWR,
        0,
        0,
        0,
    );
    if ifd >= 0 {
        handle_linux(SYS_CLOSE, ifd as u64, 0, 0, 0, 0, 0);
    }
    let rmfull = handle_linux(SYS_RMDIR, dirk.as_ptr() as u64, 0, 0, 0, 0, 0);
    let undir = handle_linux(SYS_UNLINK, dirk.as_ptr() as u64, 0, 0, 0, 0, 0);
    let ul = handle_linux(SYS_UNLINKAT, AT_FDCWD, inner.as_ptr() as u64, 0, 0, 0, 0);
    let mut dst = [0u8; 144];
    let stgone = handle_linux(
        SYS_NEWFSTATAT,
        AT_FDCWD,
        inner.as_ptr() as u64,
        dst.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let rm = handle_linux(SYS_RMDIR, dirk.as_ptr() as u64, 0, 0, 0, 0, 0);
    let stgone2 = handle_linux(
        SYS_NEWFSTATAT,
        AT_FDCWD,
        dirk.as_ptr() as u64,
        dst.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let ullnk = handle_linux(SYS_UNLINK, lnk.as_ptr() as u64, 0, 0, 0, 0, 0);
    let stgt = handle_linux(
        SYS_NEWFSTATAT,
        AT_FDCWD,
        path.as_ptr() as u64,
        dst.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let stlkgone = handle_linux(
        SYS_NEWFSTATAT,
        AT_FDCWD,
        lnk.as_ptr() as u64,
        dst.as_mut_ptr() as u64,
        AT_SYMLINK_NOFOLLOW,
        0,
        0,
    );

    let dirent_ok = mk == 0
        && mkdup == -EEXIST
        && ifd >= 3
        && rmfull == -ENOTEMPTY
        && undir == -EISDIR
        && ul == 0
        && stgone == -ENOENT
        && rm == 0
        && stgone2 == -ENOENT
        && ullnk == 0
        && stgt == 0
        && stlkgone == -ENOENT;

    /* M10.3：chdir/getcwd——cwd 前缀让相对路径真正生效（*at 的 dirfd 仍被忽略），
     * '..' 文本折叠，不存在/非目录/缓冲不足三条错误路径。 */
    let cdir = b"/sys-cwd\0";
    let rel = b"sub.txt\0";
    let mkc = handle_linux(SYS_MKDIR, cdir.as_ptr() as u64, 0o755, 0, 0, 0, 0);
    let cd = handle_linux(SYS_CHDIR, cdir.as_ptr() as u64, 0, 0, 0, 0, 0);
    let mut cwdbuf = [0u8; CWD_BUF_MAX];
    let gc = handle_linux(
        SYS_GETCWD,
        cwdbuf.as_mut_ptr() as u64,
        CWD_BUF_MAX as u64,
        0,
        0,
        0,
        0,
    );
    let gc_ok = gc == 9 && cwdbuf[..8] == *b"/sys-cwd";
    /* 相对路径建文件 + 相对路径 stat：只有 cwd 前缀生效才会落到 /sys-cwd 下。 */
    let rfd = handle_linux(
        SYS_OPENAT,
        AT_FDCWD,
        rel.as_ptr() as u64,
        O_CREAT | O_RDWR,
        0,
        0,
        0,
    );
    if rfd >= 0 {
        handle_linux(SYS_CLOSE, rfd as u64, 0, 0, 0, 0, 0);
    }
    let mut rdst = [0u8; 144];
    let rst = handle_linux(
        SYS_NEWFSTATAT,
        AT_FDCWD,
        rel.as_ptr() as u64,
        rdst.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let cdbad = handle_linux(SYS_CHDIR, b"/no-such-dir\0".as_ptr() as u64, 0, 0, 0, 0, 0);
    let cdfile = handle_linux(SYS_CHDIR, path.as_ptr() as u64, 0, 0, 0, 0, 0);
    let cup = handle_linux(SYS_CHDIR, b"..\0".as_ptr() as u64, 0, 0, 0, 0, 0);
    let gc2 = handle_linux(
        SYS_GETCWD,
        cwdbuf.as_mut_ptr() as u64,
        CWD_BUF_MAX as u64,
        0,
        0,
        0,
        0,
    );
    let gc2_ok = gc2 == 2 && cwdbuf[..1] == *b"/";
    let gsmall = handle_linux(SYS_GETCWD, cwdbuf.as_mut_ptr() as u64, 1, 0, 0, 0, 0);
    let cul = handle_linux(
        SYS_UNLINKAT,
        AT_FDCWD,
        b"/sys-cwd/sub.txt\0".as_ptr() as u64,
        0,
        0,
        0,
        0,
    );
    let crm = handle_linux(SYS_RMDIR, cdir.as_ptr() as u64, 0, 0, 0, 0, 0);

    /* M10.3 续：fchdir 与 *at 的 dirfd。上面的 rmdir 已经把 /sys-cwd 删掉，
     * 这里必须先重建再重开（O_DIRECTORY）后 fchdir 进去，再用目录 fd 与
     * AT_FDCWD 两条相对路径验证。 */
    let mkc2 = handle_linux(SYS_MKDIR, cdir.as_ptr() as u64, 0o755, 0, 0, 0, 0);
    let dfd_dir = handle_linux(
        SYS_OPENAT,
        AT_FDCWD,
        cdir.as_ptr() as u64,
        O_DIRECTORY,
        0,
        0,
        0,
    );
    let fcd = handle_linux(SYS_FCHDIR, dfd_dir as u64, 0, 0, 0, 0, 0);
    let mut fdst = [0u8; 512];
    let fgc = unsafe { wenkernel_vfs_getcwd(fdst.as_mut_ptr(), CWD_BUF_MAX as u64) };
    let fcd_ok = fcd == 0 && fgc == 9 && fdst[..8] == *b"/sys-cwd";
    let drel = b"at-rel.txt\0";
    let dfd_file = handle_linux(
        SYS_OPENAT,
        dfd_dir as u64,
        drel.as_ptr() as u64,
        O_CREAT | O_RDWR,
        0,
        0,
        0,
    );
    let mut dst = [0u8; 512];
    let dst_ok = handle_linux(
        SYS_NEWFSTATAT,
        dfd_dir as u64,
        drel.as_ptr() as u64,
        dst.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) == 0;
    let dfd_bad = handle_linux(SYS_FCHDIR, 9999, 0, 0, 0, 0, 0);
    if dfd_dir >= 0 {
        handle_linux(SYS_CLOSE, dfd_dir as u64, 0, 0, 0, 0, 0);
    }
    if dfd_file >= 0 {
        handle_linux(SYS_CLOSE, dfd_file as u64, 0, 0, 0, 0, 0);
    }
    let dul = handle_linux(
        SYS_UNLINKAT,
        AT_FDCWD,
        drel.as_ptr() as u64,
        0,
        0,
        0,
        0,
    );
    let crm2 = handle_linux(SYS_RMDIR, cdir.as_ptr() as u64, 0, 0, 0, 0, 0);
    let fchdir_ok = mkc2 == 0
        && dfd_dir >= 3
        && fcd_ok
        && dfd_file >= 0
        && dst_ok
        && dfd_bad == -EBADF
        && dul == 0
        && crm2 == 0;

    let cwd_ok = mkc == 0
        && cd == 0
        && gc_ok
        && rfd >= 3
        && rst == 0
        && cdbad == -ENOENT
        && cdfile == -ENOTDIR
        && cup == 0
        && gc2_ok
        && gsmall == -ERANGE
        && cul == 0
        && crm == 0;

    /* rename 系：改名后旧路径 -ENOENT、新路径数据保留；目标已存在时默认替换
     * （新名字指向后来那个空文件，顺带验证 dcache 已清）；RENAME_NOREPLACE
     * 撞名 -EEXIST；目录改名到普通文件 -ENOTDIR；源不存在 -ENOENT。 */
    let rdata = b"rename-ok";
    let ra = b"/sys-ren-a\0";
    let rb = b"/sys-ren-b\0";
    let rc = b"/sys-ren-c\0";
    let rdir = b"/sys-ren-dir\0";
    let rafd = handle_linux(SYS_OPENAT, AT_FDCWD, ra.as_ptr() as u64, O_CREAT | O_RDWR, 0, 0, 0);
    let _ = handle_linux(SYS_WRITE, rafd as u64, rdata.as_ptr() as u64, rdata.len() as u64, 0, 0, 0);
    handle_linux(SYS_CLOSE, rafd as u64, 0, 0, 0, 0, 0);
    let rn1 = handle_linux(SYS_RENAME, ra.as_ptr() as u64, rb.as_ptr() as u64, 0, 0, 0, 0);
    let mut rdst: [u8; 144] = [0; 144];
    let rn_old = handle_linux(SYS_NEWFSTATAT, AT_FDCWD, ra.as_ptr() as u64, rdst.as_mut_ptr() as u64, 0, 0, 0);
    let rn_new = handle_linux(SYS_NEWFSTATAT, AT_FDCWD, rb.as_ptr() as u64, rdst.as_mut_ptr() as u64, 0, 0, 0);
    let rn_size = u64::from_ne_bytes(rdst[48..56].try_into().unwrap());
    let rafd2 = handle_linux(SYS_OPENAT, AT_FDCWD, ra.as_ptr() as u64, O_CREAT | O_RDWR, 0, 0, 0);
    handle_linux(SYS_CLOSE, rafd2 as u64, 0, 0, 0, 0, 0);
    let rcfd = handle_linux(SYS_OPENAT, AT_FDCWD, rc.as_ptr() as u64, O_CREAT | O_RDWR, 0, 0, 0);
    handle_linux(SYS_CLOSE, rcfd as u64, 0, 0, 0, 0, 0);
    let rn2 = handle_linux(SYS_RENAMEAT, AT_FDCWD, ra.as_ptr() as u64, AT_FDCWD, rb.as_ptr() as u64, 0, 0);
    let _ = handle_linux(SYS_NEWFSTATAT, AT_FDCWD, rb.as_ptr() as u64, rdst.as_mut_ptr() as u64, 0, 0, 0);
    let rn_size2 = u64::from_ne_bytes(rdst[48..56].try_into().unwrap());
    /* RENAME_NOREPLACE 需要一个**真实存在**的目标才能验证撞名 -EEXIST：
     * 上面的 rn2 把 ra 当源改名走了，这里重新建一个空文件作为目标。 */
    let rafd3 = handle_linux(SYS_OPENAT, AT_FDCWD, ra.as_ptr() as u64, O_CREAT | O_RDWR, 0, 0, 0);
    handle_linux(SYS_CLOSE, rafd3 as u64, 0, 0, 0, 0, 0);
    let rno = handle_linux(
        SYS_RENAMEAT2,
        AT_FDCWD,
        rc.as_ptr() as u64,
        AT_FDCWD,
        ra.as_ptr() as u64,
        RENAME_NOREPLACE,
        0,
    );
    let rnmk = handle_linux(SYS_MKDIR, rdir.as_ptr() as u64, 0o755, 0, 0, 0, 0);
    let rnd = handle_linux(SYS_RENAME, rdir.as_ptr() as u64, ra.as_ptr() as u64, 0, 0, 0, 0);
    let rnx = handle_linux(SYS_RENAME, b"/sys-ren-nope\0".as_ptr() as u64, rb.as_ptr() as u64, 0, 0, 0, 0);
    let rnu = handle_linux(SYS_UNLINKAT, AT_FDCWD, rb.as_ptr() as u64, 0, 0, 0, 0);
    let rnc = handle_linux(SYS_UNLINKAT, AT_FDCWD, rc.as_ptr() as u64, 0, 0, 0, 0);
    let rnrd = handle_linux(SYS_RMDIR, rdir.as_ptr() as u64, 0, 0, 0, 0, 0);
    let rna = handle_linux(SYS_UNLINKAT, AT_FDCWD, ra.as_ptr() as u64, 0, 0, 0, 0);
    let rename_ok = rn1 == 0
        && rn_old == -ENOENT
        && rn_new == 0
        && rn_size == rdata.len() as u64
        && rn2 == 0
        && rn_size2 == 0
        && rno == -EEXIST
        && rnmk == 0
        && rnd == -ENOTDIR
        && rnx == -ENOENT
        && rnu == 0
        && rnc == 0
        && rna == 0
        && rnrd == 0;

    /* M10.3 续：硬链接。两个名字共享同一 inode：写一个名字、另一个立刻可见；
     * st_ino 相同、st_nlink == 2；unlink 一个后另一个仍可读、nlink 回落为 1。
     * 错误路径：目录 -EPERM、同名冲突 -EEXIST、源不存在 -ENOENT。先 chdir
     * 回根，避免受 fchdir 用例结束时 cwd 悬空的影响。 */
    handle_linux(SYS_CHDIR, b"/\0".as_ptr() as u64, 0, 0, 0, 0, 0);
    let hdir = b"/sys-hl\0";
    let hmk = handle_linux(SYS_MKDIR, hdir.as_ptr() as u64, 0, 0, 0, 0, 0);
    let ha = b"/sys-hl/a.txt\0";
    let hfd_a = handle_linux(SYS_OPENAT, AT_FDCWD, ha.as_ptr() as u64, O_CREAT | O_RDWR, 0, 0, 0);
    let hdata = b"hl-src";
    let hw = if hfd_a >= 0 {
        handle_linux(SYS_WRITE, hfd_a as u64, hdata.as_ptr() as u64, hdata.len() as u64, 0, 0, 0)
    } else {
        -1
    };
    if hfd_a >= 0 {
        handle_linux(SYS_CLOSE, hfd_a as u64, 0, 0, 0, 0, 0);
    }
    let hb = b"/sys-hl/b.txt\0";
    let hl0 = handle_linux(SYS_LINK, ha.as_ptr() as u64, hb.as_ptr() as u64, 0, 0, 0, 0);

    let mut hsa = [0u8; 144];
    let hsa_r = handle_linux(SYS_NEWFSTATAT, AT_FDCWD, ha.as_ptr() as u64, hsa.as_mut_ptr() as u64, 0, 0, 0);
    let mut hsb = [0u8; 144];
    let hsb_r = handle_linux(SYS_NEWFSTATAT, AT_FDCWD, hb.as_ptr() as u64, hsb.as_mut_ptr() as u64, 0, 0, 0);
    let hino_a = u64::from_ne_bytes(hsa[8..16].try_into().unwrap());
    let hino_b = u64::from_ne_bytes(hsb[8..16].try_into().unwrap());
    let hnl_a = u64::from_ne_bytes(hsa[16..24].try_into().unwrap());
    let hnl_b = u64::from_ne_bytes(hsb[16..24].try_into().unwrap());

    /* 经 b 写入，再从 a 读：数据必须同步（同一 inode）。 */
    let hfd_b = handle_linux(SYS_OPENAT, AT_FDCWD, hb.as_ptr() as u64, O_RDWR, 0, 0, 0);
    let hdata2 = b"HL-HL-HL";
    let hw2 = if hfd_b >= 0 {
        handle_linux(SYS_WRITE, hfd_b as u64, hdata2.as_ptr() as u64, hdata2.len() as u64, 0, 0, 0)
    } else {
        -1
    };
    if hfd_b >= 0 {
        handle_linux(SYS_CLOSE, hfd_b as u64, 0, 0, 0, 0, 0);
    }
    let hfd_a2 = handle_linux(SYS_OPENAT, AT_FDCWD, ha.as_ptr() as u64, 0, 0, 0, 0);
    let mut hrb = [0u8; 32];
    let hr2 = if hfd_a2 >= 0 {
        handle_linux(SYS_READ, hfd_a2 as u64, hrb.as_mut_ptr() as u64, 32, 0, 0, 0)
    } else {
        -1
    };
    if hfd_a2 >= 0 {
        handle_linux(SYS_CLOSE, hfd_a2 as u64, 0, 0, 0, 0, 0);
    }

    /* 错误路径。 */
    let hperm = handle_linux(SYS_LINK, hdir.as_ptr() as u64, b"/sys-hl-dir\0".as_ptr() as u64, 0, 0, 0, 0);
    let hexist = handle_linux(SYS_LINK, hb.as_ptr() as u64, hb.as_ptr() as u64, 0, 0, 0, 0);
    let hnoent = handle_linux(
        SYS_LINK,
        b"/sys-hl-missing\0".as_ptr() as u64,
        b"/sys-hl-c\0".as_ptr() as u64,
        0,
        0,
        0,
        0,
    );

    /* 摘一个名字：另一个照旧可读、nlink 回落为 1。 */
    let hun = handle_linux(SYS_UNLINK, ha.as_ptr() as u64, 0, 0, 0, 0, 0);
    let mut hsb2 = [0u8; 144];
    let hsb2_r = handle_linux(SYS_NEWFSTATAT, AT_FDCWD, hb.as_ptr() as u64, hsb2.as_mut_ptr() as u64, 0, 0, 0);
    let hnl2 = u64::from_ne_bytes(hsb2[16..24].try_into().unwrap());
    let hfd_b2 = handle_linux(SYS_OPENAT, AT_FDCWD, hb.as_ptr() as u64, 0, 0, 0, 0);
    if hfd_b2 >= 0 {
        handle_linux(SYS_CLOSE, hfd_b2 as u64, 0, 0, 0, 0, 0);
    }
    let hcl = handle_linux(SYS_UNLINK, hb.as_ptr() as u64, 0, 0, 0, 0, 0);
    let hrm = handle_linux(SYS_RMDIR, hdir.as_ptr() as u64, 0, 0, 0, 0, 0);

    let hardlink_ok = hmk == 0
        && hfd_a >= 3
        && hw == hdata.len() as i64
        && hl0 == 0
        && hsa_r == 0
        && hsb_r == 0
        && hino_a == hino_b
        && hnl_a == 2
        && hnl_b == 2
        && hfd_b >= 3
        && hw2 == hdata2.len() as i64
        && hfd_a2 >= 3
        && hr2 == hdata2.len() as i64
        && hrb[..hdata2.len()] == hdata2[..]
        && hperm == -EPERM
        && hexist == -EEXIST
        && hnoent == -ENOENT
        && hun == 0
        && hsb2_r == 0
        && hnl2 == 1
        && hfd_b2 >= 3
        && hcl == 0
        && hrm == 0;

    /* pipe2(O_NONBLOCK) 空读 -EAGAIN、poll 就绪语义、F_DUPFD 复制读端。 */
    let mut pfds = [0i32; 2];
    let p2 = handle_linux(SYS_PIPE2, pfds.as_mut_ptr() as u64, O_NONBLOCK_U, 0, 0, 0, 0);
    let mut ebuf = [0u8; 8];
    let pe = handle_linux(SYS_READ, pfds[0] as u64, ebuf.as_mut_ptr() as u64, 8, 0, 0, 0);
    let mut idle = PollFd { fd: pfds[0], events: POLLIN, revents: POLLIN };
    let pidle = handle_linux(SYS_POLL, (&mut idle as *mut PollFd) as u64, 1, 0, 0, 0, 0);
    let pdata = b"pipe";
    let pw = handle_linux(
        SYS_WRITE,
        pfds[1] as u64,
        pdata.as_ptr() as u64,
        pdata.len() as u64,
        0,
        0,
        0,
    );
    let mut ready = PollFd { fd: pfds[0], events: POLLIN, revents: 0 };
    let pready = handle_linux(SYS_POLL, (&mut ready as *mut PollFd) as u64, 1, 0, 0, 0, 0);
    /* F_DUPFD 的 minfd 必须小于 VFS 的 FDS_MAX(256)，否则 vfs_dup_from 直接
     * 返回 -EINVAL；用 8 既高于 pipe 的两个 fd，也留出足够余量。 */
    let dup = handle_linux(SYS_FCNTL, pfds[0] as u64, F_DUPFD, 8, 0, 0, 0);
    let mut dbuf2 = [0u8; 8];
    let pdup = if dup >= 0 {
        handle_linux(SYS_READ, dup as u64, dbuf2.as_mut_ptr() as u64, 8, 0, 0, 0)
    } else {
        -1
    };
    if dup >= 0 {
        handle_linux(SYS_CLOSE, dup as u64, 0, 0, 0, 0, 0);
    }
    handle_linux(SYS_CLOSE, pfds[0] as u64, 0, 0, 0, 0, 0);
    handle_linux(SYS_CLOSE, pfds[1] as u64, 0, 0, 0, 0, 0);

    let pipe_ok = p2 == 0
        && pe == -EAGAIN
        && pidle == 0
        && idle.revents == 0
        && pw == pdata.len() as i64
        && pready == 1
        && (ready.revents & POLLIN) != 0
        && dup >= 8
        && pdup == pdata.len() as i64
        && dbuf2[..pdata.len()] == pdata[..];

    /* M10.4：文件元数据面。truncate/ftruncate（收缩、扩展补零）、open(O_TRUNC)、
     * chmod/fchmod/fchmodat（普通文件、目录、符号链接三种目标）、chown/fchown/
     * lchown/fchownat（uid/gid 传 -1 表示该项不改）、utimensat（显式值、
     * UTIME_OMIT、UTIME_NOW、times=NULL 的 touch 形态、pathname=NULL 的 futimens
     * 形态），以及 -EINVAL/-EISDIR/-EFBIG/-EOPNOTSUPP 四条错误路径。 */
    let mpath = b"/sys-meta.txt\0";
    let mdata = b"0123456789"; /* 10 字节 */
    let mfd = handle_linux(
        SYS_OPENAT,
        AT_FDCWD,
        mpath.as_ptr() as u64,
        O_CREAT | O_RDWR,
        0,
        0,
        0,
    );
    let mw = handle_linux(SYS_WRITE, mfd as u64, mdata.as_ptr() as u64, mdata.len() as u64, 0, 0, 0);
    let mut msb = [0u8; 144];
    let ms1 = handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb.as_mut_ptr() as u64, 0, 0, 0);
    let msize_full = u64::from_ne_bytes(msb[48..56].try_into().unwrap());

    /* O_TRUNC 命中已存在的文件：重新打开后长度归零。 */
    let mfd_t = handle_linux(SYS_OPENAT, AT_FDCWD, mpath.as_ptr() as u64, O_RDWR | O_TRUNC, 0, 0, 0);
    handle_linux(SYS_CLOSE, mfd_t as u64, 0, 0, 0, 0, 0);
    let mut msb_t = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_t.as_mut_ptr() as u64, 0, 0, 0);
    let msize_trunc = u64::from_ne_bytes(msb_t[48..56].try_into().unwrap());

    /* 原 fd 的写偏移仍停在 10，回绕后重写把内容恢复回来。 */
    handle_linux(SYS_LSEEK, mfd as u64, 0, 0, 0, 0, 0);
    let mw2 = handle_linux(SYS_WRITE, mfd as u64, mdata.as_ptr() as u64, mdata.len() as u64, 0, 0, 0);

    /* truncate(2) 收缩到 4；ftruncate(2) 扩展到 8，多出来的部分读回必须是 0。 */
    let mt = handle_linux(SYS_TRUNCATE, mpath.as_ptr() as u64, 4, 0, 0, 0, 0);
    let mut msb_4 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_4.as_mut_ptr() as u64, 0, 0, 0);
    let msize_4 = u64::from_ne_bytes(msb_4[48..56].try_into().unwrap());
    let mft = handle_linux(SYS_FTRUNCATE, mfd as u64, 8, 0, 0, 0, 0);
    let mut msb_8 = [0u8; 144];
    let mfstat8 = handle_linux(SYS_FSTAT, mfd as u64, msb_8.as_mut_ptr() as u64, 0, 0, 0, 0);
    let msize_8 = u64::from_ne_bytes(msb_8[48..56].try_into().unwrap());
    handle_linux(SYS_LSEEK, mfd as u64, 0, 0, 0, 0, 0);
    let mut mzero = [0xFFu8; 8];
    let mzr = handle_linux(SYS_READ, mfd as u64, mzero.as_mut_ptr() as u64, 8, 0, 0, 0);

    /* 错误路径：负长度 -EINVAL；目录截断在路径形态是 -EISDIR、在 fd 形态是
     * -EINVAL；超过 tmpfs 单文件上限是 -EFBIG（先判上限，不会真去分配）。 */
    let mtneg = handle_linux(SYS_TRUNCATE, mpath.as_ptr() as u64, (-1i64) as u64, 0, 0, 0, 0);
    let mdirp = b"/sys-meta-dir\0";
    let mmk = handle_linux(SYS_MKDIR, mdirp.as_ptr() as u64, 0o755, 0, 0, 0, 0);
    let mtdir = handle_linux(SYS_TRUNCATE, mdirp.as_ptr() as u64, 0, 0, 0, 0, 0);
    let mdirfd = handle_linux(SYS_OPENAT, AT_FDCWD, mdirp.as_ptr() as u64, O_DIRECTORY, 0, 0, 0);
    let mftdir = handle_linux(SYS_FTRUNCATE, mdirfd as u64, 0, 0, 0, 0, 0);
    let mtbig = handle_linux(SYS_TRUNCATE, mpath.as_ptr() as u64, (64u64 << 20) + 1, 0, 0, 0, 0);

    /* chmod 家族：普通文件三种入口、目录（顺带验证 st_mode 的 S_IFDIR 位），
     * flags 只认 AT_SYMLINK_NOFOLLOW，链接自身不可 chmod。 */
    let mc = handle_linux(SYS_CHMOD, mpath.as_ptr() as u64, 0o600, 0, 0, 0, 0);
    let mut msb_m = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_m.as_mut_ptr() as u64, 0, 0, 0);
    let mmode_600 = u32::from_ne_bytes(msb_m[24..28].try_into().unwrap()) & 0o7777;
    let mfcat = handle_linux(SYS_FCHMODAT, AT_FDCWD, mpath.as_ptr() as u64, 0o640, 0, 0, 0);
    let mut msb_m2 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_m2.as_mut_ptr() as u64, 0, 0, 0);
    let mmode_640 = u32::from_ne_bytes(msb_m2[24..28].try_into().unwrap()) & 0o7777;
    let mfcm = handle_linux(SYS_FCHMOD, mfd as u64, 0o644, 0, 0, 0, 0);
    let mut msb_m3 = [0u8; 144];
    let mfstat_m3 = handle_linux(SYS_FSTAT, mfd as u64, msb_m3.as_mut_ptr() as u64, 0, 0, 0, 0);
    let mmode_644 = u32::from_ne_bytes(msb_m3[24..28].try_into().unwrap()) & 0o7777;
    let mcd = handle_linux(SYS_CHMOD, mdirp.as_ptr() as u64, 0o700, 0, 0, 0, 0);
    let mut msb_d = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mdirp.as_ptr() as u64, msb_d.as_mut_ptr() as u64, 0, 0, 0);
    let dmode_700 = u32::from_ne_bytes(msb_d[24..28].try_into().unwrap());
    let mcbad = handle_linux(SYS_FCHMODAT, AT_FDCWD, mpath.as_ptr() as u64, 0o600, AT_SYMLINK_FOLLOW, 0, 0);
    let mlnk = b"/sys-meta.lnk\0";
    let msl = handle_linux(SYS_SYMLINK, mpath.as_ptr() as u64, mlnk.as_ptr() as u64, 0, 0, 0, 0);
    let mlc_self = handle_linux(SYS_FCHMODAT, AT_FDCWD, mlnk.as_ptr() as u64, 0o600, AT_SYMLINK_NOFOLLOW, 0, 0);
    let mlc_tgt = handle_linux(SYS_FCHMODAT, AT_FDCWD, mlnk.as_ptr() as u64, 0o600, 0, 0, 0);
    let mut msb_lt = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mlnk.as_ptr() as u64, msb_lt.as_mut_ptr() as u64, 0, 0, 0);
    let lt_mode = u32::from_ne_bytes(msb_lt[24..28].try_into().unwrap()) & 0o7777;

    /* chown 家族：显式值、双 -1 无操作、单 -1 只改另一项、lchown 只动链接自身。 */
    let mo = handle_linux(SYS_CHOWN, mpath.as_ptr() as u64, 1000, 100, 0, 0, 0);
    let mut msb_o = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_o.as_mut_ptr() as u64, 0, 0, 0);
    let muid_1000 = u32::from_ne_bytes(msb_o[28..32].try_into().unwrap());
    let mgid_100 = u32::from_ne_bytes(msb_o[32..36].try_into().unwrap());
    let monoop = handle_linux(SYS_CHOWN, mpath.as_ptr() as u64, (-1i64) as u64, (-1i64) as u64, 0, 0, 0);
    let mut msb_o2 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_o2.as_mut_ptr() as u64, 0, 0, 0);
    let muid_kept = u32::from_ne_bytes(msb_o2[28..32].try_into().unwrap());
    let mfo = handle_linux(SYS_FCHOWN, mfd as u64, 0, (-1i64) as u64, 0, 0, 0);
    let mut msb_o3 = [0u8; 144];
    handle_linux(SYS_FSTAT, mfd as u64, msb_o3.as_mut_ptr() as u64, 0, 0, 0, 0);
    let muid_0 = u32::from_ne_bytes(msb_o3[28..32].try_into().unwrap());
    let mgid_kept = u32::from_ne_bytes(msb_o3[32..36].try_into().unwrap());
    let mfoat = handle_linux(SYS_FCHOWNAT, AT_FDCWD, mpath.as_ptr() as u64, 7, 8, 0, 0);
    let mut msb_o4 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_o4.as_mut_ptr() as u64, 0, 0, 0);
    let muid_7 = u32::from_ne_bytes(msb_o4[28..32].try_into().unwrap());
    let mgid_8 = u32::from_ne_bytes(msb_o4[32..36].try_into().unwrap());
    let mlc = handle_linux(SYS_LCHOWN, mlnk.as_ptr() as u64, 33, 44, 0, 0, 0);
    let mut msb_l = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mlnk.as_ptr() as u64, msb_l.as_mut_ptr() as u64, AT_SYMLINK_NOFOLLOW, 0, 0);
    let luid_33 = u32::from_ne_bytes(msb_l[28..32].try_into().unwrap());
    let lgid_44 = u32::from_ne_bytes(msb_l[32..36].try_into().unwrap());
    let mut msb_o5 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_o5.as_mut_ptr() as u64, 0, 0, 0);
    let muid_still_7 = u32::from_ne_bytes(msb_o5[28..32].try_into().unwrap());

    /* utimensat：显式值 → OMIT 保住 atime → NOW 刷新 → futimens 形态 → touch。 */
    let mut mts = [0i64; 4];
    mts[0] = 1111;
    mts[1] = 222;
    mts[2] = 3333;
    mts[3] = 444;
    let mu = handle_linux(SYS_UTIMENSAT, AT_FDCWD, mpath.as_ptr() as u64, mts.as_ptr() as u64, 0, 0, 0);
    let mut msb_u = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_u.as_mut_ptr() as u64, 0, 0, 0);
    let ma_1111 = u64::from_ne_bytes(msb_u[72..80].try_into().unwrap());
    let ma_ns = u64::from_ne_bytes(msb_u[80..88].try_into().unwrap());
    let mm_3333 = u64::from_ne_bytes(msb_u[88..96].try_into().unwrap());
    let mm_ns = u64::from_ne_bytes(msb_u[96..104].try_into().unwrap());
    let mut mts_o = [0i64; 4];
    mts_o[1] = UTIME_OMIT;
    mts_o[2] = 5555;
    let mu_o = handle_linux(SYS_UTIMENSAT, AT_FDCWD, mpath.as_ptr() as u64, mts_o.as_ptr() as u64, 0, 0, 0);
    let mut msb_u2 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_u2.as_mut_ptr() as u64, 0, 0, 0);
    let ma_kept = u64::from_ne_bytes(msb_u2[72..80].try_into().unwrap());
    let mm_5555 = u64::from_ne_bytes(msb_u2[88..96].try_into().unwrap());
    let mut mts_n = [0i64; 4];
    mts_n[1] = UTIME_NOW;
    mts_n[3] = UTIME_NOW;
    let mu_n = handle_linux(SYS_UTIMENSAT, AT_FDCWD, mpath.as_ptr() as u64, mts_n.as_ptr() as u64, 0, 0, 0);
    let mut msb_u3 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_u3.as_mut_ptr() as u64, 0, 0, 0);
    let mm_now = u64::from_ne_bytes(msb_u3[88..96].try_into().unwrap());
    let mut mts_f = [0i64; 4];
    mts_f[0] = 777;
    mts_f[2] = 888;
    let mu_f = handle_linux(SYS_UTIMENSAT, mfd as u64, 0, mts_f.as_ptr() as u64, 0, 0, 0);
    let mut msb_u4 = [0u8; 144];
    handle_linux(SYS_FSTAT, mfd as u64, msb_u4.as_mut_ptr() as u64, 0, 0, 0, 0);
    let ma_777 = u64::from_ne_bytes(msb_u4[72..80].try_into().unwrap());
    let mm_888 = u64::from_ne_bytes(msb_u4[88..96].try_into().unwrap());
    let mut mts_bad = [0i64; 4];
    mts_bad[1] = 1_000_000_000;
    let mu_bad = handle_linux(SYS_UTIMENSAT, AT_FDCWD, mpath.as_ptr() as u64, mts_bad.as_ptr() as u64, 0, 0, 0);
    let mut mts_om = [0i64; 4];
    mts_om[1] = UTIME_OMIT;
    mts_om[3] = UTIME_OMIT;
    let mu_om = handle_linux(SYS_UTIMENSAT, AT_FDCWD, mpath.as_ptr() as u64, mts_om.as_ptr() as u64, 0, 0, 0);
    let mu_null = handle_linux(SYS_UTIMENSAT, AT_FDCWD, mpath.as_ptr() as u64, 0, 0, 0, 0);
    let mut msb_u5 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, mpath.as_ptr() as u64, msb_u5.as_mut_ptr() as u64, 0, 0, 0);
    let mm_touch = u64::from_ne_bytes(msb_u5[88..96].try_into().unwrap());
    let mu_flags = handle_linux(SYS_UTIMENSAT, AT_FDCWD, mpath.as_ptr() as u64, 0, AT_SYMLINK_FOLLOW, 0, 0);

    handle_linux(SYS_CLOSE, mfd as u64, 0, 0, 0, 0, 0);
    handle_linux(SYS_CLOSE, mdirfd as u64, 0, 0, 0, 0, 0);
    let mclean_l = handle_linux(SYS_UNLINK, mlnk.as_ptr() as u64, 0, 0, 0, 0, 0);
    let mclean_f = handle_linux(SYS_UNLINK, mpath.as_ptr() as u64, 0, 0, 0, 0, 0);
    let mclean_d = handle_linux(SYS_RMDIR, mdirp.as_ptr() as u64, 0, 0, 0, 0, 0);

    /* M10.13：credentials 三元组。自测窗口从 root（0,0,0,0）起步；
     * getresuid/getresgid 是三个独立输出参数（不是单个 24 字节结构）；
     * 经 setreuid/setresuid 降权后非 root 无法回到 0（-EPERM 正是 Linux 语义），
     * 恢复 root 只能直调 wenkernel_task_set_ids 桥。 */
    const IDK: u64 = u32::MAX as u64; // -1 = 该字段不变
    let mut cgr0 = [9u32; 1];
    let mut cge0 = [9u32; 1];
    let mut cgs0 = [9u32; 1];
    let cg0 = handle_linux(SYS_GETRESUID, cgr0.as_mut_ptr() as u64, cge0.as_mut_ptr() as u64, cgs0.as_mut_ptr() as u64, 0, 0, 0);
    let cg_bad = handle_linux(SYS_GETRESUID, 0, cge0.as_mut_ptr() as u64, cgs0.as_mut_ptr() as u64, 0, 0, 0);
    let csre = handle_linux(SYS_SETREUID, 1000, IDK, 0, 0, 0, 0);
    let mut cgr1 = [0u32; 1];
    let mut cge1 = [0u32; 1];
    let mut cgs1 = [0u32; 1];
    let cg1 = handle_linux(SYS_GETRESUID, cgr1.as_mut_ptr() as u64, cge1.as_mut_ptr() as u64, cgs1.as_mut_ptr() as u64, 0, 0, 0);
    let csrs = handle_linux(SYS_SETRESUID, IDK, 1000, IDK, 0, 0, 0);
    let mut cgr2 = [0u32; 1];
    let mut cge2 = [0u32; 1];
    let mut cgs2 = [0u32; 1];
    let cg2 = handle_linux(SYS_GETRESUID, cgr2.as_mut_ptr() as u64, cge2.as_mut_ptr() as u64, cgs2.as_mut_ptr() as u64, 0, 0, 0);
    let cperm = handle_linux(SYS_SETREUID, 0, IDK, 0, 0, 0, 0);
    unsafe { wenkernel_task_set_ids(0, 0, 0, 0) };
    let csrg = handle_linux(SYS_SETREGID, 100, IDK, 0, 0, 0, 0);
    let mut cgg3 = [0u32; 1];
    let mut cgh3 = [0u32; 1];
    let mut cgi3 = [0u32; 1];
    let cg3 = handle_linux(SYS_GETRESGID, cgg3.as_mut_ptr() as u64, cgh3.as_mut_ptr() as u64, cgi3.as_mut_ptr() as u64, 0, 0, 0);
    let csresg = handle_linux(SYS_SETRESGID, IDK, 100, IDK, 0, 0, 0);
    let mut cgg4 = [0u32; 1];
    let mut cgh4 = [0u32; 1];
    let mut cgi4 = [0u32; 1];
    let cg4 = handle_linux(SYS_GETRESGID, cgg4.as_mut_ptr() as u64, cgh4.as_mut_ptr() as u64, cgi4.as_mut_ptr() as u64, 0, 0, 0);
    let cgperm = handle_linux(SYS_SETREGID, 0, IDK, 0, 0, 0, 0);
    unsafe { wenkernel_task_set_ids(0, 0, 0, 0) };
    let csrst = handle_linux(SYS_SETRESUID, 0, 0, 0, 0, 0, 0); // root 可任设
    let mut cgr5 = [9u32; 1];
    let mut cge5 = [9u32; 1];
    let mut cgs5 = [9u32; 1];
    let cg5 = handle_linux(SYS_GETRESUID, cgr5.as_mut_ptr() as u64, cge5.as_mut_ptr() as u64, cgs5.as_mut_ptr() as u64, 0, 0, 0);
    /* setuid 本体：root 降权后 r/e 同步；非 root 不能设 0。 */
    let csu = handle_linux(SYS_SETUID, 1000, 0, 0, 0, 0, 0);
    let mut cgr6 = [9u32; 1];
    let mut cge6 = [9u32; 1];
    let mut cgs6 = [9u32; 1];
    let cg6 = handle_linux(SYS_GETRESUID, cgr6.as_mut_ptr() as u64, cge6.as_mut_ptr() as u64, cgs6.as_mut_ptr() as u64, 0, 0, 0);
    let csu_perm = handle_linux(SYS_SETUID, 0, 0, 0, 0, 0, 0);
    unsafe { wenkernel_task_set_ids(0, 0, 0, 0) };

    /* M10.13：utimes（235）。timeval {sec,usec}×2，atime=tv[0]、mtime=tv[1]；
     * tv=NULL 等价 touch；usec 越界 [0,1e6) 是 -EINVAL；path=NULL 是 -EFAULT。 */
    let xupath = b"/sys-utimes.tmp\0";
    let ufd = handle_linux(SYS_OPENAT, AT_FDCWD, xupath.as_ptr() as u64, O_CREAT | O_RDWR, 0o644, 0, 0);
    let utv = [12345i64, 0, 54321, 500_000];
    let cu = handle_linux(SYS_UTIMES, xupath.as_ptr() as u64, utv.as_ptr() as u64, 0, 0, 0, 0);
    let mut uxb1 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, xupath.as_ptr() as u64, uxb1.as_mut_ptr() as u64, 0, 0, 0);
    let ua_sec = u64::from_ne_bytes(uxb1[72..80].try_into().unwrap());
    let ua_ns = u64::from_ne_bytes(uxb1[80..88].try_into().unwrap());
    let um_sec = u64::from_ne_bytes(uxb1[88..96].try_into().unwrap());
    let um_ns = u64::from_ne_bytes(uxb1[96..104].try_into().unwrap());
    let cu_null = handle_linux(SYS_UTIMES, xupath.as_ptr() as u64, 0, 0, 0, 0, 0);
    let mut uxb2 = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, xupath.as_ptr() as u64, uxb2.as_mut_ptr() as u64, 0, 0, 0);
    let um_now = u64::from_ne_bytes(uxb2[88..96].try_into().unwrap());
    let utv_bad = [0i64, 0, 0, 1_000_000];
    let cu_bad = handle_linux(SYS_UTIMES, xupath.as_ptr() as u64, utv_bad.as_ptr() as u64, 0, 0, 0, 0);
    let cu_efault = handle_linux(SYS_UTIMES, 0, utv.as_ptr() as u64, 0, 0, 0, 0);
    handle_linux(SYS_CLOSE, ufd as u64, 0, 0, 0, 0, 0);
    let uclean = handle_linux(SYS_UNLINK, xupath.as_ptr() as u64, 0, 0, 0, 0, 0);

    /* M10.16：现代工具链面——statx 全字段、sendfile/copy_file_range 的内容
     * 等价、fallocate 的扩展不缩容、fchmodat2 与 sync* 的成功路径。 */
    let m16src = b"/sys-m1016.src\0";
    let m16data = b"hello world";
    let ysrc = handle_linux(
        SYS_OPENAT, AT_FDCWD, m16src.as_ptr() as u64, O_CREAT | O_RDWR, 0o644, 0, 0,
    );
    let yw = handle_linux(SYS_WRITE, ysrc as u64, m16data.as_ptr() as u64, m16data.len() as u64, 0, 0, 0);
    let yl = handle_linux(SYS_LSEEK, ysrc as u64, 0, 0, 0, 0, 0);
    let mut yst = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, m16src.as_ptr() as u64, yst.as_mut_ptr() as u64, 0, 0, 0);
    let yino = u64::from_ne_bytes(yst[8..16].try_into().unwrap());
    let mut yx = [0u8; 256];
    let y_sx = handle_linux(SYS_STATX, AT_FDCWD, m16src.as_ptr() as u64, 0, 0x7ff, yx.as_mut_ptr() as u64, 0);
    let y_mask = u32::from_ne_bytes(yx[0..4].try_into().unwrap());
    let y_sxino = u64::from_ne_bytes(yx[32..40].try_into().unwrap());
    let y_sxsize = u64::from_ne_bytes(yx[40..48].try_into().unwrap());
    let y_sxmode = u16::from_ne_bytes(yx[28..30].try_into().unwrap());
    let y_sxnlink = u32::from_ne_bytes(yx[16..20].try_into().unwrap());
    let y_sxefault = handle_linux(SYS_STATX, AT_FDCWD, m16src.as_ptr() as u64, 0, 0, 0, 0);
    /* AT_EMPTY_PATH：空路径 + 文件 fd（glibc 的 fstat 快路径）。 */
    let y_sxempty = handle_linux(SYS_STATX, ysrc as u64, b"\0".as_ptr() as u64, AT_EMPTY_PATH, 0x7ff, yx.as_mut_ptr() as u64, 0);

    let ydstp = b"/sys-m1016.dst\0";
    let ydst = handle_linux(SYS_OPENAT, AT_FDCWD, ydstp.as_ptr() as u64, O_CREAT | O_WRONLY | O_TRUNC, 0o600, 0, 0);
    let y_sf = handle_linux(SYS_SENDFILE, ydst as u64, ysrc as u64, 0, m16data.len() as u64, 0, 0);
    let yrd = handle_linux(SYS_OPENAT, AT_FDCWD, ydstp.as_ptr() as u64, 0, 0, 0, 0);
    let mut yrbuf = [0u8; 32];
    let y_r = handle_linux(SYS_READ, yrd as u64, yrbuf.as_mut_ptr() as u64, 32, 0, 0, 0);
    let y_sfok = y_r == m16data.len() as i64 && yrbuf[..m16data.len()] == m16data[..];

    /* sendfile 的 offset 指针形态：读 5 字节、写回 5，且不改 in_fd 游标。 */
    let yoff = [0i64];
    let ydst2p = b"/sys-m1016.dst2\0";
    let ydst2 = handle_linux(SYS_OPENAT, AT_FDCWD, ydst2p.as_ptr() as u64, O_CREAT | O_WRONLY | O_TRUNC, 0o600, 0, 0);
    let y_sf2 = handle_linux(SYS_SENDFILE, ydst2 as u64, ysrc as u64, yoff.as_ptr() as u64, 5, 0, 0);
    let y_sf2off = yoff[0];
    let y_sf2cur = handle_linux(SYS_LSEEK, ysrc as u64, 0, 1, 0, 0, 0);

    let ydst3p = b"/sys-m1016.dst3\0";
    let ydst3 = handle_linux(SYS_OPENAT, AT_FDCWD, ydst3p.as_ptr() as u64, O_CREAT | O_WRONLY | O_TRUNC, 0o600, 0, 0);
    handle_linux(SYS_LSEEK, ysrc as u64, 0, 0, 0, 0, 0);
    let y_cfr = handle_linux(SYS_COPY_FILE_RANGE, ysrc as u64, 0, ydst3 as u64, 0, m16data.len() as u64, 0);
    let yrd3 = handle_linux(SYS_OPENAT, AT_FDCWD, ydst3p.as_ptr() as u64, 0, 0, 0, 0);
    let mut yrbuf3 = [0u8; 32];
    let y_r3 = handle_linux(SYS_READ, yrd3 as u64, yrbuf3.as_mut_ptr() as u64, 32, 0, 0, 0);
    let y_cfrok = y_r3 == m16data.len() as i64 && yrbuf3[..m16data.len()] == m16data[..];

    /* M15 第八批：splice 文件→管道、tee 管道→管道（不消费源）、splice
     * 管道→文件，最后读回校验。管道容量 1 KiB，数据 11 字节远小于上限。 */
    let mut ypfds = [0i64; 2];
    let y_pipe1 = handle_linux(SYS_PIPE, ypfds.as_mut_ptr() as u64, 0, 0, 0, 0, 0);
    let mut ypfds2 = [0i64; 2];
    let y_pipe2 = handle_linux(SYS_PIPE, ypfds2.as_mut_ptr() as u64, 0, 0, 0, 0, 0);
    handle_linux(SYS_LSEEK, ysrc as u64, 0, 0, 0, 0, 0);
    let y_sp = handle_linux(SYS_SPLICE, ysrc as u64, 0, ypfds[1] as u64, 0, m16data.len() as u64, 0);
    let y_tee = handle_linux(SYS_TEE, ypfds[0] as u64, ypfds2[1] as u64, m16data.len() as u64, 0, 0, 0);
    let ydst4p = b"/sys-m1016.dst4\0";
    let ydst4 = handle_linux(SYS_OPENAT, AT_FDCWD, ydst4p.as_ptr() as u64, O_CREAT | O_WRONLY | O_TRUNC, 0o600, 0, 0);
    let y_sp2 = handle_linux(SYS_SPLICE, ypfds2[0] as u64, 0, ydst4 as u64, 0, m16data.len() as u64, 0);
    let yrd4 = handle_linux(SYS_OPENAT, AT_FDCWD, ydst4p.as_ptr() as u64, 0, 0, 0, 0);
    let mut yrbuf4 = [0u8; 32];
    let y_r4 = handle_linux(SYS_READ, yrd4 as u64, yrbuf4.as_mut_ptr() as u64, 32, 0, 0, 0);
    let y_splice_ok = y_pipe1 == 0 && y_pipe2 == 0
        && y_sp == m16data.len() as i64
        && y_tee == m16data.len() as i64
        && y_sp2 == m16data.len() as i64
        && y_r4 == m16data.len() as i64
        && yrbuf4[..m16data.len()] == m16data[..];

    /* M15 第九批：密钥环端到端（add_key → keyctl SEARCH → keyctl READ），
     * 覆盖用户指针拷贝、负数特殊 id 与二段式返回长度。 */
    let yk_type = b"user\0";
    let yk_desc = b"wenkernel-m16-key\0";
    let yk_pay = b"kdata";
    let y_key = handle_linux(
        SYS_ADD_KEY,
        yk_type.as_ptr() as u64,
        yk_desc.as_ptr() as u64,
        yk_pay.as_ptr() as u64,
        yk_pay.len() as u64,
        KEY_SPEC_SESSION_KEYRING as u64,
        0,
    );
    let y_key_found = handle_linux(
        SYS_KEYCTL,
        KEYCTL_SEARCH,
        KEY_SPEC_SESSION_KEYRING as u64,
        yk_type.as_ptr() as u64,
        yk_desc.as_ptr() as u64,
        0,
        0,
    );
    let mut yk_buf = [0u8; 8];
    let y_key_read = handle_linux(
        SYS_KEYCTL,
        KEYCTL_READ,
        y_key as u64,
        yk_buf.as_mut_ptr() as u64,
        yk_buf.len() as u64,
        0,
        0,
    );
    let y_key_ok = y_key > 0
        && y_key_found == y_key
        && y_key_read == yk_pay.len() as i64
        && yk_buf[..yk_pay.len()] == yk_pay[..];
    /* 同一个 type+desc 再 add_key 必须返回同一个 key 序号（更新语义）。 */
    let y_key2 = handle_linux(
        SYS_ADD_KEY,
        yk_type.as_ptr() as u64,
        yk_desc.as_ptr() as u64,
        yk_pay.as_ptr() as u64,
        yk_pay.len() as u64,
        KEY_SPEC_SESSION_KEYRING as u64,
        0,
    );
    let y_key_ok = y_key_ok && y_key2 == y_key;

    let y_fa = handle_linux(SYS_FALLOCATE, ysrc as u64, 0, 0, 100, 0, 0);
    let mut yfs = [0u8; 144];
    handle_linux(SYS_FSTAT, ysrc as u64, yfs.as_mut_ptr() as u64, 0, 0, 0, 0);
    let y_fasize = u64::from_ne_bytes(yfs[48..56].try_into().unwrap());
    let y_fa2 = handle_linux(SYS_FALLOCATE, ysrc as u64, 0, 0, 10, 0, 0);
    handle_linux(SYS_FSTAT, ysrc as u64, yfs.as_mut_ptr() as u64, 0, 0, 0, 0);
    let y_fasize2 = u64::from_ne_bytes(yfs[48..56].try_into().unwrap());
    let y_fa_unsup = handle_linux(SYS_FALLOCATE, ysrc as u64, 1, 0, 10, 0, 0);

    let y_fc2 = handle_linux(SYS_FCHMODAT2, AT_FDCWD, m16src.as_ptr() as u64, 0o600, 0, 0, 0);
    let mut yms = [0u8; 144];
    handle_linux(SYS_NEWFSTATAT, AT_FDCWD, m16src.as_ptr() as u64, yms.as_mut_ptr() as u64, 0, 0, 0);
    let y_fc2mode = u32::from_ne_bytes(yms[24..28].try_into().unwrap()) & 0o7777;
    let y_fc2bad = handle_linux(SYS_FCHMODAT2, AT_FDCWD, m16src.as_ptr() as u64, 0o600, 0x800, 0, 0);
    let y_syncfs = handle_linux(SYS_SYNCFS, ysrc as u64, 0, 0, 0, 0, 0);
    let y_sfr = handle_linux(SYS_SYNC_FILE_RANGE, ysrc as u64, 0, 0, 0, 0, 0);

    for yfd in [ysrc, ydst, yrd, ydst2, ydst3, yrd3, ydst4, yrd4,
                ypfds[0], ypfds[1], ypfds2[0], ypfds2[1]] {
        handle_linux(SYS_CLOSE, yfd as u64, 0, 0, 0, 0, 0);
    }
    let y_rm1 = handle_linux(SYS_UNLINK, m16src.as_ptr() as u64, 0, 0, 0, 0, 0);
    let y_rm2 = handle_linux(SYS_UNLINK, ydstp.as_ptr() as u64, 0, 0, 0, 0, 0);
    let y_rm3 = handle_linux(SYS_UNLINK, ydst2p.as_ptr() as u64, 0, 0, 0, 0, 0);
    let y_rm4 = handle_linux(SYS_UNLINK, ydst3p.as_ptr() as u64, 0, 0, 0, 0, 0);
    let y_rm5 = handle_linux(SYS_UNLINK, ydst4p.as_ptr() as u64, 0, 0, 0, 0, 0);
    let y_clean = [y_rm1, y_rm2, y_rm3, y_rm4, y_rm5].iter().filter(|&&v| v == 0).count();

    let creds_ok = cg0 == 0 && cgr0[0] == 0 && cge0[0] == 0 && cgs0[0] == 0
        && cg_bad == -EFAULT
        && csre == 0 && cg1 == 0 && cgr1[0] == 1000 && cge1[0] == 0 && cgs1[0] == 0
        && csrs == 0 && cg2 == 0 && cgr2[0] == 1000 && cge2[0] == 1000 && cgs2[0] == 1000
        && cperm == -EPERM
        && csrg == 0 && cg3 == 0 && cgg3[0] == 100 && cgh3[0] == 0 && cgi3[0] == 0
        && csresg == 0 && cg4 == 0 && cgg4[0] == 100 && cgh4[0] == 100 && cgi4[0] == 100
        && cgperm == -EPERM
        && csrst == 0 && cg5 == 0 && cgr5[0] == 0 && cge5[0] == 0 && cgs5[0] == 0
        && csu == 0 && cg6 == 0 && cgr6[0] == 1000 && cge6[0] == 1000 && cgs6[0] == 1000
        && csu_perm == -EPERM;
    let utimes_ok = ufd >= 3 && cu == 0
        && ua_sec == 12345 && ua_ns == 0 && um_sec == 54321 && um_ns == 500_000_000
        && cu_null == 0 && um_now != 54321
        && cu_bad == -EINVAL && cu_efault == -EFAULT && uclean == 0;
    let modern_ok = ysrc >= 3 && yw == m16data.len() as i64 && yl == 0
        && y_sx == 0 && y_mask == 0x7ff && y_sxino == yino
        && y_sxsize == m16data.len() as u64
        && ((y_sxmode as u32) & 0o7777) == 0o644 && y_sxnlink == 1
        && y_sxefault == -EFAULT && y_sxempty == 0
        && ydst >= 3 && y_sf == m16data.len() as i64 && y_sfok
        && y_sf2 == 5 && y_sf2off == 5 && y_sf2cur == 11
        && y_cfr == m16data.len() as i64 && y_cfrok
        && y_fa == 0 && y_fasize == 100 && y_fa2 == 0 && y_fasize2 == 100
        && y_fa_unsup == -EOPNOTSUPP
        && y_fc2 == 0 && y_fc2mode == 0o600 && y_fc2bad == -EINVAL
        && y_syncfs == 0 && y_sfr == 0 && y_clean == 5
        && y_splice_ok
        && y_key_ok;

    let meta_ok = mfd >= 3
        && ms1 == 0
        && mw == mdata.len() as i64
        && msize_full == mdata.len() as u64
        && mfd_t >= 3
        && msize_trunc == 0
        && mw2 == mdata.len() as i64
        && mt == 0
        && msize_4 == 4
        && mft == 0
        && mfstat8 == 0
        && msize_8 == 8
        && mzr == 8
        && mzero == *b"0123\0\0\0\0"
        && mtneg == -EINVAL
        && mmk == 0
        && mtdir == -EISDIR
        && mdirfd >= 3
        && mftdir == -EINVAL
        && mtbig == -EFBIG
        && mc == 0
        && mmode_600 == 0o600
        && mfcat == 0
        && mmode_640 == 0o640
        && mfcm == 0
        && mfstat_m3 == 0
        && mmode_644 == 0o644
        && mcd == 0
        && dmode_700 == 0o040700
        && mcbad == -EINVAL
        && msl == 0
        && mlc_self == -EOPNOTSUPP
        && mlc_tgt == 0
        && lt_mode == 0o600
        && mo == 0
        && muid_1000 == 1000
        && mgid_100 == 100
        && monoop == 0
        && muid_kept == 1000
        && mfo == 0
        && muid_0 == 0
        && mgid_kept == 100
        && mfoat == 0
        && muid_7 == 7
        && mgid_8 == 8
        && mlc == 0
        && luid_33 == 33
        && lgid_44 == 44
        && muid_still_7 == 7
        && mu == 0
        && ma_1111 == 1111
        && ma_ns == 222
        && mm_3333 == 3333
        && mm_ns == 444
        && mu_o == 0
        && ma_kept == 1111
        && mm_5555 == 5555
        && mu_n == 0
        && mm_now != 5555
        && mu_f == 0
        && ma_777 == 777
        && mm_888 == 888
        && mu_bad == -EINVAL
        && mu_om == 0
        && mu_null == 0
        && mm_touch != 888
        && mu_flags == -EINVAL
        && mclean_l == 0
        && mclean_f == 0
        && mclean_d == 0;

    /* eventfd/eventfd2：计数读写、poll 就绪、非阻塞 EAGAIN、非法标志、
     * 非法写入值/长度与 EFD_SEMAPHORE 每次读 1。 */
    let mut eventfd_ok = true;
    let efd = handle_linux(
        SYS_EVENTFD2,
        0,
        (EFD_NONBLOCK | EFD_CLOEXEC) as u64,
        0,
        0,
        0,
        0,
    );
    let efd_bad = handle_linux(SYS_EVENTFD2, 0, 0x4000_0000, 0, 0, 0, 0);
    eventfd_ok &= efd >= 3 && efd_bad == -EINVAL;
    if efd >= 3 {
        let mut evw = [0u8; 8];
        evw.copy_from_slice(&5u64.to_ne_bytes());
        let ew = handle_linux(SYS_WRITE, efd as u64, evw.as_ptr() as u64, 8, 0, 0, 0);
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(efd as i32).to_ne_bytes());
        pfd[4..6].copy_from_slice(&1u16.to_ne_bytes()); /* POLLIN */
        let ep = handle_linux(SYS_POLL, pfd.as_ptr() as u64, 1, 0, 0, 0, 0);
        let revents = i16::from_ne_bytes([pfd[6], pfd[7]]);
        let mut evr = [0u8; 8];
        let er = handle_linux(SYS_READ, efd as u64, evr.as_mut_ptr() as u64, 8, 0, 0, 0);
        let rv = u64::from_ne_bytes(evr);
        let er2 = handle_linux(SYS_READ, efd as u64, evr.as_mut_ptr() as u64, 8, 0, 0, 0);
        let mut evmax = [0u8; 8];
        evmax.copy_from_slice(&u64::MAX.to_ne_bytes());
        let ewmax = handle_linux(SYS_WRITE, efd as u64, evmax.as_ptr() as u64, 8, 0, 0, 0);
        let ewshort = handle_linux(SYS_WRITE, efd as u64, evw.as_ptr() as u64, 4, 0, 0, 0);
        let eok = ew == 8
            && ep == 1
            && (revents & 1) != 0
            && er == 8
            && rv == 5
            && er2 == -EAGAIN
            && ewmax == -EINVAL
            && ewshort == -EINVAL;
        if !eok {
            crate::klog!(
                "[selftest] eventfd efd={} ew={} ep={} rev={:#x} er={} rv={} er2={} ewmax={} ewshort={}",
                efd, ew, ep, revents, er, rv, er2, ewmax, ewshort
            );
        }
        eventfd_ok &= eok;
        handle_linux(SYS_CLOSE, efd as u64, 0, 0, 0, 0, 0);
    } else {
        crate::klog!("[selftest] eventfd create efd={} bad={}", efd, efd_bad);
        eventfd_ok = false;
    }
    let esem = handle_linux(
        SYS_EVENTFD2,
        0,
        (EFD_NONBLOCK | EFD_SEMAPHORE) as u64,
        0,
        0,
        0,
        0,
    );
    if esem >= 3 {
        let mut v = [0u8; 8];
        v.copy_from_slice(&3u64.to_ne_bytes());
        let sw = handle_linux(SYS_WRITE, esem as u64, v.as_ptr() as u64, 8, 0, 0, 0);
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        let mut c = [0u8; 8];
        let mut d = [0u8; 8];
        let r1 = handle_linux(SYS_READ, esem as u64, a.as_mut_ptr() as u64, 8, 0, 0, 0);
        let r2 = handle_linux(SYS_READ, esem as u64, b.as_mut_ptr() as u64, 8, 0, 0, 0);
        let r3 = handle_linux(SYS_READ, esem as u64, c.as_mut_ptr() as u64, 8, 0, 0, 0);
        let r4 = handle_linux(SYS_READ, esem as u64, d.as_mut_ptr() as u64, 8, 0, 0, 0);
        let sok = sw == 8
            && r1 == 8
            && r2 == 8
            && r3 == 8
            && u64::from_ne_bytes(a) == 1
            && u64::from_ne_bytes(b) == 1
            && u64::from_ne_bytes(c) == 1
            && r4 == -EAGAIN;
        if !sok {
            crate::klog!(
                "[selftest] eventfd sem esem={} sw={} r={}/{}/{}/{} v={}/{}/{}",
                esem, sw, r1, r2, r3, r4,
                u64::from_ne_bytes(a), u64::from_ne_bytes(b), u64::from_ne_bytes(c)
            );
        }
        eventfd_ok &= sok;
        handle_linux(SYS_CLOSE, esem as u64, 0, 0, 0, 0, 0);
    } else {
        eventfd_ok = false;
    }

    let fs_ok = fd >= 3
        && w == data.len() as i64
        && l == 0
        && r == data.len() as i64
        && rbuf[..data.len()] == data[..]
        && fs == 0
        && cl == 0
        && dfd >= 3
        && g > 0
        && pipe_ok
        && link_ok
        && hardlink_ok
        && dirent_ok
        && cwd_ok
        && rename_ok
        && fchdir_ok
        && meta_ok
        && creds_ok
        && utimes_ok
        && modern_ok
        && eventfd_ok;

    /* 自测只返回一个 bool，失败时串口只有 FAIL；失败路径把每个分组与关键
     * 返回值打出来，避免“改一版猜一版”。只在失败时输出，正常启动不变。 */
    if !fs_ok {
        crate::klog!(
            "[selftest] fs basic fd={} w={} l={} r={} stat={} close={} dfd={} gd={}",
            fd, w, l, r, fs, cl, dfd, g
        );
        crate::klog!(
            "[selftest] fs groups pipe={} link={} hardlink={} dirent={} cwd={} rename={} fchdir={} meta={}",
            pipe_ok as u8,
            link_ok as u8,
            hardlink_ok as u8,
            dirent_ok as u8,
            cwd_ok as u8,
            rename_ok as u8,
            fchdir_ok as u8,
            meta_ok as u8
        );
        if !link_ok {
            crate::klog!(
                "[selftest] link sl={} rl={} tl={} rla={} lfd={} lr={} ls={} lsm={:o} stf={} stm={:o}",
                sl, rl, tgt_len as i64, rla, lfd, lr, ls, lsmode, stf, stmode
            );
            crate::klog!("[selftest] link2 dsl={} dop={} slo={} lop={}", dsl, dop, slo, lop);
        }
        if !dirent_ok {
            crate::klog!(
                "[selftest] dirent mk={} mkdup={} ifd={} rmfull={} undir={} ul={} stgone={} rm={}",
                mk, mkdup, ifd, rmfull, undir, ul, stgone, rm
            );
            crate::klog!(
                "[selftest] dirent2 stgone2={} ullnk={} stgt={} stlkgone={}",
                stgone2, ullnk, stgt, stlkgone
            );
        }
        if !cwd_ok {
            crate::klog!(
                "[selftest] cwd mkc={} cd={} gc={} rfd={} rst={} cdbad={} cdfile={} cup={}",
                mkc, cd, gc, rfd, rst, cdbad, cdfile, cup
            );
            crate::klog!(
                "[selftest] cwd2 gc2={} gsmall={} cul={} crm={} gcok={} gc2ok={}",
                gc2, gsmall, cul, crm, gc_ok as u8, gc2_ok as u8
            );
        }
        if !rename_ok {
            crate::klog!(
                "[selftest] ren rn1={} old={} new={} sz={} rn2={} sz2={} rno={} mk={}",
                rn1, rn_old, rn_new, rn_size, rn2, rn_size2, rno, rnmk
            );
            crate::klog!(
                "[selftest] ren2 rnd={} rnx={} rnu={} rnc={} rna={} rnrd={}",
                rnd, rnx, rnu, rnc, rna, rnrd
            );
        }
        if !fchdir_ok {
            crate::klog!(
                "[selftest] fch mkc2={} dfd={} fcd={} fcdok={} dfile={} dok={} dbad={} dul={} crm2={}",
                mkc2, dfd_dir, fcd, fcd_ok as u8, dfd_file, dst_ok as u8, dfd_bad, dul, crm2
            );
        }
        if !hardlink_ok {
            crate::klog!(
                "[selftest] hl hmk={} hfa={} hw={} hl0={} hsa={} hsb={} inoa={} inob={} nla={} nlb={}",
                hmk, hfd_a, hw, hl0, hsa_r, hsb_r, hino_a, hino_b, hnl_a, hnl_b
            );
            crate::klog!(
                "[selftest] hl2 hfb={} hw2={} hfa2={} hr2={} perm={} exist={} noent={} un={} nl2={} cl={} rm={}",
                hfd_b, hw2, hfd_a2, hr2, hperm, hexist, hnoent, hun, hnl2, hcl, hrm
            );
        }
        if !pipe_ok {
            crate::klog!(
                "[selftest] pipe p2={} pe={} pidle={} irev={} pw={} pready={} rev={} dup={} pdup={}",
                p2, pe, pidle, idle.revents, pw, pready, ready.revents, dup, pdup
            );
        }
        if !meta_ok {
            crate::klog!(
                "[selftest] meta1 mfd={} ms1={} mw={} full={} mfdt={} trunc={} mw2={} mt={} s4={} mft={}",
                mfd, ms1, mw, msize_full, mfd_t, msize_trunc, mw2, mt, msize_4, mft
            );
            crate::klog!(
                "[selftest] meta2 fstat8={} s8={} mzr={} z0={} mtneg={} mmk={} mtdir={} mdirfd={} mftdir={} mtbig={}",
                mfstat8, msize_8, mzr, mzero[0], mtneg, mmk, mtdir, mdirfd, mftdir, mtbig
            );
            crate::klog!(
                "[selftest] meta3 mc={} m600={:o} mfcat={} m640={:o} mfcm={} mfst={} m644={:o} mcd={} d700={:o} mcbad={}",
                mc, mmode_600, mfcat, mmode_640, mfcm, mfstat_m3, mmode_644, mcd, dmode_700, mcbad
            );
            crate::klog!(
                "[selftest] meta4 msl={} self={} tgt={} ltmode={:o} mo={} uid1000={} gid100={} mono={} kept={}",
                msl, mlc_self, mlc_tgt, lt_mode, mo, muid_1000, mgid_100, monoop, muid_kept
            );
            crate::klog!(
                "[selftest] meta5 mfo={} uid0={} gkeep={} mfoat={} uid7={} gid8={} mlc={} luid={} lgid={} still={}",
                mfo, muid_0, mgid_kept, mfoat, muid_7, mgid_8, mlc, luid_33, lgid_44, muid_still_7
            );
            crate::klog!(
                "[selftest] meta6 mu={} a={} ans={} m={} mns={} muo={} ak={} m5555={} mun={} mnow={}",
                mu, ma_1111, ma_ns, mm_3333, mm_ns, mu_o, ma_kept, mm_5555, mu_n, mm_now
            );
            crate::klog!(
                "[selftest] meta7 muf={} a777={} m888={} mubad={} muom={} munull={} mtouch={} muflags={} cl={}/{}/{}",
                mu_f, ma_777, mm_888, mu_bad, mu_om, mu_null, mm_touch, mu_flags, mclean_l, mclean_f, mclean_d
            );
            crate::klog!(
                "[selftest] creds g0={} r={}/{}/{} bad={} sre={} r1={}/{}/{} srs={} r2={}/{}/{} perm={}",
                cg0, cgr0[0], cge0[0], cgs0[0], cg_bad, csre, cgr1[0], cge1[0], cgs1[0], csrs, cgr2[0], cge2[0], cgs2[0], cperm
            );
            crate::klog!(
                "[selftest] creds2 rg={} g3={}/{}/{} rgs={} g4={}/{}/{} gperm={} rst={} g5={}/{}/{} su={} g6={}/{}/{} sperm={}",
                csrg, cgg3[0], cgh3[0], cgi3[0], csresg, cgg4[0], cgh4[0], cgi4[0], cgperm, csrst, cgr5[0], cge5[0], cgs5[0],
                csu, cgr6[0], cge6[0], cgs6[0], csu_perm
            );
            crate::klog!(
                "[selftest] utimes fd={} cu={} a={}/{} m={}/{} null={} now={} bad={} ef={} cl={}",
                ufd, cu, ua_sec, ua_ns, um_sec, um_ns, cu_null, um_now, cu_bad, cu_efault, uclean
            );
        }
        if !modern_ok {
            crate::klog!(
                "[selftest] m16 stx={} mask={:x} ino={}/{} sz={} mode={:o} nl={} ef={} emp={}",
                y_sx, y_mask, y_sxino, yino, y_sxsize, y_sxmode, y_sxnlink, y_sxefault, y_sxempty
            );
            crate::klog!(
                "[selftest] m16b sf={} ok={} sf2={} off={} cur={} cfr={} ok2={} fa={}/{} fa2={}/{} unsup={}",
                y_sf, y_sfok as u8, y_sf2, y_sf2off, y_sf2cur, y_cfr, y_cfrok as u8,
                y_fa, y_fasize, y_fa2, y_fasize2, y_fa_unsup
            );
            crate::klog!(
                "[selftest] m16c fc2={}/{:o} bad={} sync={}/{} cl={}",
                y_fc2, y_fc2mode, y_fc2bad, y_syncfs, y_sfr, y_clean
            );
            crate::klog!(
                "[selftest] m16d splice={} tee={} sp2={} r4={} key={}/{}/{} ok={}",
                y_sp, y_tee, y_sp2, y_r4, y_key, y_key_found, y_key_read, y_key_ok as u8
            );
        }
    }

    fs_ok
}

/// 内核自测：M9.7 socket 系统调用（须在 VFS 初始化后调用）。
///
/// 覆盖 socket/bind/listen/connect/accept/sendto/recvfrom/shutdown/close、
/// loopback TCP 半关闭、UDP loopback、`socket(SOCK_NONBLOCK)`/`accept4` 标志、
/// fcntl `O_NONBLOCK`、poll 与 sendmsg/recvmsg，以及无网卡时的 -ENETDOWN、
/// 未监听端口的 -ECONNREFUSED（RST）和非阻塞空读/空 accept 的 -EAGAIN 退化路径。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_socket_syscall_selftest() -> bool {
    let _guard = KernelSelftestGuard::enter();
    let mut ok = true;

    /* 逐条断言：失败时打印是哪一条（源码文本）炸的，成功时零输出。
     * 之前只用 `ok &=` 累积，一旦 FAIL 就完全看不出断点。 */
    macro_rules! chk {
        ($e:expr) => {{
            if !($e) {
                crate::klog!("[selftest] sock fail: {}", stringify!($e));
                ok = false;
            }
        }};
    }

    let mut addr = [0u8; 16];
    addr[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    addr[2..4].copy_from_slice(&46200u16.to_be_bytes());
    addr[4..8].copy_from_slice(&0x7F00_0001u32.to_be_bytes());

    let server = handle_linux(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
    let client = handle_linux(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
    if server < 3 || client < 3 {
        crate::klog!(
            "[selftest] sock: socket() failed server={} client={}",
            server,
            client
        );
        return false;
    }
    chk!(handle_linux(SYS_BIND, server as u64, addr.as_ptr() as u64, 16, 0, 0, 0) == 0);
    chk!(handle_linux(SYS_LISTEN, server as u64, 2, 0, 0, 0, 0) == 0);
    chk!(handle_linux(SYS_CONNECT, client as u64, addr.as_ptr() as u64, 16, 0, 0, 0) == 0);

    let mut peer = [0u8; 16];
    let mut peer_len = [0u8; 4];
    let accepted = handle_linux(
        SYS_ACCEPT,
        server as u64,
        peer.as_mut_ptr() as u64,
        peer_len.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if accepted < 3 {
        crate::klog!("[selftest] sock accept -> {}", accepted);
    }
    chk!(accepted >= 3);
    chk!(u32::from_ne_bytes(peer_len) == 16);
    chk!(u16::from_ne_bytes([peer[0], peer[1]]) == AF_INET as u16);

    let payload = b"wenkernel-socket-tcp";
    let sent = handle_linux(
        SYS_SENDTO,
        client as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        0,
        0,
        0,
    );
    chk!(sent == payload.len() as i64);

    let mut rbuf = [0u8; 64];
    let mut src = [0u8; 16];
    let mut src_len = [0u8; 4];
    let got = handle_linux(
        SYS_RECVFROM,
        accepted as u64,
        rbuf.as_mut_ptr() as u64,
        rbuf.len() as u64,
        0,
        src.as_mut_ptr() as u64,
        src_len.as_mut_ptr() as u64,
    );
    chk!(got == payload.len() as i64 && rbuf[..payload.len()] == payload[..]);

    /* 客户端半关闭写；服务端应读到 EOF。 */
    chk!(handle_linux(SYS_SHUTDOWN, client as u64, 1, 0, 0, 0, 0) == 0);
    let eof = handle_linux(
        SYS_RECVFROM,
        accepted as u64,
        rbuf.as_mut_ptr() as u64,
        rbuf.len() as u64,
        0,
        0,
        0,
    );
    chk!(eof == 0);

    /* 服务端仍可在 CLOSE_WAIT 回写，然后关闭写端。 */
    let reply = b"wenkernel-socket-reply";
    let rsent = handle_linux(
        SYS_SENDTO,
        accepted as u64,
        reply.as_ptr() as u64,
        reply.len() as u64,
        0,
        0,
        0,
    );
    chk!(rsent == reply.len() as i64);
    let mut cbuf = [0u8; 64];
    let cgot = handle_linux(
        SYS_RECVFROM,
        client as u64,
        cbuf.as_mut_ptr() as u64,
        cbuf.len() as u64,
        0,
        0,
        0,
    );
    chk!(cgot == reply.len() as i64 && cbuf[..reply.len()] == reply[..]);
    chk!(handle_linux(SYS_SHUTDOWN, accepted as u64, 1, 0, 0, 0, 0) == 0);
    let ceof = handle_linux(
        SYS_RECVFROM,
        client as u64,
        cbuf.as_mut_ptr() as u64,
        cbuf.len() as u64,
        0,
        0,
        0,
    );
    chk!(ceof == 0);

    /* UDP loopback：同一 socket 自发自收。 */
    let udp = handle_linux(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0, 0, 0, 0);
    let mut uaddr = [0u8; 16];
    uaddr[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    uaddr[2..4].copy_from_slice(&46201u16.to_be_bytes());
    uaddr[4..8].copy_from_slice(&0x7F00_0001u32.to_be_bytes());
    chk!(udp >= 3);
    if udp >= 3 {
        chk!(handle_linux(SYS_BIND, udp as u64, uaddr.as_ptr() as u64, 16, 0, 0, 0) == 0);
        let up = b"wenkernel-socket-udp";
        let us = handle_linux(
            SYS_SENDTO,
            udp as u64,
            up.as_ptr() as u64,
            up.len() as u64,
            0,
            uaddr.as_ptr() as u64,
            16,
        );
        chk!(us == up.len() as i64);
        let mut ub = [0u8; 64];
        let ur = handle_linux(
            SYS_RECVFROM,
            udp as u64,
            ub.as_mut_ptr() as u64,
            ub.len() as u64,
            0,
            0,
            0,
        );
        chk!(ur == up.len() as i64 && ub[..up.len()] == up[..]);

        /* fcntl O_NONBLOCK + poll + sendmsg/recvmsg（UDP 单数据报）。 */
        chk!(handle_linux(SYS_FCNTL, udp as u64, F_SETFL, O_NONBLOCK as u64, 0, 0, 0) == 0);
        let fl = handle_linux(SYS_FCNTL, udp as u64, F_GETFL, 0, 0, 0, 0);
        chk!(fl >= 0 && (fl & O_NONBLOCK) != 0);

        let mp = b"wenkernel-sendmsg";
        let mut miov = [mp.as_ptr() as u64, mp.len() as u64];
        let mut mh = [0u8; 56];
        mh[0..8].copy_from_slice(&(uaddr.as_ptr() as u64).to_ne_bytes());
        mh[8..12].copy_from_slice(&16u32.to_ne_bytes());
        mh[16..24].copy_from_slice(&(miov.as_mut_ptr() as u64).to_ne_bytes());
        mh[24..32].copy_from_slice(&1u64.to_ne_bytes());
        let sm = handle_linux(
            SYS_SENDMSG,
            udp as u64,
            mh.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
        );
        chk!(sm == mp.len() as i64);

        let mut pfd = PollFd {
            fd: udp as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = handle_linux(
            SYS_POLL,
            (&mut pfd as *mut PollFd) as u64,
            1,
            0,
            0,
            0,
            0,
        );
        chk!(pr == 1 && (pfd.revents & POLLIN) != 0);

        let mut mb = [0u8; 64];
        let mut riov = [mb.as_mut_ptr() as u64, mb.len() as u64];
        let mut rmh = [0u8; 56];
        rmh[16..24].copy_from_slice(&(riov.as_mut_ptr() as u64).to_ne_bytes());
        rmh[24..32].copy_from_slice(&1u64.to_ne_bytes());
        let rm = handle_linux(
            SYS_RECVMSG,
            udp as u64,
            rmh.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
        );
        chk!(rm == mp.len() as i64 && mb[..mp.len()] == mp[..]);

        handle_linux(SYS_CLOSE, udp as u64, 0, 0, 0, 0, 0);
    }

    /* 未监听端口：loopback RST -> ECONNREFUSED。 */
    let refused = handle_linux(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
    let mut raddr = [0u8; 16];
    raddr[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    raddr[2..4].copy_from_slice(&46299u16.to_be_bytes());
    raddr[4..8].copy_from_slice(&0x7F00_0001u32.to_be_bytes());
    let rr = handle_linux(SYS_CONNECT, refused as u64, raddr.as_ptr() as u64, 16, 0, 0, 0);
    chk!(refused >= 3 && rr == -ECONNREFUSED);
    handle_linux(SYS_CLOSE, refused as u64, 0, 0, 0, 0, 0);

    /* 无物理网卡：非 loopback connect 必须返回 -ENETDOWN。 */
    if unsafe { wenkernel_net_link_up_count() } == 0 {
        let down = handle_linux(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
        let mut daddr = [0u8; 16];
        daddr[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        daddr[2..4].copy_from_slice(&80u16.to_be_bytes());
        daddr[4..8].copy_from_slice(&0x0A00_0202u32.to_be_bytes());
        let dr = handle_linux(SYS_CONNECT, down as u64, daddr.as_ptr() as u64, 16, 0, 0, 0);
        chk!(down >= 3 && dr == -ENETDOWN);
        handle_linux(SYS_CLOSE, down as u64, 0, 0, 0, 0, 0);
    }

    /* socket(SOCK_NONBLOCK) / accept4 标志：非法位 -EINVAL，空 backlog -EAGAIN。 */
    let nb = handle_linux(
        SYS_SOCKET,
        AF_INET,
        SOCK_STREAM | SOCK_NONBLOCK,
        0,
        0,
        0,
        0,
    );
    let bad = handle_linux(SYS_SOCKET, AF_INET, SOCK_STREAM | 0x4000_0000, 0, 0, 0, 0);
    chk!(nb >= 3 && bad == -EINVAL);
    if nb >= 3 {
        let nfl = handle_linux(SYS_FCNTL, nb as u64, F_GETFL, 0, 0, 0, 0);
        chk!(nfl >= 0 && (nfl & O_NONBLOCK) != 0);

        let mut naddr = [0u8; 16];
        naddr[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        naddr[2..4].copy_from_slice(&46202u16.to_be_bytes());
        naddr[4..8].copy_from_slice(&0x7F00_0001u32.to_be_bytes());
        chk!(handle_linux(SYS_BIND, nb as u64, naddr.as_ptr() as u64, 16, 0, 0, 0) == 0);
        chk!(handle_linux(SYS_LISTEN, nb as u64, 2, 0, 0, 0, 0) == 0);

        chk!(handle_linux(SYS_ACCEPT4, nb as u64, 0, 0, 0x1, 0, 0) == -EINVAL);
        chk!(handle_linux(SYS_ACCEPT4, nb as u64, 0, 0, 0, 0, 0) == -EAGAIN);

        let ncli = handle_linux(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
        chk!(ncli >= 3);
        chk!(handle_linux(SYS_CONNECT, ncli as u64, naddr.as_ptr() as u64, 16, 0, 0, 0) == 0);

        let nacc = handle_linux(
            SYS_ACCEPT4,
            nb as u64,
            0,
            0,
            SOCK_NONBLOCK | SOCK_CLOEXEC,
            0,
            0,
        );
        chk!(nacc >= 3);
        if nacc >= 3 {
            let afl = handle_linux(SYS_FCNTL, nacc as u64, F_GETFL, 0, 0, 0, 0);
            chk!(afl >= 0 && (afl & O_NONBLOCK) != 0);
            let mut nbuf = [0u8; 16];
            let nr = handle_linux(
                SYS_RECVFROM,
                nacc as u64,
                nbuf.as_mut_ptr() as u64,
                nbuf.len() as u64,
                0,
                0,
                0,
            );
            chk!(nr == -EAGAIN);
            handle_linux(SYS_CLOSE, nacc as u64, 0, 0, 0, 0, 0);
        }
        handle_linux(SYS_CLOSE, ncli as u64, 0, 0, 0, 0, 0);
        handle_linux(SYS_CLOSE, nb as u64, 0, 0, 0, 0, 0);
    }

    handle_linux(SYS_CLOSE, accepted as u64, 0, 0, 0, 0, 0);
    handle_linux(SYS_CLOSE, client as u64, 0, 0, 0, 0, 0);
    handle_linux(SYS_CLOSE, server as u64, 0, 0, 0, 0, 0);

    /* M10.6：AF_UNIX socketpair —— 流式双向回写、半关闭 EOF、getpeername
     * 空 sockaddr_un、数据报保界、非法参数与 close 释放。 */
    {
        let mut sv = [0i32; 2];
        let sp = handle_linux(
            SYS_SOCKETPAIR,
            AF_UNIX,
            SOCK_STREAM,
            0,
            sv.as_mut_ptr() as u64,
            0,
            0,
        );
        chk!(sp == 0 && sv[0] >= 3 && sv[1] >= 3 && sv[0] != sv[1]);

        let badfam = {
            let mut b = [0i32; 2];
            handle_linux(SYS_SOCKETPAIR, AF_INET, SOCK_STREAM, 0, b.as_mut_ptr() as u64, 0, 0)
        };
        chk!(badfam == -EOPNOTSUPP);
        let badproto = {
            let mut b = [0i32; 2];
            handle_linux(SYS_SOCKETPAIR, AF_UNIX, SOCK_STREAM, 6, b.as_mut_ptr() as u64, 0, 0)
        };
        chk!(badproto == -EPROTONOSUPPORT);
        let badtype = {
            let mut b = [0i32; 2];
            handle_linux(SYS_SOCKETPAIR, AF_UNIX, 3, 0, b.as_mut_ptr() as u64, 0, 0)
        };
        chk!(badtype == -EPROTONOSUPPORT);

        let payload = b"wenkernel-unix-pair";
        let written = handle_linux(
            SYS_WRITE,
            sv[0] as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0,
        );
        chk!(written == payload.len() as i64);

        let mut ub = [0u8; 64];
        let got = handle_linux(
            SYS_READ,
            sv[1] as u64,
            ub.as_mut_ptr() as u64,
            ub.len() as u64,
            0,
            0,
            0,
        );
        chk!(got == payload.len() as i64 && ub[..payload.len()] == payload[..]);

        /* 空读：非阻塞？这里 sv 默认阻塞，但数据已读空且对端未关 —— 不会
         * 立即返回。改用 poll 验证读侧无 POLLIN。 */
        let mut upfd = PollFd { fd: sv[1], events: POLLIN, revents: 0 };
        let upr = handle_linux(
            SYS_POLL,
            (&mut upfd as *mut PollFd) as u64,
            1,
            0,
            0,
            0,
            0,
        );
        chk!(upr == 0 && upfd.revents == 0);

        /* getpeername：匿名对 -> family=AF_UNIX，len=2，sun_path 空。
         * M10.8 起 addrlen 入参是用户缓冲容量，必须给非 0 容量才会写
         * family 头（Linux 同语义）。 */
        let mut upeer = [0u8; 16];
        let mut upeer_len = 16u32.to_ne_bytes();
        let pn = handle_linux(
            SYS_GETPEERNAME,
            sv[0] as u64,
            upeer.as_mut_ptr() as u64,
            upeer_len.as_mut_ptr() as u64,
            0,
            0,
            0,
        );
        chk!(pn == 0);
        chk!(u16::from_ne_bytes([upeer[0], upeer[1]]) == AF_UNIX as u16);
        chk!(u32::from_ne_bytes(upeer_len) == 2);
        chk!(upeer[2] == 0);

        /* 半关闭：sv[0] SHUT_WR 后 sv[1] 读到 EOF；sv[1] 再写 -> -EPIPE。 */
        chk!(handle_linux(SYS_SHUTDOWN, sv[0] as u64, 1, 0, 0, 0, 0) == 0);
        let eof = handle_linux(SYS_READ, sv[1] as u64, ub.as_mut_ptr() as u64, ub.len() as u64, 0, 0, 0);
        chk!(eof == 0);

        /* 数据报形态：两条独立记录，边界必须保持。 */
        let mut dsv = [0i32; 2];
        let dsp = handle_linux(
            SYS_SOCKETPAIR,
            AF_UNIX,
            SOCK_DGRAM,
            0,
            dsv.as_mut_ptr() as u64,
            0,
            0,
        );
        chk!(dsp == 0 && dsv[0] >= 3 && dsv[1] >= 3);
        let d1 = b"record-one";
        let d2 = b"record-two!";
        chk!(handle_linux(SYS_WRITE, dsv[0] as u64, d1.as_ptr() as u64, d1.len() as u64, 0, 0, 0)
            == d1.len() as i64);
        chk!(handle_linux(SYS_WRITE, dsv[0] as u64, d2.as_ptr() as u64, d2.len() as u64, 0, 0, 0)
            == d2.len() as i64);
        let mut db = [0u8; 32];
        let g1 = handle_linux(SYS_READ, dsv[1] as u64, db.as_mut_ptr() as u64, db.len() as u64, 0, 0, 0);
        chk!(g1 == d1.len() as i64 && db[..d1.len()] == d1[..]);
        let g2 = handle_linux(SYS_READ, dsv[1] as u64, db.as_mut_ptr() as u64, db.len() as u64, 0, 0, 0);
        chk!(g2 == d2.len() as i64 && db[..d2.len()] == d2[..]);
        /* dgram 截断：小缓冲只拿前缀，余段丢弃。 */
        chk!(handle_linux(SYS_WRITE, dsv[0] as u64, d1.as_ptr() as u64, d1.len() as u64, 0, 0, 0)
            == d1.len() as i64);
        let mut small = [0u8; 4];
        let g3 = handle_linux(SYS_READ, dsv[1] as u64, small.as_mut_ptr() as u64, small.len() as u64, 0, 0, 0);
        chk!(g3 == 4 && &small == b"reco");
        handle_linux(SYS_CLOSE, dsv[0] as u64, 0, 0, 0, 0, 0);
        handle_linux(SYS_CLOSE, dsv[1] as u64, 0, 0, 0, 0, 0);

        /* close 一端：另一端读 EOF（残存数据已被清空的场景）。sv[1] 从未
         * 写入数据，sv[0] 已 SHUT_WR，直接 close 后 sv[1] 再读仍应 EOF。 */
        handle_linux(SYS_CLOSE, sv[0] as u64, 0, 0, 0, 0, 0);
        let eof2 = handle_linux(SYS_READ, sv[1] as u64, ub.as_mut_ptr() as u64, ub.len() as u64, 0, 0, 0);
        chk!(eof2 == 0);
        handle_linux(SYS_CLOSE, sv[1] as u64, 0, 0, 0, 0, 0);
    }

    /* M10.8：AF_UNIX 路径名 —— bind/listen/connect/accept、名字回读、
     * 数据流、dgram sendto/recvfrom 源名与抽象命名空间。 */
    {
        let upath = b"/wenkernel-m10.sock";
        let mut sa = [0u8; 2 + SUN_PATH_MAX];
        sa[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        sa[2..2 + upath.len()].copy_from_slice(upath);
        let salen = (2 + upath.len() + 1) as u64; /* 含结尾 NUL */

        let usrv = handle_linux(SYS_SOCKET, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
        chk!(usrv >= 3);
        if usrv >= 3 {
            chk!(handle_linux(SYS_BIND, usrv as u64, sa.as_ptr() as u64, salen, 0, 0, 0) == 0);

            /* 另一个 socket 绑同一路径 -> EADDRINUSE。 */
            let udup = handle_linux(SYS_SOCKET, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
            chk!(udup >= 3);
            if udup >= 3 {
                chk!(handle_linux(
                    SYS_BIND, udup as u64, sa.as_ptr() as u64, salen, 0, 0, 0,
                ) == -EADDRINUSE);
                handle_linux(SYS_CLOSE, udup as u64, 0, 0, 0, 0, 0);
            }

            /* getsockname：路径名回读并补 NUL，addrlen 计入 NUL。 */
            let mut gsa = [0u8; 2 + SUN_PATH_MAX];
            let mut gslen = (2 + SUN_PATH_MAX) as u32;
            chk!(handle_linux(
                SYS_GETSOCKNAME,
                usrv as u64,
                gsa.as_mut_ptr() as u64,
                (&mut gslen as *mut u32) as u64,
                0,
                0,
                0,
            ) == 0);
            chk!(gslen as usize == 2 + upath.len() + 1);
            chk!(u16::from_ne_bytes([gsa[0], gsa[1]]) == AF_UNIX as u16);
            chk!(gsa[2..2 + upath.len()] == upath[..]);
            chk!(gsa[2 + upath.len()] == 0);

            chk!(handle_linux(SYS_LISTEN, usrv as u64, 4, 0, 0, 0, 0) == 0);

            let ucli = handle_linux(SYS_SOCKET, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
            chk!(ucli >= 3);
            if ucli >= 3 {
                /* 不存在的路径 -> ECONNREFUSED。 */
                let mpath = b"/wenkernel-m10-missing.sock";
                let mut msa = [0u8; 2 + SUN_PATH_MAX];
                msa[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
                msa[2..2 + mpath.len()].copy_from_slice(mpath);
                chk!(handle_linux(
                    SYS_CONNECT,
                    ucli as u64,
                    msa.as_ptr() as u64,
                    (2 + mpath.len()) as u64,
                    0,
                    0,
                    0,
                ) == -ECONNREFUSED);

                /* 客户端也绑名字，accept 侧应能读回对端路径。 */
                let cpath = b"/wenkernel-m10-cli.sock";
                let mut csa = [0u8; 2 + SUN_PATH_MAX];
                csa[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
                csa[2..2 + cpath.len()].copy_from_slice(cpath);
                chk!(handle_linux(
                    SYS_BIND,
                    ucli as u64,
                    csa.as_ptr() as u64,
                    (2 + cpath.len() + 1) as u64,
                    0,
                    0,
                    0,
                ) == 0);
                chk!(handle_linux(
                    SYS_CONNECT, ucli as u64, sa.as_ptr() as u64, salen, 0, 0, 0,
                ) == 0);

                let mut asa = [0u8; 2 + SUN_PATH_MAX];
                let mut aslen = (2 + SUN_PATH_MAX) as u32;
                let uacc = handle_linux(
                    SYS_ACCEPT,
                    usrv as u64,
                    asa.as_mut_ptr() as u64,
                    (&mut aslen as *mut u32) as u64,
                    0,
                    0,
                    0,
                );
                chk!(uacc >= 3);
                if uacc >= 3 {
                    chk!(aslen as usize == 2 + cpath.len() + 1);
                    chk!(asa[2..2 + cpath.len()] == cpath[..]);
                    chk!(asa[2 + cpath.len()] == 0);

                    let up = b"wenkernel-unix-path";
                    chk!(handle_linux(
                        SYS_SENDTO,
                        ucli as u64,
                        up.as_ptr() as u64,
                        up.len() as u64,
                        0,
                        0,
                        0,
                    ) == up.len() as i64);
                    let mut ub = [0u8; 64];
                    let ug = handle_linux(
                        SYS_RECVFROM,
                        uacc as u64,
                        ub.as_mut_ptr() as u64,
                        ub.len() as u64,
                        0,
                        0,
                        0,
                    );
                    chk!(ug == up.len() as i64 && ub[..up.len()] == up[..]);

                    /* accepted 未 bind：getsockname 空名字 -> addrlen=2。 */
                    let mut nsa = [0u8; 16];
                    let mut nslen = 16u32;
                    chk!(handle_linux(
                        SYS_GETSOCKNAME,
                        uacc as u64,
                        nsa.as_mut_ptr() as u64,
                        (&mut nslen as *mut u32) as u64,
                        0,
                        0,
                        0,
                    ) == 0);
                    chk!(nslen == 2);

                    /* 非监听器 accept -> EINVAL。 */
                    chk!(handle_linux(SYS_ACCEPT, ucli as u64, 0, 0, 0, 0, 0) == -EINVAL);

                    handle_linux(SYS_CLOSE, uacc as u64, 0, 0, 0, 0, 0);
                }
                handle_linux(SYS_CLOSE, ucli as u64, 0, 0, 0, 0, 0);
            }
            handle_linux(SYS_CLOSE, usrv as u64, 0, 0, 0, 0, 0);
        }

        /* dgram：路径名 sendto，接受端 recvfrom 得空源名；listen 不支持。 */
        let dpath = b"/wenkernel-m10-dgram.sock";
        let mut dsa = [0u8; 2 + SUN_PATH_MAX];
        dsa[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        dsa[2..2 + dpath.len()].copy_from_slice(dpath);
        let dslen = (2 + dpath.len() + 1) as u64;
        let dserv = handle_linux(SYS_SOCKET, AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0);
        chk!(dserv >= 3);
        if dserv >= 3 {
            chk!(handle_linux(
                SYS_BIND, dserv as u64, dsa.as_ptr() as u64, dslen, 0, 0, 0,
            ) == 0);
            chk!(handle_linux(SYS_LISTEN, dserv as u64, 1, 0, 0, 0, 0) == -EOPNOTSUPP);

            let dcli = handle_linux(SYS_SOCKET, AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0);
            chk!(dcli >= 3);
            if dcli >= 3 {
                let dp = b"wenkernel-unix-dgram";
                chk!(handle_linux(
                    SYS_SENDTO,
                    dcli as u64,
                    dp.as_ptr() as u64,
                    dp.len() as u64,
                    0,
                    dsa.as_ptr() as u64,
                    dslen,
                ) == dp.len() as i64);

                let mut db = [0u8; 64];
                let mut ssa = [0u8; 2 + SUN_PATH_MAX];
                let mut sslen = (2 + SUN_PATH_MAX) as u32;
                let dg = handle_linux(
                    SYS_RECVFROM,
                    dserv as u64,
                    db.as_mut_ptr() as u64,
                    db.len() as u64,
                    0,
                    ssa.as_mut_ptr() as u64,
                    (&mut sslen as *mut u32) as u64,
                );
                chk!(dg == dp.len() as i64 && db[..dp.len()] == dp[..]);
                /* 未绑定发送端的源地址是空 sockaddr_un（addrlen=2）。 */
                chk!(sslen == 2);
                chk!(u16::from_ne_bytes([ssa[0], ssa[1]]) == AF_UNIX as u16);

                /* dgram connect 后 send 走记忆的目标名。 */
                chk!(handle_linux(
                    SYS_CONNECT, dcli as u64, dsa.as_ptr() as u64, dslen, 0, 0, 0,
                ) == 0);
                let dp2 = b"wenkernel-unix-dgram2";
                chk!(handle_linux(
                    SYS_SENDTO,
                    dcli as u64,
                    dp2.as_ptr() as u64,
                    dp2.len() as u64,
                    0,
                    0,
                    0,
                ) == dp2.len() as i64);
                let dg2 = handle_linux(
                    SYS_RECVFROM,
                    dserv as u64,
                    db.as_mut_ptr() as u64,
                    db.len() as u64,
                    0,
                    0,
                    0,
                );
                chk!(dg2 == dp2.len() as i64 && db[..dp2.len()] == dp2[..]);

                handle_linux(SYS_CLOSE, dcli as u64, 0, 0, 0, 0, 0);
            }
            handle_linux(SYS_CLOSE, dserv as u64, 0, 0, 0, 0, 0);
        }

        /* 抽象命名空间：首字节 0，长度含内部 NUL，getsockname 原样回读。 */
        let mut abs = [0u8; 2 + SUN_PATH_MAX];
        abs[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        let aname = b"\0wenkernel-abstract";
        abs[2..2 + aname.len()].copy_from_slice(aname);
        let abslen = (2 + aname.len()) as u64;
        let asock = handle_linux(SYS_SOCKET, AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0);
        chk!(asock >= 3);
        if asock >= 3 {
            chk!(handle_linux(
                SYS_BIND, asock as u64, abs.as_ptr() as u64, abslen, 0, 0, 0,
            ) == 0);
            let mut asa = [0u8; 2 + SUN_PATH_MAX];
            let mut aslen = (2 + SUN_PATH_MAX) as u32;
            chk!(handle_linux(
                SYS_GETSOCKNAME,
                asock as u64,
                asa.as_mut_ptr() as u64,
                (&mut aslen as *mut u32) as u64,
                0,
                0,
                0,
            ) == 0);
            chk!(aslen as usize == 2 + aname.len()); /* 抽象名不补 NUL */
            chk!(asa[2..2 + aname.len()] == aname[..]);
            handle_linux(SYS_CLOSE, asock as u64, 0, 0, 0, 0, 0);
        }
    }

    /* ---- M10.19：netlink（NETLINK_ROUTE）----
     *
     * socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) → bind(pid=0,groups=0) →
     * getsockname（family=AF_NETLINK）→ 发 16 字节 RTM_GETLINK 请求
     * （len=16/type=18/flags=NLM_F_REQUEST/seq=1）→ 逐条 recv 解析，
     * 至少命中一条 RTM_NEWLINK(16)，末尾必须是 NLMSG_DONE(3) → close。 */
    {
        let nlfd = handle_linux(SYS_SOCKET, AF_NETLINK, SOCK_RAW, NETLINK_ROUTE, 0, 0, 0);
        chk!(nlfd >= 3);
        if nlfd >= 3 {
            /* bind：sockaddr_nl = { family=AF_NETLINK, pad=0, pid=0, groups=0 }。 */
            let mut nlsa = [0u8; 12];
            nlsa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            chk!(handle_linux(
                SYS_BIND,
                nlfd as u64,
                nlsa.as_ptr() as u64,
                12,
                0,
                0,
                0,
            ) == 0);

            /* getsockname：family 必须回填 AF_NETLINK，长度 12。 */
            let mut gsa = [0u8; 12];
            let mut gslen = 12u32;
            chk!(handle_linux(
                SYS_GETSOCKNAME,
                nlfd as u64,
                gsa.as_mut_ptr() as u64,
                (&mut gslen as *mut u32) as u64,
                0,
                0,
                0,
            ) == 0);
            chk!(u16::from_ne_bytes([gsa[0], gsa[1]]) == AF_NETLINK as u16);
            chk!(gslen == 12);

            /* 请求：RTM_GETLINK dump。 */
            let mut req = [0u8; 16];
            req[0..4].copy_from_slice(&16u32.to_ne_bytes());
            req[4..6].copy_from_slice(&18u16.to_ne_bytes()); /* RTM_GETLINK */
            req[6..8].copy_from_slice(&1u16.to_ne_bytes());  /* NLM_F_REQUEST */
            req[8..12].copy_from_slice(&1u32.to_ne_bytes());  /* seq */
            chk!(handle_linux(
                SYS_SENDTO,
                nlfd as u64,
                req.as_ptr() as u64,
                16,
                0,
                0,
                0,
            ) == 16);

            /* recv：响应可能一次装不满，逐块读（send 时同步生成）。至少
             * 4 KiB 缓冲足够装下全部响应；解析逐条 nlmsghdr。 */
            let mut resp = [0u8; 4096];
            let mut total = 0usize;
            let mut r = handle_linux(
                SYS_RECVFROM,
                nlfd as u64,
                resp.as_mut_ptr() as u64,
                4096,
                0,
                0,
                0,
            );
            chk!(r > 0);
            while r > 0 && total + (r as usize) <= 4096 {
                total += r as usize;
                r = handle_linux(
                    SYS_RECVFROM,
                    nlfd as u64,
                    resp[total..].as_mut_ptr() as u64,
                    (4096 - total) as u64,
                    0,
                    0,
                    0,
                );
            }
            chk!(total >= 32); /* 至少一条 NEWLINK + DONE */

            let mut off = 0usize;
            let mut saw_newlink = false;
            let mut saw_done = false;
            while off + 16 <= total {
                let mlen = u32::from_ne_bytes([
                    resp[off],
                    resp[off + 1],
                    resp[off + 2],
                    resp[off + 3],
                ]) as usize;
                let mtype = u16::from_ne_bytes([resp[off + 4], resp[off + 5]]);
                if mlen < 16 || off + mlen > total {
                    break;
                }
                if mtype == 16 {
                    saw_newlink = true;
                }
                if mtype == 3 {
                    saw_done = true;
                }
                off += (mlen + 3) & !3;
            }
            chk!(saw_newlink);
            chk!(saw_done);
            chk!(off == total); /* 消息序列完整对齐 */

            handle_linux(SYS_CLOSE, nlfd as u64, 0, 0, 0, 0, 0);
        }

        /* 错误路径：protocol != NETLINK_ROUTE → -EPROTONOSUPPORT；
         * AF_NETLINK 的 connect → -EOPNOTSUPP。 */
        chk!(handle_linux(SYS_SOCKET, AF_NETLINK, SOCK_RAW, 1, 0, 0, 0) == -EPROTONOSUPPORT);
        let nl2 = handle_linux(SYS_SOCKET, AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE, 0, 0, 0);
        chk!(nl2 >= 3);
        if nl2 >= 3 {
            let mut nsa = [0u8; 12];
            nsa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            chk!(handle_linux(
                SYS_CONNECT,
                nl2 as u64,
                nsa.as_ptr() as u64,
                12,
                0,
                0,
                0,
            ) == -EOPNOTSUPP);
            chk!(handle_linux(SYS_GETPEERNAME, nl2 as u64, 0, 0, 0, 0, 0) == -ENOTCONN);
            handle_linux(SYS_CLOSE, nl2 as u64, 0, 0, 0, 0, 0);
        }
    }

    /* ---- M10.22：网络接口 ioctl 查询面 ----
     *
     * 任何 socket fd 上：SIOCGIFCONF 至少枚举出 lo；SIOCGIFFLAGS("lo")
     * 带 IFF_LOOPBACK；SIOCGIFADDR("lo") = 127.0.0.1；SIOCGIFHWADDR("lo")
     * family=ARPHRD_LOOPBACK；SIOCGIFINDEX；不存在接口 -ENODEV；
     * SIOCSIFFLAGS 写请求 -EPERM。 */
    {
        let ifd = handle_linux(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0, 0, 0, 0);
        chk!(ifd >= 3);
        if ifd >= 3 {
            /* SIOCGIFCONF：ifc_len 容量给 320，ifc_buf 指向内核缓冲。 */
            let mut entries = [0u8; 320];
            let mut ifc = [0u8; 16];
            ifc[0..4].copy_from_slice(&320i32.to_ne_bytes());
            ifc[8..16].copy_from_slice(&(entries.as_mut_ptr() as u64).to_ne_bytes());
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8912, ifc.as_mut_ptr() as u64, 0, 0, 0) == 0);
            let got = i32::from_ne_bytes([ifc[0], ifc[1], ifc[2], ifc[3]]) as usize;
            chk!(got >= 40 && got % 40 == 0 && got <= 320);
            let mut saw_lo = false;
            let mut off = 0usize;
            while off + 40 <= got {
                saw_lo |= &entries[off..off + 2] == b"lo";
                off += 40;
            }
            chk!(saw_lo);

            let mut ifr = [0u8; 40];
            ifr[0..3].copy_from_slice(b"lo\0");

            /* SIOCGIFFLAGS(0x8913)：lo 必须 IFF_LOOPBACK(0x8)。 */
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8913, ifr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            let flags = u16::from_ne_bytes([ifr[16], ifr[17]]);
            chk!(flags & 0x8 != 0);

            /* SIOCGIFADDR(0x8915)：sockaddr_in family=AF_INET(2)，
             * addr=127.0.0.1（网络序 7F 00 00 01）。 */
            for i in 16..40 { ifr[i] = 0; }
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8915, ifr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(u16::from_ne_bytes([ifr[16], ifr[17]]) == 2);
            chk!(ifr[20] == 0x7F && ifr[21] == 0 && ifr[22] == 0 && ifr[23] == 1);

            /* SIOCGIFHWADDR(0x8927)：lo 的 sa_family = ARPHRD_LOOPBACK(772)。 */
            for i in 16..40 { ifr[i] = 0; }
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8927, ifr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(u16::from_ne_bytes([ifr[16], ifr[17]]) == 772);

            /* SIOCGIFMTU(0x8921)：lo 的 mtu（默认 65536）。 */
            for i in 16..40 { ifr[i] = 0; }
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8921, ifr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(u32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]) == 1500);

            /* M10.22/M10.31：查询面 + 配置写面。不存在接口 → -ENODEV。 */
            let mut bad = [0u8; 40];
            bad[0..4].copy_from_slice(b"zz9\0");
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8913, bad.as_mut_ptr() as u64, 0, 0, 0) == -19);

            /* SIOCSIFFLAGS(0x8914)：写 0 → lo 管理 down（UP 位消失），
             * 写回原 flags → UP 恢复（M10.31）。 */
            let saved_flags = flags;
            let mut wr = [0u8; 40];
            wr[0..3].copy_from_slice(b"lo\0");
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8914, wr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            for i in 16..40 { wr[i] = 0; }
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8913, wr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(u16::from_ne_bytes([wr[16], wr[17]]) & 0x1 == 0);
            wr[16..18].copy_from_slice(&saved_flags.to_ne_bytes());
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8914, wr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            for i in 16..40 { wr[i] = 0; }
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8913, wr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(u16::from_ne_bytes([wr[16], wr[17]]) & 0x1 != 0);

            /* SIOCSIFMTU(0x8922)：lo 改 1400 → SIOCGIFMTU 回读一致 → 改回 1500。 */
            wr[16..20].copy_from_slice(&1400u32.to_ne_bytes());
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8922, wr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            for i in 16..40 { wr[i] = 0; }
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8921, wr.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(u32::from_ne_bytes([wr[16], wr[17], wr[18], wr[19]]) == 1400);
            wr[16..20].copy_from_slice(&1500u32.to_ne_bytes());
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8922, wr.as_mut_ptr() as u64, 0, 0, 0) == 0);

            /* SIOCSIFADDR(0x8916)：family 非 AF_INET → -EAFNOSUPPORT(-97)，
             * 不存在接口 → -ENODEV；SIOCSIFDSTADDR(0x8918) → -EOPNOTSUPP(-95)。 */
            for i in 16..40 { wr[i] = 0; }
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8916, wr.as_mut_ptr() as u64, 0, 0, 0) == -97);
            bad[16..18].copy_from_slice(&2u16.to_ne_bytes());
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8916, bad.as_mut_ptr() as u64, 0, 0, 0) == -19);
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x8918, wr.as_mut_ptr() as u64, 0, 0, 0) == -95);

            /* SIOCADDRT(0x890B)/SIOCDELRT(0x890C)：lo 上 192.0.2.0/24 直连
             * 路由往返；重复添加 -EEXIST(-17)、再删 -ESRCH(-3)、无 RTF_UP
             * 或 RTF_GATEWAY 零网关 -EINVAL(-22)（M10.31）。 */
            let mut rt = [0u8; 120];
            let mut devname = [0u8; 16];
            devname[0..3].copy_from_slice(b"lo\0");
            rt[8..10].copy_from_slice(&2u16.to_ne_bytes()); /* rt_dst.family */
            rt[12..16].copy_from_slice(&[192, 0, 2, 0]);
            rt[40..42].copy_from_slice(&2u16.to_ne_bytes()); /* rt_genmask.family */
            rt[44..48].copy_from_slice(&[255, 255, 255, 0]);
            rt[56..58].copy_from_slice(&1u16.to_ne_bytes()); /* RTF_UP */
            rt[88..96].copy_from_slice(&(devname.as_ptr() as u64).to_ne_bytes());
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x890B, rt.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x890B, rt.as_mut_ptr() as u64, 0, 0, 0) == -17);
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x890C, rt.as_mut_ptr() as u64, 0, 0, 0) == 0);
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x890C, rt.as_mut_ptr() as u64, 0, 0, 0) == -3);
            rt[56..58].copy_from_slice(&0u16.to_ne_bytes());
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x890B, rt.as_mut_ptr() as u64, 0, 0, 0) == -22);
            rt[56..58].copy_from_slice(&3u16.to_ne_bytes()); /* RTF_UP|RTF_GATEWAY */
            chk!(handle_linux(SYS_IOCTL, ifd as u64, 0x890B, rt.as_mut_ptr() as u64, 0, 0, 0) == -22);

            handle_linux(SYS_CLOSE, ifd as u64, 0, 0, 0, 0, 0);
        }
    }

    /* ---- M10.24：raw ICMP（SOCK_RAW + IPPROTO_ICMP，ping 的最小面）----
     *
     * socket(AF_INET, SOCK_RAW, 1) → sendto echo request 到 127.0.0.1
     * → recvfrom 收到「合成 IP 头 + ICMP 段」，跳过 request 副本找到
     * type=0 的 echo reply；协议不匹配仍 -EPROTONOSUPPORT。 */
    {
        let rfd = handle_linux(SYS_SOCKET, AF_INET, SOCK_RAW, 1, 0, 0, 0);
        chk!(rfd >= 3);
        if rfd >= 3 {
            /* echo request：type=8/code=0/checksum=0(内核补)/id/seq/payload。 */
            let payload = b"wenkernel-ping";
            let mut req = [0u8; 8 + 10];
            req[0] = 8;
            req[4..6].copy_from_slice(&0x1234u16.to_ne_bytes());
            req[6..8].copy_from_slice(&1u16.to_ne_bytes());
            req[8..].copy_from_slice(payload);

            /* sockaddr_in{ family=2, port=0, 127.0.0.1 }。 */
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
            chk!(handle_linux(
                SYS_SENDTO,
                rfd as u64,
                req.as_ptr() as u64,
                req.len() as u64,
                0,
                sa.as_ptr() as u64,
                16,
            ) == req.len() as i64);

            let mut buf = [0u8; 64];
            let mut rsa = [0u8; 16];
            let mut rlen = 16u32;
            let mut saw_reply = false;
            for _ in 0..4 {
                let r = handle_linux(
                    SYS_RECVFROM,
                    rfd as u64,
                    buf.as_mut_ptr() as u64,
                    64,
                    0,
                    rsa.as_mut_ptr() as u64,
                    (&mut rlen as *mut u32) as u64,
                );
                chk!(r >= 0);
                if r as usize >= 28 && buf[20] == 0 {
                    saw_reply = true;
                    chk!(r == 28);
                    chk!(&buf[28..28 + payload.len()] == &payload[..]);
                    chk!(buf[16] == 127 && buf[17] == 0 && buf[18] == 0 && buf[19] == 1);
                    break;
                }
            }
            chk!(saw_reply);
            chk!(u16::from_ne_bytes([rsa[0], rsa[1]]) == AF_INET as u16);

            handle_linux(SYS_CLOSE, rfd as u64, 0, 0, 0, 0, 0);
        }
        /* 错误路径：SOCK_RAW + 非 ICMP 协议 → -EPROTONOSUPPORT。 */
        chk!(handle_linux(SYS_SOCKET, AF_INET, SOCK_RAW, 6, 0, 0, 0) == -EPROTONOSUPPORT);
    }

    ok
}
const EIO: i64 = 5;

/* ======================= M15：SysV IPC / sched / ioprio =======================
 *
 * 号表 29-31（shm）、64-67（sem + shmdt）、68-71（msg）、220（semtimedop）。
 * 内核侧实现在 kernel/ipc/sysvipc.cpp，全部按 Linux x86_64 的 ipc64 结构
 * 布局读写；这一层的职责只有三件：用户指针拷贝、把 int 参数按 Linux 的
 * 符号扩展还原（key_t / ipc_perm.mode 都是 int）、以及"阻塞即轮转重试"
 * （C++ 侧单次尝试，拿不到就返回 -EAGAIN，这里让出 CPU 再来）。
 */

/// `IPC_NOWAIT`（八进制 00004000）。
const IPC_NOWAIT: u64 = 0x800;
/// `IPC_STAT` / `IPC_SET` / `IPC_INFO`。
const IPC_SET: i64 = 1;
const IPC_STAT: i64 = 2;
/// Linux `ipc64_perm` 大小（semid64_ds/msqid64_ds/shmid64_ds 的头部）。
const IPC_PERM_SIZE: usize = 48;
const SEMID64_DS_SIZE: usize = 88;
const MSQID64_DS_SIZE: usize = 104;
const SHMID64_DS_SIZE: usize = 112;
/// `SEMOPM`（一次 semop 最多 32 个操作）与单条消息上限。
const SEMOPM_MAX: usize = 32;
const IPC_MSGMAX: u64 = 8192;
/// `SHM_STAT` / `SHM_STAT_ANY` / `MSG_STAT`。
const SHM_STAT: i64 = 13;
const SHM_STAT_ANY: i64 = 14;
const MSG_STAT: i64 = 11;

/// IPC 阻塞重试：`try_once` 返回 -EAGAIN 时让出 CPU 再试。有信号待投递
/// 立即按 Linux 语义返回 -EINTR；`deadline_tick` 非 0 时到点返回 -EAGAIN
/// （semtimedop 语义）。C++ 侧从不在锁内睡眠，所以这里可以安全 yield。
fn ipc_retry<F: FnMut() -> i64>(try_once: &mut F, deadline_tick: u64) -> i64 {
    const EINTR: i64 = 4;
    loop {
        let r = try_once();
        if r != -EAGAIN {
            return r;
        }
        if unsafe { wenkernel_signal_deliverable() } != 0 {
            return -EINTR;
        }
        if deadline_tick != 0 && unsafe { wenkernel_uptime_ticks() } >= deadline_tick {
            return -EAGAIN;
        }
        unsafe { wenkernel_task_sleep_ticks(1) };
    }
}

/// 把用户态的 `struct timespec`（16 字节）折算成内核 tick 截止时刻。
/// 非法指针或负值返回 -EINVAL（Linux semtimedop 对负超时返回 -EINVAL）。
fn timespec_to_deadline(ptr: u64) -> Result<u64, i64> {
    if ptr == 0 {
        return Ok(0); /* 空指针 = 永久阻塞 */
    }
    let mut b = [0u8; 16];
    if !unsafe { copy_from_user(b.as_mut_ptr(), ptr as *const u8, 16) } {
        return Err(-EFAULT);
    }
    let sec = i64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let nsec = i64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
        return Err(-EINVAL);
    }
    let hz = unsafe { wenkernel_timer_frequency() };
    if hz == 0 {
        return Ok(0);
    }
    let ns = (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64);
    if ns == 0 {
        return Ok(unsafe { wenkernel_uptime_ticks() }); /* 零超时：立刻到期 */
    }
    let ticks = ns.saturating_mul(hz) / 1_000_000_000;
    Ok(unsafe { wenkernel_uptime_ticks() }.saturating_add(if ticks == 0 { 1 } else { ticks }))
}

fn sys_shmget(key: u64, size: u64, flags: u64) -> i64 {
    unsafe { wenkernel_ipc_shmget(key as u32 as i32 as i64, size, flags as u32 as i32 as i64) }
}

fn sys_shmat(shmid: u64, addr: u64, flags: u64) -> i64 {
    let mut out: u64 = 0;
    let r = unsafe {
        wenkernel_ipc_shmat(
            shmid as u32 as i32 as i64,
            addr,
            flags as u32 as i32 as i64,
            &mut out,
        )
    };
    if r < 0 {
        return r;
    }
    out as i64
}

fn sys_shmdt(addr: u64) -> i64 {
    unsafe { wenkernel_ipc_shmdt(addr) }
}

fn sys_shmctl(shmid: u64, cmd: u64, buf: u64) -> i64 {
    let id = shmid as u32 as i32 as i64;
    let cmd = cmd as u32 as i32 as i64;
    if cmd == IPC_STAT || cmd == SHM_STAT || cmd == SHM_STAT_ANY {
        if buf == 0 {
            return -EFAULT;
        }
        let mut k = [0u8; SHMID64_DS_SIZE];
        let r = unsafe { wenkernel_ipc_shmctl(id, cmd, k.as_mut_ptr(), k.len() as u64) };
        if r < 0 {
            return r;
        }
        if !unsafe { copy_to_user(buf as *mut u8, k.as_ptr(), k.len()) } {
            return -EFAULT;
        }
        return 0;
    }
    if cmd == IPC_SET {
        if buf == 0 {
            return -EFAULT;
        }
        let mut k = [0u8; IPC_PERM_SIZE];
        if !unsafe { copy_from_user(k.as_mut_ptr(), buf as *const u8, k.len()) } {
            return -EFAULT;
        }
        return unsafe { wenkernel_ipc_shmctl(id, cmd, k.as_mut_ptr(), k.len() as u64) };
    }
    unsafe { wenkernel_ipc_shmctl(id, cmd, core::ptr::null_mut(), 0) }
}

fn sys_semget(key: u64, nsems: u64, flags: u64) -> i64 {
    unsafe { wenkernel_ipc_semget(key as u32 as i32 as i64, nsems as i64, flags as u32 as i32 as i64) }
}

fn sys_semop(semid: u64, sops: u64, nsops: u64) -> i64 {
    sys_semop_common(semid, sops, nsops, 0)
}

fn sys_semtimedop(semid: u64, sops: u64, nsops: u64, timeout: u64) -> i64 {
    match timespec_to_deadline(timeout) {
        Ok(deadline) => sys_semop_common(semid, sops, nsops, deadline),
        Err(e) => e,
    }
}

fn sys_semop_common(semid: u64, sops: u64, nsops: u64, deadline: u64) -> i64 {
    if nsops == 0 || nsops as usize > SEMOPM_MAX {
        return -EINVAL;
    }
    if sops == 0 {
        return -EFAULT;
    }
    let n = nsops as usize;
    let mut buf = [0u8; SEMOPM_MAX * 6];
    if !unsafe { copy_from_user(buf.as_mut_ptr(), sops as *const u8, n * 6) } {
        return -EFAULT;
    }
    /* 任一 op 的 sem_flg 带 IPC_NOWAIT 就整体不阻塞（Linux 语义）。 */
    let mut nowait = false;
    for i in 0..n {
        let flg = u16::from_ne_bytes([buf[i * 6 + 4], buf[i * 6 + 5]]) as u64;
        if (flg & IPC_NOWAIT) != 0 {
            nowait = true;
        }
    }
    let id = semid as u32 as i32 as i64;
    let mut once = || unsafe { wenkernel_ipc_semop(id, buf.as_ptr(), nsops) };
    if nowait {
        once()
    } else {
        ipc_retry(&mut once, deadline)
    }
}

fn sys_semctl(semid: u64, semnum: u64, cmd: u64, arg: u64) -> i64 {
    const GETALL: i64 = 13;
    const SETALL: i64 = 17;
    let id = semid as u32 as i32 as i64;
    let num = semnum as u32 as i32 as i64;
    let cmd = cmd as u32 as i32 as i64;
    if cmd == IPC_STAT {
        if arg == 0 {
            return -EFAULT;
        }
        let mut k = [0u8; SEMID64_DS_SIZE];
        let r = unsafe { wenkernel_ipc_semctl(id, num, cmd, 0, k.as_mut_ptr(), k.len() as u64) };
        if r < 0 {
            return r;
        }
        if !unsafe { copy_to_user(arg as *mut u8, k.as_ptr(), k.len()) } {
            return -EFAULT;
        }
        return 0;
    }
    if cmd == IPC_SET {
        if arg == 0 {
            return -EFAULT;
        }
        let mut k = [0u8; IPC_PERM_SIZE];
        if !unsafe { copy_from_user(k.as_mut_ptr(), arg as *const u8, k.len()) } {
            return -EFAULT;
        }
        return unsafe { wenkernel_ipc_semctl(id, num, cmd, 0, k.as_mut_ptr(), k.len() as u64) };
    }
    if cmd == GETALL || cmd == SETALL {
        let nsems = unsafe { wenkernel_ipc_sem_nsems(id) };
        if nsems <= 0 {
            return if nsems == 0 { -EINVAL } else { nsems };
        }
        if arg == 0 {
            return -EFAULT;
        }
        let bytes = (nsems as usize) * 2;
        let mut k = [0u8; SEMOPM_MAX * 2];
        if cmd == SETALL && !unsafe { copy_from_user(k.as_mut_ptr(), arg as *const u8, bytes) } {
            return -EFAULT;
        }
        let r = unsafe { wenkernel_ipc_semctl(id, num, cmd, 0, k.as_mut_ptr(), bytes as u64) };
        if r < 0 {
            return r;
        }
        if cmd == GETALL && !unsafe { copy_to_user(arg as *mut u8, k.as_ptr(), bytes) } {
            return -EFAULT;
        }
        return 0;
    }
    unsafe { wenkernel_ipc_semctl(id, num, cmd, arg as i64, core::ptr::null_mut(), 0) }
}

fn sys_msgget(key: u64, flags: u64) -> i64 {
    unsafe { wenkernel_ipc_msgget(key as u32 as i32 as i64, flags as u32 as i32 as i64) }
}

fn sys_msgsnd(msqid: u64, msgp: u64, msgsz: u64, flags: u64) -> i64 {
    if msgsz > IPC_MSGMAX {
        return -EMSGSIZE;
    }
    if msgp == 0 {
        return -EFAULT;
    }
    /* 用户缓冲 = struct msgbuf：前 8 字节 mtype（long），随后 msgsz 字节数据。 */
    let total = 8 + msgsz as usize;
    let mut buf = alloc::vec::Vec::new();
    buf.resize(total, 0u8);
    if !unsafe { copy_from_user(buf.as_mut_ptr(), msgp as *const u8, total) } {
        return -EFAULT;
    }
    let mtype = i64::from_ne_bytes(buf[0..8].try_into().unwrap());
    let id = msqid as u32 as i32 as i64;
    let f = flags as u32 as i32 as i64;
    let data = unsafe { buf.as_ptr().add(8) };
    let mut once = || unsafe { wenkernel_ipc_msgsnd(id, mtype, data, msgsz, f) };
    if (flags & IPC_NOWAIT) != 0 {
        once()
    } else {
        ipc_retry(&mut once, 0)
    }
}

fn sys_msgrcv(msqid: u64, msgp: u64, msgsz: u64, msgtyp: u64, flags: u64) -> i64 {
    if msgp == 0 {
        return -EFAULT;
    }
    let want = if msgsz > IPC_MSGMAX { IPC_MSGMAX } else { msgsz };
    let mut buf = alloc::vec::Vec::new();
    buf.resize(want as usize, 0u8);
    let id = msqid as u32 as i32 as i64;
    let f = flags as u32 as i32 as i64;
    let typ = msgtyp as i64;
    let mut mtype: i64 = 0;
    let mut once = || unsafe {
        wenkernel_ipc_msgrcv(id, typ, buf.as_mut_ptr(), want, f, &mut mtype)
    };
    let n = if (flags & IPC_NOWAIT) != 0 {
        once()
    } else {
        ipc_retry(&mut once, 0)
    };
    if n < 0 {
        return n;
    }
    let mb = mtype.to_ne_bytes();
    if !unsafe { copy_to_user(msgp as *mut u8, mb.as_ptr(), 8) } {
        return -EFAULT;
    }
    if n > 0 && !unsafe { copy_to_user((msgp + 8) as *mut u8, buf.as_ptr(), n as usize) } {
        return -EFAULT;
    }
    n
}

fn sys_msgctl(msqid: u64, cmd: u64, buf: u64) -> i64 {
    let id = msqid as u32 as i32 as i64;
    let cmd = cmd as u32 as i32 as i64;
    if cmd == IPC_STAT || cmd == MSG_STAT {
        if buf == 0 {
            return -EFAULT;
        }
        let mut k = [0u8; MSQID64_DS_SIZE];
        let r = unsafe { wenkernel_ipc_msgctl(id, cmd, k.as_mut_ptr(), k.len() as u64) };
        if r < 0 {
            return r;
        }
        if !unsafe { copy_to_user(buf as *mut u8, k.as_ptr(), k.len()) } {
            return -EFAULT;
        }
        return 0;
    }
    if cmd == IPC_SET {
        if buf == 0 {
            return -EFAULT;
        }
        let mut k = [0u8; IPC_PERM_SIZE];
        if !unsafe { copy_from_user(k.as_mut_ptr(), buf as *const u8, k.len()) } {
            return -EFAULT;
        }
        return unsafe { wenkernel_ipc_msgctl(id, cmd, k.as_mut_ptr(), k.len() as u64) };
    }
    unsafe { wenkernel_ipc_msgctl(id, cmd, core::ptr::null_mut(), 0) }
}

/* ---------------------------- sched_* 族 ---------------------------- */

/// `struct sched_param` 只有一个 `int sched_priority`（4 字节）。
fn sched_get_param(ptr: u64) -> Result<i32, i64> {
    if ptr == 0 {
        return Err(-EFAULT);
    }
    let mut b = [0u8; 4];
    if !unsafe { copy_from_user(b.as_mut_ptr(), ptr as *const u8, 4) } {
        return Err(-EFAULT);
    }
    Ok(i32::from_ne_bytes(b))
}

fn sched_put_param(ptr: u64, prio: i32) -> i64 {
    if ptr == 0 {
        return -EFAULT;
    }
    let b = prio.to_ne_bytes();
    if !unsafe { copy_to_user(ptr as *mut u8, b.as_ptr(), 4) } {
        return -EFAULT;
    }
    0
}

/// 读当前 policy/priority/nice（pid<=0 指当前任务）。
fn sched_query(pid: u64) -> Result<(i64, i64, i64), i64> {
    let mut policy: i64 = 0;
    let mut priority: i64 = 0;
    let mut nice: i64 = 0;
    let r = unsafe {
        wenkernel_task_get_sched_pid(
            pid as u32 as i32 as i64,
            &mut policy,
            &mut priority,
            &mut nice,
            core::ptr::null_mut(),
        )
    };
    if r < 0 {
        return Err(r);
    }
    Ok((policy, priority, nice))
}

fn sched_is_realtime(policy: i64) -> bool {
    policy == 1 || policy == 2 /* SCHED_FIFO / SCHED_RR */
}

fn sys_sched_setparam(pid: u64, param: u64) -> i64 {
    let prio = match sched_get_param(param) {
        Ok(v) => v as i64,
        Err(e) => return e,
    };
    let (policy, _, nice) = match sched_query(pid) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !sched_is_realtime(policy) && prio != 0 {
        return -EINVAL;
    }
    unsafe { wenkernel_task_set_sched_pid(pid as u32 as i32 as i64, policy, prio, nice) }
}

fn sys_sched_getparam(pid: u64, param: u64) -> i64 {
    match sched_query(pid) {
        Ok((_, prio, _)) => sched_put_param(param, prio as i32),
        Err(e) => e,
    }
}

fn sys_sched_setscheduler(pid: u64, policy: u64, param: u64) -> i64 {
    let policy = policy as u32 as i32 as i64;
    /* 0..3 与 5 支持；4 是 Linux 未定义的 SETSCHEDULER_RESET_ON_FORK 组合位，拒绝。 */
    if !(0..=5).contains(&policy) || policy == 4 {
        return -EINVAL;
    }
    let prio = match sched_get_param(param) {
        Ok(v) => v as i64,
        Err(e) => return e,
    };
    let (_, _, nice) = match sched_query(pid) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if sched_is_realtime(policy) {
        if !(1..=99).contains(&prio) {
            return -EINVAL;
        }
    } else if prio != 0 {
        return -EINVAL;
    }
    unsafe { wenkernel_task_set_sched_pid(pid as u32 as i32 as i64, policy, prio, nice) }
}

fn sys_sched_getscheduler(pid: u64) -> i64 {
    match sched_query(pid) {
        Ok((policy, _, _)) => policy,
        Err(e) => e,
    }
}

fn sys_sched_priority_max(policy: u64) -> i64 {
    let policy = policy as u32 as i32 as i64;
    match policy {
        0 | 3 | 5 => 0,
        1 | 2 => 99,
        _ => -EINVAL,
    }
}

fn sys_sched_priority_min(policy: u64) -> i64 {
    let policy = policy as u32 as i32 as i64;
    match policy {
        0 | 3 | 5 => 0,
        1 | 2 => 1,
        _ => -EINVAL,
    }
}

/// `sched_rr_get_interval(2)`：RR 时间片是 100 ms（Linux 默认），写回 timespec。
fn sys_sched_rr_get_interval(pid: u64, tp: u64) -> i64 {
    if let Err(e) = sched_query(pid) {
        return e;
    }
    if tp == 0 {
        return -EFAULT;
    }
    let mut b = [0u8; 16];
    b[8..16].copy_from_slice(&100_000_000i64.to_ne_bytes()); /* tv_nsec = 100ms */
    if !unsafe { copy_to_user(tp as *mut u8, b.as_ptr(), b.len()) } {
        return -EFAULT;
    }
    0
}

/// `struct sched_attr`（Linux uapi，48 字节）：
/// size@0 policy@4 flags@8 nice@16 priority@20 runtime@24 deadline@32 period@40。
const SCHED_ATTR_SIZE: usize = 48;

fn sys_sched_setattr(pid: u64, uattr: u64, flags: u64) -> i64 {
    if uattr == 0 {
        return -EFAULT;
    }
    if flags != 0 {
        return -EINVAL;
    }
    let mut b = [0u8; SCHED_ATTR_SIZE];
    if !unsafe { copy_from_user(b.as_mut_ptr(), uattr as *const u8, SCHED_ATTR_SIZE) } {
        return -EFAULT;
    }
    let size = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
    if size < SCHED_ATTR_SIZE {
        return -EINVAL;
    }
    let policy = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]) as i32 as i64;
    let sflags = u64::from_ne_bytes([
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
    ]);
    let nice = u32::from_ne_bytes([b[16], b[17], b[18], b[19]]) as i32 as i64;
    let priority = u32::from_ne_bytes([b[20], b[21], b[22], b[23]]) as i32 as i64;
    /* 无 deadline 调度器：SCHED_FLAG_*（含 RESET_ON_FORK/DL）一律不支持。 */
    if sflags != 0 {
        return -EOPNOTSUPP;
    }
    if !(0..=5).contains(&policy) || policy == 4 {
        return -EINVAL;
    }
    if sched_is_realtime(policy) {
        if !(1..=99).contains(&priority) {
            return -EINVAL;
        }
    } else if priority != 0 {
        return -EINVAL;
    }
    unsafe { wenkernel_task_set_sched_pid(pid as u32 as i32 as i64, policy, priority, nice) }
}

fn sys_sched_getattr(pid: u64, uattr: u64, size: u64, flags: u64) -> i64 {
    if uattr == 0 {
        return -EFAULT;
    }
    if size < SCHED_ATTR_SIZE as u64 {
        return -EINVAL;
    }
    if flags != 0 {
        return -EINVAL;
    }
    let (policy, priority, nice) = match sched_query(pid) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut b = [0u8; SCHED_ATTR_SIZE];
    b[0..4].copy_from_slice(&(SCHED_ATTR_SIZE as u32).to_ne_bytes());
    b[4..8].copy_from_slice(&(policy as u32).to_ne_bytes());
    b[16..20].copy_from_slice(&(nice as i32).to_ne_bytes());
    b[20..24].copy_from_slice(&(priority as i32).to_ne_bytes());
    /* flags/runtime/deadline/period 全 0（无 deadline 调度器）。 */
    if !unsafe { copy_to_user(uattr as *mut u8, b.as_ptr(), SCHED_ATTR_SIZE) } {
        return -EFAULT;
    }
    0
}

/* --------------------------- setpriority / nice --------------------------- */

fn sys_setpriority(which: u64, who: u64, prio: u64) -> i64 {
    /* PRIO_PROCESS=0 是唯一支持的对象（PGRP/USER 需要遍历，保留 -EINVAL）。 */
    if which != 0 {
        return -EINVAL;
    }
    if prio as i64 > 19 {
        return -EINVAL;
    }
    let (_, _, nice) = match sched_query(who) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let nice = nice.min(prio as i64); /* setpriority 只降不升，与 Linux 同 */
    let policy = match sched_query(who) {
        Ok((p, _, _)) => p,
        Err(e) => return e,
    };
    unsafe { wenkernel_task_set_sched_pid(who as u32 as i32 as i64, policy, 0, nice) }
}

fn sys_getpriority(which: u64, who: u64) -> i64 {
    if which != 0 {
        return -EINVAL;
    }
    match sched_query(who) {
        /* Linux 返回 20 - nice（范围 1..40）。 */
        Ok((_, _, nice)) => 20 - nice,
        Err(e) => e,
    }
}

/* ------------------------------ ioprio_* ------------------------------ */

fn sys_ioprio_set(which: u64, who: u64, ioprio: u64) -> i64 {
    let v = ioprio as u32 as i32 as i64;
    if !(0..=0xFFFF).contains(&v) {
        return -EINVAL;
    }
    let class = (v >> 13) & 7;
    if class > 3 {
        return -EINVAL;
    }
    if class == 0 && (v & 0x1FFF) != 0 {
        return -EINVAL;
    }
    if which != 1 {
        /* IOPRIO_WHO_PGRP/USER 需要遍历组/用户，未实现（Linux 语义才有的对象）。 */
        return -EINVAL;
    }
    unsafe { wenkernel_task_set_ioprio_pid(who as u32 as i32 as i64, v) }
}

fn sys_ioprio_get(which: u64, who: u64) -> i64 {
    if which != 1 {
        return -EINVAL;
    }
    unsafe { wenkernel_task_get_ioprio_pid(who as u32 as i32 as i64) }
}
