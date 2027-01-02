# WenKernel 文件索引

> 用途：快速定位模块与文件职责，减少盲目全仓扫描。
> 约定：新增/删除/重命名文件时，请同步更新本索引；同名 `.h/.cpp` 通常合并为一行（头文件=接口，源文件=实现）。

## Top level

- `wbuild.toml` — **Single build entry**: source list, compile flags, linking, outputs.
- `Cargo.toml` / `Cargo.lock` — Rust workspace (wenkernel-sys, wenolib) and dependency lock.
- `cbindgen.toml` — Rust → `include/native/wenkernel.h` header generation config.
- `rust-toolchain.toml` — Rust toolchain version.
- `.cargo/config.toml` — Rust target `x86_64-unknown-none`, panic=abort, no redzone/SSE.
- `AGENTS.md` — Agent/developer guide (build, red lines, conventions).
- `INDEX.md` — This file: per-file responsibility index.
- `THIRD_PARTY_NOTICES.md` — Vendored third-party code inventory, licenses and modifications.
- `.gitattributes` / `.gitignore` — Text attributes / ignore rules.
- `skills-lock.json` — Skill library version lock.
- `.agents/skills/` — Domain skill library (loaded on demand via `skill`, not listed individually).

## .github

- `.github/OPENCODE.md` — GitHub OpenCode Action workflow and safety constraints.
- `.github/semgrep-requirements.txt` — Static analysis (semgrep) dependency list.
- `.github/workflows/opencode.yml` — Issue/PR comment-triggered OpenCode.
- `.github/workflows/static-analysis.yml` — semgrep static-analysis pipeline.
- `.github/workflows/manual-iso-build.yml` — Manual ISO build pipeline.

## config

- `config/build.h` — Build-time feature switch defaults (e.g. `WENKERNEL_SELFTEST` fallback).
- `config/grub.cfg` — GRUB menu and kernel command line (default `wenkernel_mode=dist`).
- `config/serial.h` — Serial port configuration constants.

## arch/x86_64

### acpi / apic

- `arch/x86_64/acpi/acpi.{h,cpp}` — ACPI discovery/parsing: RSDP (with UEFI memory-map fallback), XSDT/RSDT, FADT/MADT/MCFG/HPET.
- `arch/x86_64/apic/lapic.{h,cpp}` — LAPIC mapping/enable, periodic timer, cross-CPU reschedule IPI.
- `arch/x86_64/apic/ioapic.{h,cpp}` — I/O APIC MMIO and GSI routing; falls back to 8259 PIC when unavailable.

### boot / cpu

- `arch/x86_64/boot/boot.asm` — Boot entry: 32-bit setup → long-mode page tables → jump to `kmain`.
- `arch/x86_64/boot/bootparam.h` — Subset of Linux `boot_params`/zero page (setup_header@0x1F1).
- `arch/x86_64/boot/linker.ld` — Kernel linker script; entry placed at the start of the image.
- `arch/x86_64/boot/smp_trampoline.nasm` — AP real-mode → long-mode trampoline (objcopy-embedded).
- `arch/x86_64/cpu/arch_init.cpp` — Architecture init sequencing.
- `arch/x86_64/cpu/cpu.{h,cpp}` — Per-CPU descriptor, GS base, online CPU count, early init.
- `arch/x86_64/cpu/cpuid.h` — CPUID instruction wrapper.
- `arch/x86_64/cpu/gdt.{h,cpp}` — Per-CPU GDT/TSS fill and load.
- `arch/x86_64/cpu/msr.h` — MSR access helpers.
- `arch/x86_64/cpu/smbios.{h,cpp}` — SMBIOS entry point and Type 1 system information parsing.
- `arch/x86_64/cpu/smp.{h,cpp}` — Wake APs from MADT (INIT-SIPI, with timeout retry).
- `arch/x86_64/cpu/version.h` — Kernel version string/macros.

### fpu / irq

- `arch/x86_64/fpu/fpu.{h,cpp}` + `fpu_asm.asm` — Per-task x87/SSE context save/restore (FXSAVE/FXRSTOR).
- `arch/x86_64/irq/exception.cpp` — CPU exception dispatch (#PF/#GP etc.) and diagnostics.
- `arch/x86_64/irq/idt.{h,cpp}` — 256-entry IDT setup/load; #DF uses IST1.
- `arch/x86_64/irq/interrupt.h` — Interrupt/exception frame layout, tied to `isr.asm` push order.
- `arch/x86_64/irq/irq.{h,cpp}` — Unified IRQ core: GSI 0..23 → vectors 0x20..0x37, IOAPIC/PIC selection and dispatch.
- `arch/x86_64/irq/isr.asm` — Interrupt entry stubs and `isr_common` frame setup/callback.
- `arch/x86_64/irq/msi.{h,cpp}` — MSI/MSI-X message-interrupt core (LAPIC direct vectors).
- `arch/x86_64/irq/pic.{h,cpp}` — 8259A remap, mask and EOI.
- `arch/x86_64/irq/pit.{h,cpp}` — 8253/8254 PIT square-wave programming (IRQ0).

### mm / pci / sched / syscall

- `arch/x86_64/mm/enter_user.asm` — `iretq` into ring3.
- `arch/x86_64/mm/pagetable.{h,cpp}` — 4-level page tables: identity map + high-half direct map, mapping/permissions/user tables.
- `arch/x86_64/mm/uspace.{h,cpp}` — User address space, ELF64 loading, fault-recoverable user copies.
- `arch/x86_64/pci/pci.{h,cpp}` — PCI enumeration (CF8/CFC or ECAM), BAR resources.
- `arch/x86_64/pci/pci_msi.{h,cpp}` — PCI MSI-X/MSI/INTx capability programming and fallback.
- `arch/x86_64/sched/switch.asm` — Task context switch.
- `arch/x86_64/syscall/syscall.{h,cpp}` — SYSCALL/SYSRET MSR setup and entry bridge.
- `arch/x86_64/syscall/syscall_entry.asm` — syscall entry: frame save, kernel stack switch, dispatch; `SyscallFrame` layout shared with Rust.

## kernel

### init / blk

- `kernel/init/kmain.cpp` — Main kernel init sequence and boot entry for all `*_selftest()`.
- `kernel/init/modexport.cpp` — Module export bridge (exports kernel symbols to `.ko`).
- `kernel/init/linux_modexport.cpp` — M29 Linux .ko compat exports: printk/kmalloc/string/`__fentry__`/retpoline thunks/`jiffies`.
- `kernel/blk/blkdev.{h,cpp}` — Generic block layer (driver registration, read/write callbacks).
- `kernel/blk/part.cpp` — MBR/GPT partition parsing and partition block devices; records GPT unique GUID/name and MBR disk signature for `blkid`.
- `kernel/blk/blkid.{h,cpp}` — M14.5 block-device identity: `root=` resolution by `/dev/<name>`, `UUID=`, `LABEL=`, `PARTUUID=`, `PARTLABEL=` and `/dev/disk/by-*` aliases; ext2/FAT superblock probing, GPT/MBR identity table, boot self-test.
- `kernel/blk/loop.cpp` — loop device (regular file exposed as a block device).

### cgroup / device / driver / ns / res

- `kernel/cgroup/cgroup.{h,cpp}` — cgroup v2 unified hierarchy + v1 per-controller hierarchy core, incl. v2 controller delegation (`cgroup.controllers`/`subtree_control`).
- `kernel/cgroup/cgroupfs.cpp` — cgroupfs file surface (directory/file inodes, read/write).
- `kernel/device/device.{h,cpp}` — Unified device/driver model (PCI-populated, probe/start/stop).
- `kernel/device/uevent.{h,cpp}` — kobject uevent generation and netlink broadcast.
- `kernel/driver/guardian.{h,cpp}` — Driver Guardian core-side trampoline (lifecycle/resource guarding).
- `kernel/driver/guardian_mod.h` — Guardian modular ABI.
- `kernel/ns/ns.{h,cpp}` — Eight Linux namespaces (UTS/IPC/MNT/PID/NET/USER/CGROUP/TIME); USER has per-namespace uid_map/gid_map/setgroups with id translation.
- `kernel/res/wrc.{h,cpp}` — WRC resource controller core-side trampoline.
- `kernel/res/wrc_account.{h,cpp}` — WRC accounting hooks (resource integration layer).
- `kernel/res/wrc_mod.h` — WRC modular ABI.

### fs

- `kernel/fs/vfs.{h,cpp}` — VFS core: path resolution, mount table, fd table, backend `InodeOps` dispatch; per-task chroot root (`vfs_chroot`/`vfs_pivot_root`) and SCM_RIGHTS file-object handles (`wenkernel_vfs_fileobj_*`), per-pid mountinfo via mount-table lookup; `vfs_pty_alloc` wraps pty master/slave as anonymous fds (KIND_PTY_MASTER/SLAVE); xattr layer with namespace gating (`trusted.*` needs `CAP_SYS_ADMIN`, `security.*` writes gated, `listxattr` filters) and M32 `O_DIRECT` (512B alignment + page-cache bypass in `vfs_read`/`vfs_write`); M33 ACL hooks: `vfs_permission` consults `posix_acl`, chmod syncs ACLs, create paths inherit default ACLs.
- `kernel/fs/poll_wq.{h,cpp}` — M23 epoll blocking bridge: one global WaitQueue + monotonic generation; `wenkernel_poll_signal()` on fd state changes, `wenkernel_poll_block(gen, ticks)` sleeps with lost-wakeup-safe gen check.
- `kernel/fs/posix_acl.{h,cpp}` — M33 POSIX ACL: parse/validate/encode `system.posix_acl_{access,default}` xattr, permission check replacing mode bits, chmod↔ACL sync, default-ACL inheritance on create/mkdir/mknod, ACL xattr write/remove gating, `wenkernel_acl_selftest()`.
- `kernel/fs/filelock.{h,cpp}` — Advisory file locks: fcntl record locks (F_GETLK/F_SETLK/F_SETLKW + OFD variants) and flock(2); one table keyed by (sb, ino) with byte-range split/merge; closes release the owner's locks.
- `kernel/fs/overlay.{h,cpp}` — overlayfs (read-only lowerdir + writable upperdir).
- `kernel/fs/pagecache.{h,cpp}` — Page cache and writeback.
- `kernel/fs/procinfo.cpp` — Full `/proc/<pid>` surface (maps/smaps/statm/wchan/syscall etc.).
- `kernel/fs/aio.{h,cpp}` — Linux AIO (io_setup/submit/getevents etc.).
- `kernel/fs/iouring.{h,cpp}` — io_uring setup/enter/register.
- `kernel/fs/inotify.{h,cpp}` — inotify subsystem.
- `kernel/fs/fanotify.{h,cpp}` — fanotify filesystem events.
- `kernel/fs/fscontext.{h,cpp}` — New mount API (fsopen/fsconfig/fsmount/move_mount/open_tree).
- `kernel/fs/fuse_dev.{h,cpp}` — `/dev/fuse` kernel-side connection (FUSE transport backend).

### linux ABI (M29)

- `kernel/linux/linux_internal.h` — Private kernel-side helpers shared by the Linux ABI stage-B files (queue-pointer overloads of `sleep_locked`/`wake_one`/`wake_all` for completion lists).
- `kernel/linux/locks.cpp` — Linux lock objects on the 7.x layouts: spinlock (`_raw_*` → kernel spinlock), rwlock, mutex (24B), rw_semaphore (32B), semaphore (16B), completion; mutex/rwsem/sem use a 128-slot address-keyed side table for wait state (`find_slot`/`get_slot`); plus exported `param_ops_*` object addresses.
- `kernel/linux/params.cpp` — Module-parameter engine: parses `.modinfo` `parm=` list, walks the module's `__param` section, matches names (bare or `modname.` prefixed) and applies 7.x `kernel_param_ops.set` (`flags`/`set`/`get`/`free`, no version), rejecting read-only perms; `param_array_ops` splices per-element calls.
- `kernel/linux/timers.cpp` — `timer_list` (40B) slot table driven from the PIT/LAPIC tick: 7.x `timer_init_key`/`timer_delete`/`timer_delete_sync`/`timer_shutdown(_sync)` plus compat aliases (`init_timer_key`/`del_timer*`/`timer_setup`); jiffies helpers.
- `kernel/linux/workqueue.cpp` — `system_wq`/`events` workqueues, lazy kernel worker thread, `schedule_work`/`queue_work`/`mod_delayed_work` (delayed via `timer_list` byte-offset trick), `cancel_work_sync`/`flush_workqueue`.
- `kernel/linux/sched_bridge.cpp` — `schedule`/`cond_resched`/`yield` onto EEVDF plus `msleep`/`ssleep`/`usleep_range`.

### ipc / irq / lib / time / tty

- `kernel/ipc/mqueue.{h,cpp}` — POSIX message queues (mq_open family).
- `kernel/ipc/sysvipc.{h,cpp}` — System V semaphores/message queues/shared memory.
- `kernel/irq/bh.{h,cpp}` — Bottom-half callback queue.
- `kernel/irq/irqwait.{h,cpp}` — Device completion wait primitive.
- `kernel/lib/klog.{h,cpp}` — Kernel log level front end (serial/fbcon).
- `kernel/lib/panic.{h,cpp}` — Panic entry: register dump, backtrace, halt.
- `kernel/lib/backtrace.{h,cpp}` — Frame-pointer chain backtrace printer.
- `kernel/lib/memory.{h,cpp}` — Freestanding `memcpy/memset/memmove` etc.
- `kernel/lib/io.h` — x86 port I/O primitives.
- `kernel/lib/kmalloc.h` — C++ entry for kernel heap allocation.
- `kernel/lib/serial.c` — Serial output and fbcon mirror entry.
- `kernel/time/timer.{h,cpp}` — PIT tick init and switch to the LAPIC periodic timer; PIT-calibrated invariant-TSC monotonic clock (`wenkernel_monotonic_ns`, M26).
- `kernel/time/postimer.{h,cpp}` — POSIX per-process timers (timer_create family).
- `kernel/tty/tty.{h,cpp}` — Console/VT line discipline: six independent tty1..tty6 states, line editing, echo, termios, foreground pgrp/session, Ctrl+Alt+F switch bridge.
- `kernel/tty/pty.{h,cpp}` — POSIX pseudo-terminals: `/dev/ptmx` master + `/dev/pts/N` slave, per-pair line discipline (ICANON/ECHO/ISIG/OPOST, termios-driven VERASE/VKILL/VEOF, UTF-8 pass-through), winsize (TIOCGWINSZ/TIOCSWINSZ + SIGWINCH), TIOCGPTN/TIOCSPTLCK, foreground pgrp and controlling session; self-test covers 8 steps.

### mm

- `kernel/mm/pmm.{h,cpp}` — Buddy physical page allocator (orders 0..12); `pmm_alloc_pages_below` for low identity-mapped Linux .ko placement.
- `kernel/mm/memmap.{h,cpp}` — Unified e820 / EFI memory map.
- `kernel/mm/efi.h` — Minimal UEFI subset (EFI handover memory map).
- `kernel/mm/dma.{h,cpp}` — DMA buffer allocation/sync.
- `kernel/mm/pgref.{h,cpp}` — Physical page reference counts.
- `kernel/mm/rmap.{h,cpp}` — Reverse mapping (physical page → page-table root/VA).
- `kernel/mm/mmrange.{h,cpp}` — Address-space range attribute table (mlock/madvise/KSM base).
- `kernel/mm/ksm.{h,cpp}` — KSM same-content anonymous page merging.
- `kernel/mm/huge.{h,cpp}` — M17 transparent huge pages: 2 MiB PMD policy (never/madvise/always), 2 MiB block registry, khugepaged collapse.
- `kernel/mm/userfaultfd.{h,cpp}` — M18 userfaultfd: user-mode page-fault takeover (MISSING/WP range registry per root, 32-byte uffd_msg ring, UFFDIO_* ioctl family, blocking #PF path).
- `kernel/mm/swap.{h,cpp}` — Swap partition support.
- `kernel/mm/rust_bridge.cpp` — C ABI bridge between the Rust heap allocator and C++ physical pages/direct map.

### sched / security

- `kernel/sched/sched.{h,cpp}` — EEVDF scheduler (multicore).
- `kernel/sched/task.{h,cpp}` — Task control block, kernel threads, per-process fd-table interface, per-task chroot root.
- `kernel/sched/acct.{h,cpp}` — BSD process accounting (acct_v3 records, acct(2), /proc/sys/kernel/acct).
- `kernel/sched/futex.{h,cpp}` — futex kernel core.
- `kernel/sched/signal.{h,cpp}` — Linux signal delivery/handler frames.
- `kernel/sched/wait_queue.h` — Intrusive wait queues.
- `kernel/security/caps.{h,cpp}` — POSIX capabilities and credentials (uid/gid/fsuid/capability sets).
- `kernel/security/sec.{h,cpp}` — Security subsystem aggregate entry.
- `kernel/security/seccomp.{h,cpp}` — seccomp cBPF verifier/interpreter.
- `kernel/security/landlock.{h,cpp}` — Landlock unprivileged sandbox.
- `kernel/security/keyring.{h,cpp}` — Kernel keyring (add_key/request_key/keyctl).
- `kernel/security/bpf.{h,cpp}` — Minimal bpf(2) (hash/array maps + cBPF load).

## drivers

- `drivers/virtio/virtio_pci.{h,cpp}` — virtio 1.0 modern PCI transport (capabilities/BARs/queues).
- `drivers/virtio/virtio_blk.{h,cpp}` — virtio-blk block device.
- `drivers/virtio/virtio_net.{h,cpp}` — virtio-net; registers `eth0` with the link layer.
- `drivers/virtio/virtio_rng.{h,cpp}` — virtio-rng entropy source.
- `drivers/virtio/virtio_snd.{h,cpp}` — M23 virtio-snd (VIRTIO_ID_SOUND=25): 4 queues (control/event/tx/rx), control messages PCM_INFO/SET_PARAMS/PREPARE/START/STOP, playback TX submission; C ABI `wenkernel_snd_*`. No /dev/snd or SNDRV ioctl layer yet.
- `drivers/virtio/virtio_gpu.{h,cpp}` — virtio-gpu control queue (single request, polling).
- `drivers/virtio/virtio_input.{h,cpp}` — virtio-input keyboard/mouse/tablet.
- `drivers/virtio/virtio_9p.{h,cpp}` — virtio-9p (9P2000.L) transport.
- `drivers/virtio/virtio_fs.{h,cpp}` — virtio-fs (FUSE transport).
- `drivers/ahci/ahci.{h,cpp}` — AHCI 1.x SATA DMA.
- `drivers/ide/ide.{h,cpp}` — PCI IDE (ATA PIO, compatibility/native ports).
- `drivers/nvme/nvme.{h,cpp}` — NVMe 1.x driver: multi-queue (4 IO queue pairs) + MSI-X/ISR completion + CNS=2 namespace enumeration; PRP1.
- `drivers/e1000/e1000.{h,cpp}` — Intel 8254x Ethernet (82540EM/82545EM).
- `drivers/ps2/ps2.{h,cpp}` — i8042 PS/2 keyboard/mouse; set-1 decode with Shift/CapsLock/Ctrl/Alt, Ctrl+Alt+F1..F6 VT switch, Shift+PageUp/PageDown console scrollback.
- `drivers/serial/uart.{h,c}` — 16550 polling UART; TX path caches FIFO free slots so a byte costs ~1 port I/O instead of 2 (LSR read + DATA write).
- `drivers/rtc/rtc.{h,c}` — CMOS RTC.
- `drivers/hpet/hpet.{h,cpp}` — HPET counter.
- `drivers/fw_cfg/fw_cfg.{h,cpp}` — QEMU fw_cfg (0x510/0x511).
- `drivers/vga/vga.{h,cpp}` — VGA text-mode console.
- `drivers/fb/fb.{h,cpp}` — Linear framebuffer + fbcon with six VT text buffers, Ctrl+Alt+F display switch, per-cell 16-color attributes with ANSI SGR parsing, per-VT 512-line scrollback ring (`wenkernel_fb_scroll_*`), and log-mirror handoff for clean login screen.
- `drivers/fb/font8x16.h` — fbcon 8x16 bitmap font (Spleen, BSD-2-Clause; ASCII 0x20..0x7E).
- `drivers/drm/drm.{h,cpp}` — DRM/KMS-lite ioctl interface layer; M23 adds GEM_CREATE/GEM_MMAP for GBM.
- `drivers/input/evdev.{h,cpp}` — `/dev/input/eventN` input event device.
- `drivers/input/uinput.{h,cpp}` — `/dev/uinput` userspace virtual input device.
- `drivers/usb/usb.h` — USB subsystem declarations (xHCI/enumeration/HID).
- `drivers/usb/xhci.cpp` — xHCI host controller and device enumeration.
- `drivers/usb/usb_hid.cpp` — USB HID report-descriptor parsing and keyboard input.

## modules

- `modules/wenkernel_module.h` — Kernel module metadata ABI.
- `modules/hello.c` — Sample kernel module.
- `modules/accel_mod.cpp` — Network accelerator modular implementation.
- `modules/guardian_mod.cpp` — Driver Guardian modular implementation.
- `modules/wrc_mod.cpp` — WRC resource controller modular implementation.
- `modules/linux/hello_linux.c` — M29 Linux .ko acceptance module (standalone shim or kbuild).
- `modules/linux/linux_module_shim.h` — Minimal Linux module ABI shim for headerless standalone .ko builds.
- `modules/linux/Makefile` — kbuild entry for `WENKERNEL_KO_KDIR` builds.

## net

- `net/link.{h,cpp}` — Ethernet link layer: interface registration, MAC/state, loopback, tx/rx stats.
- `net/arp.{h,cpp}` — ARP table and request/reply handling.
- `net/ipv4.{h,cpp}` — IPv4 send/receive, routing table, fragmentation/reassembly.
- `net/icmp.{h,cpp}` — ICMP echo responder + `SOCK_RAW(IPPROTO_ICMP)`.
- `net/udp.{h,cpp}` — UDP protocol and checksums.
- `net/ipv6.{h,cpp}` — M35 IPv6: address model (RFC 5952 format/parse), per-interface addresses, EUI-64 link-local, RS/RA + SLAAC, neighbor cache + NS/NA, scoped routing/source selection, ICMPv6 echo + errors, raw `SOCK_RAW(IPPROTO_ICMPV6)`.
- `net/udp6.{h,cpp}` — M35 UDP over IPv6 (pseudo-header checksum, own port table, datagrams carry scope ifindex).
- `net/tcp.{h,cpp}` — Minimal TCP implementation.
- `net/socket.{h,cpp}` — Unified socket handle for UDP/TCP/UNIX/netlink/raw.
- `net/unix.{h,cpp}` — AF_UNIX (anonymous socketpair + pathname/abstract addressing), SCM_RIGHTS/SCM_CREDENTIALS ancillary data, SO_PASSCRED/SO_PEERCRED.
- `net/netlink.{h,cpp}` — NETLINK_ROUTE: RTM_GETLINK/GETADDR/GETROUTE queries + RTM_NEWLINK/SETLINK/NEWADDR/DELADDR/NEWROUTE/DELROUTE writes (translated to ifreq/rtentry via `net/ifconf.cpp`); KOBJECT_UEVENT broadcast; M23 adds NETLINK_ADD/DROP_MEMBERSHIP.
- `net/ifconf.{h,cpp}` — Network interface ioctl query/configure surface.
- `net/dhcp.{h,cpp}` — In-kernel DHCP client.
- `net/accel.{h,cpp}` + `accel_mod.h` — Network accelerator core-side trampoline and module ABI.
- `net/checksum.h` — Internet checksum (64-bit accumulator, shared by ipv4/tcp/udp/icmp).
- `net/wifi/wifi.{h,cpp}` — Wireless subsystem framework (no backend).

## rust/wenkernel-sys

- `rust/wenkernel-sys/Cargo.toml` — Crate config (no_std, panic=abort, staticlib) + the permissive-license dependency allowlist (`aes`/`hmac`/`md-5`/`md4`/`sha2`, all `default-features = false`).
- `src/lib.rs` — Crate root: module exports and raw FFI bindings.
- `src/syscall.rs` — Dual-ABI syscall dispatch (Linux + native ranges).
- `src/native.rs` — Native ABI v0 object-handle model.
- `src/fsabi.rs` — Shared VFS backend C ABI types (layout matches `vfs.h`).
- `src/tmpfs.rs` — tmpfs in-memory filesystem backend; `wenkernel_tmpfs_make_sb` creates independent instances for `mount -t tmpfs`.
- `src/procfs.rs` — `/proc` pseudo-filesystem, incl. `/proc/<pid>/{mountinfo,task,limits,uid_map,gid_map,setgroups,oom_score_adj}`, M29 `/proc/modules`, and M31 writable `/proc/sys` tree (`vm`/`fs`/`fs:inotify`/`net`/`net:core`/`net:ipv4`, 65 nodes; `kernel/{hostname,domainname}` write the UTS namespace, the rest validate-and-store). M36 adds `kernel/random/{boot_id,uuid}` and `kernel/modprobe`; sb magic is Linux `PROC_SUPER_MAGIC`.
- `src/devfs.rs` — `/dev` character-device backend, incl. `/dev/shm`, `/dev/ptmx`, `/dev/pts`, `/dev/tty0` + six VT tty nodes, stdio/fd symlinks, kmsg/log (socket node)/mem/rtc and a dynamic node table for mdev. M36: Linux `DEVTMPFS_MAGIC`, superblock factory for `mount -t devtmpfs`, `/dev/kmsg` yields its boot log once (no per-fd cursor).
- `src/sysfs.rs` — `/sys` surface: PCI/virtual devices, class symlinks into `/sys/devices`, `/sys/fs` mount points, `/sys/kernel/{mm,security,config}`; writable `uevent` (udev coldplug), otherwise read-only. Linux `SYSFS_MAGIC` (M36).
- `src/initramfs.rs` — cpio newc parser that populates the tmpfs root.
- `src/ext2.rs` — ext2/ext3/ext4 backend: read + writable mounts (bitmaps/GDT/superblock accounting, jbd2 replay, metadata_csum, 64bit, extents), M32 disk xattrs (in-inode EA read, external EA block read/write, ACL/file-cap bytes, `release_ea_block` on unlink).
- `src/fat.rs` — FAT12/16/32 (vfat) backend.
- `src/squashfs.rs` — SquashFS 4.0 read-only backend.
- `src/erofs.rs` — EROFS read-only backend.
- `src/btrfs.rs` — Btrfs read-only backend (single device, no RAID/compression).
- `src/f2fs.rs` — F2FS read-only backend.
- `src/xfs.rs` — XFS v4/v5 read-only backend.
- `src/ninep.rs` — 9P2000.L client backend.
- `src/nfs.rs` — NFSv3 client backend (Sun RPC).
- `src/cifs.rs` — CIFS/SMB2 client backend (NTLMv2).
- `src/codec/mod.rs` — Unified decompression entry (gzip/xz/zstd/lz4), magic sniffing, FFI to `third_party/` decoders.
- `src/ceph.rs` — Ceph RBD block-device backend.
- `src/fuse.rs` — FUSE protocol core and VFS backend.
- `src/crypto.rs` — In-kernel crypto: thin `&[u8]` wrappers over RustCrypto (`md4`/`md-5`/`sha2`/`hmac`/`aes`) + self-developed CRC32C/CRC32; `selftest()` holds the RFC/FIPS/NIST vectors.
- `src/heap.rs` — Rust kernel heap allocator.
- `src/module.rs` — Kernel module loader: native ET_REL (`wenkernel_module_meta`) + Linux `.ko` (`.modinfo`/`__this_module`/`init_module`), low-memory placement, relocations, lifecycle.
- `src/rand.rs` — Global RNG: hardware-entropy-seeded ChaCha20 (`rand_chacha`) with per-fill rekey; falls back to a compatibility stream without claiming secure readiness; `spin::Mutex`, process-context only.
- `src/time.rs` — Kernel timestamp helpers.

## rust/wenolib

- `rust/wenolib/Cargo.toml` — Native SDK crate config.
- `rust/wenolib/src/lib.rs` — `wenolib` safe wrappers over the native ABI.

## third_party

- `third_party/compat/` — Freestanding `<string.h>`/`<stdlib.h>` and malloc/calloc/free bridge to the Rust kernel heap.
- `third_party/lz4/` — LZ4 1.12.0 (BSD-2-Clause); `LZ4_decompress_safe` for raw blocks and Linux legacy frames.
- `third_party/zstd/` — zstd 1.6.0 (BSD-3-Clause) decode-only subset: top-level `zstd.h` + `zstd_errors.h` (both included by the decoder sources), `common/`, `decompress/`; `ZSTD_LEGACY_SUPPORT=0` so `legacy/` is not vendored.
- `third_party/xz/` — xz-embedded (0BSD) stream/block decoder; `xz_config.h` adapted for WenKernel (see `THIRD_PARTY_NOTICES.md`).

## tools

- `tools/wbuild/initramfs.sh` — Pack initramfs (staging + mkcpio → newc).
- `tools/wbuild/alpine.sh` — Alpine second-stage cpio boot layer.
- `tools/wbuild/iso.sh` — Build hybrid BIOS+EFI ISO.
- `tools/wbuild/module.sh` — Compile a native kernel module (ELF64 ET_REL, `-mcmodel=large`).
- `tools/wbuild/linux_module.sh` — Build a Linux-ABI `.ko` test module (standalone shim or `WENKERNEL_KO_KDIR` kbuild).
- `tools/wbuild/qemu.sh` — QEMU launch; the only implementation of all env-var switches.
- `tools/wbuild/qemu-launcher.c` — QEMU launch helper (host side).
- `tools/mkbzimage.c` — Wrap the kernel into a Linux bzImage.
- `tools/mkcpio.c` — Pack a directory tree into a cpio newc archive.
- `tools/mkrootfs-ext2.sh` — Turn the Alpine tree into a bootable ext2 image.
- `tools/fetch-debian-systemd-rootfs.sh` — M36: build the Debian trixie minbase + systemd tree (`out/debian-systemd-rootfs`), with machine-id/hostname/resolv.conf/getty/static-net baked in.
- `tools/mkrootfs-debian-ext2.sh` — M36: pack that tree into a writable ext4 image (`out/debian-rootfs.ext2`) with the ext4 features the kernel refuses disabled.
- `tools/fetch-alpine-rootfs.sh` — Fetch the pinned Alpine minirootfs and verify it.
- `tools/build-busybox.sh` — Build static-PIE busybox (musl).
- `tools/build-glibc.sh` — Build the glibc verification environment.
- `tools/build-dynhello.sh` — Build the dynamic-linked hello sample.
- `tools/test-qemu.sh` — One-shot QEMU regression (build once, run multiple configs).
- `tools/test-rootfs-exec.sh` — Integration test: boot native programs from the root filesystem.
- `tools/test-mkcpio.sh` — Host-side mkcpio verification.
- `tools/symbolize.sh` — Batch-symbolize raw addresses in logs.
- `tools/bdf2font.py` — BDF bitmap font → C header converter (generates `drivers/fb/font8x16.h`).
- `tools/cmp-syscalls.sh` — Cross-check syscall numbers against Linux `unistd_64.h`.

## userland

- `userland/crt0.asm` — User program entry (calls main, exits).
- `userland/libwenkernel.{h,c}` — Native userspace library (thin wrapper over Linux ABI numbers).
- `userland/init.c` — Ring3 launcher verifying userspace and syscalls.
- `userland/hello-wn.c` — Root-filesystem native program acceptance target.
- `userland/user.ld` — User program linker script (PML4 slot 2, 1 TiB base).
- `userland/linux/hello.c` — Basic musl static acceptance program.
- `userland/linux/hello-dyn.c` — Dynamic PIE (ld-musl) acceptance program.
- `userland/linux/hello-glibc.c` — glibc static program acceptance.
- `userland/linux/hello-fpu.c` — Userspace FPU context acceptance.
- `userland/linux/hello-signals.c` — Linux signal ABI acceptance.
- `userland/linux/hello-threads.c` — pthread/futex/clone acceptance.
- `userland/linux/hellok.c` — fork+execve acceptance (returns 42).

## initramfs

- `initramfs/init` — Sample init script.
- `initramfs/etc/motd` — Login welcome message.
- `initramfs/hello.txt` — Sample text file.
- `initramfs/bin/busybox` — Prebuilt static-PIE busybox.
- `initramfs/bin/hello-dyn` — Prebuilt dynamic-link acceptance program.
- `initramfs/bin/hello-glibc` — Prebuilt glibc acceptance program.
- `initramfs/lib/ld-musl-x86_64.so.1` — Prebuilt musl dynamic linker.
- `initramfs/opt/wenkernel/bin/not-elf.txt` — Non-ELF rejection test sample.
