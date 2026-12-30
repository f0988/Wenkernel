; SPDX-License-Identifier: GPL-3.0-or-later


BITS 64

extern syscall_dispatch

section .text

; 47 位 canonical 低半区上限（Linux TASK_SIZE_MAX 同值）。
TASK_SIZE_MAX    equ 0x0000800000000000
; RFLAGS.RF(0x10000) | RFLAGS.TF(0x100)：须经 IRET 恢复。
SYSRET_BAD_FLAGS equ 0x10100
; 用户段选择子（GDT 索引 3/4，RPL=3）。
USER_SS          equ 0x1B
USER_CS          equ 0x23

global syscall_entry
syscall_entry:
    cli                             ; 本 CPU 内核态全程屏蔽中断：用户 rsp 经 per-CPU 槽
                                    ; （gs:0x10）中转。M11.1：SMP 下每颗 CPU 各有一份
                                    ; per-CPU 结构，不会互相覆盖。用户 RFLAGS 已存于
                                    ; r11/帧，返回时由 SYSRET/IRET 恢复。
    mov     [gs:0x10], rsp          ; Cpu.user_rsp
    mov     rsp, [gs:0x00]          ; Cpu.kstack_top = 当前任务内核栈顶
    sub     rsp, 128

    mov     [rsp + 0],  rax
    mov     [rsp + 8],  rdi
    mov     [rsp + 16], rsi
    mov     [rsp + 24], rdx
    mov     [rsp + 32], r10
    mov     [rsp + 40], r8
    mov     [rsp + 48], r9
    mov     [rsp + 56], rcx
    mov     [rsp + 64], r11
    mov     [rsp + 80], rbx
    mov     [rsp + 88], rbp
    mov     [rsp + 96], r12
    mov     [rsp + 104], r13
    mov     [rsp + 112], r14
    mov     [rsp + 120], r15
    mov     rax, [gs:0x10]          ; Cpu.user_rsp
    mov     [rsp + 72], rax

    mov     rdi, rsp
    cld
    call    syscall_dispatch

    ; --- 返回路径选择（rax 为 dispatch 返回值，勿动）---
    mov     rcx, [rsp + 56]
    mov     r11, TASK_SIZE_MAX
    cmp     rcx, r11
    jae     syscall_slow_exit
    mov     r11, [rsp + 64]
    test    r11, SYSRET_BAD_FLAGS
    jnz     syscall_slow_exit

    ; --- SYSRET 快路径 ---
    mov     rdi, [rsp + 8]
    mov     rsi, [rsp + 16]
    mov     rdx, [rsp + 24]
    mov     r10, [rsp + 32]
    mov     r8,  [rsp + 40]
    mov     r9,  [rsp + 48]
    mov     rcx, [rsp + 56]
    mov     r11, [rsp + 64]
    mov     rsp, [rsp + 72]

    db      0x48, 0x0F, 0x07        ; sysretq (REX.W + SYSRET)

    ; --- IRETQ 慢路径：在内核栈上构造 iretq 帧 ---
    ; rsp 仍为帧基址 B；push 后新基 B-40，帧内偏移整体 +40。
syscall_slow_exit:
    mov     r11, [rsp + 64]         ; 用户 RFLAGS
    mov     rcx, [rsp + 56]         ; 用户 RIP
    mov     r10, [rsp + 72]         ; 用户 rsp（从帧内取：dispatch 期间可能阻塞被切换）
    push    USER_SS
    push    r10
    push    r11
    push    USER_CS
    push    rcx                     ; 栈顶：(低) [rip][cs][rflags][rsp][ss] (高)

    mov     rdi, [rsp + 48]
    mov     rsi, [rsp + 56]
    mov     rdx, [rsp + 64]
    mov     r10, [rsp + 72]
    mov     r8,  [rsp + 80]
    mov     r9,  [rsp + 88]

    db      0x48, 0xCF              ; iretq

; void syscall_iret_frame(u64* frame)  [extern "C"，不返回]
; fork 子进程首次进入用户态：frame 指向 Task.fork_frame[16]（布局同 SyscallFrame，
; rax 已由 C 侧置 0）。构造 iretq 帧后恢复除 rdi 外全部寄存器（含 callee-saved），
; rdi 经 r11 中转最后恢复。
global syscall_iret_frame
syscall_iret_frame:
    mov     r11, [rdi + 64]         ; 用户 RFLAGS
    mov     rcx, [rdi + 56]         ; 用户 RIP
    push    USER_SS
    push    qword [rdi + 72]        ; 用户 rsp
    push    r11
    push    USER_CS
    push    rcx                     ; 栈顶：(低) [rip][cs][rflags][rsp][ss] (高)

    mov     r11, [rdi + 8]          ; 用户 rdi 暂存 r11（r11 已入 iret 帧，可自由用）
    mov     rax, [rdi + 0]
    mov     rsi, [rdi + 16]
    mov     rdx, [rdi + 24]
    mov     r10, [rdi + 32]
    mov     r8,  [rdi + 40]
    mov     r9,  [rdi + 48]
    mov     rbx, [rdi + 80]
    mov     rbp, [rdi + 88]
    mov     r12, [rdi + 96]
    mov     r13, [rdi + 104]
    mov     r14, [rdi + 112]
    mov     r15, [rdi + 120]
    mov     rdi, r11

    db      0x48, 0xCF              ; iretq（进入用户态）

