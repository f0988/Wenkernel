; SPDX-License-Identifier: GPL-3.0-or-later
; WenKernel 内核上下文切换（M4）
; void __switch_to(Task* prev /*rdi*/, Task* next /*rsi*/)
; Task::rsp 位于偏移 0。
BITS 64

section .text

global __switch_to
__switch_to:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov [rdi], rsp          ; prev->rsp = rsp
    mov rsp, [rsi]          ; rsp = next->rsp

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
