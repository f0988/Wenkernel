; SPDX-License-Identifier: GPL-3.0-or-later
; WenKernel - x86_64 中断/异常入口桩 (M3)
;
; 每个向量：压入 error code（无者补 0）与向量号，跳到公共桩 isr_common。
; isr_common 保存全部通用寄存器并调用 C++ 分发器 interrupt_dispatch。
; 帧布局（低地址在前）：rax..r15, vector, error, rip, cs, rflags。

BITS 64

extern interrupt_dispatch

section .text

%macro ISR_NOERR 1
global isr%1
isr%1:
    push qword 0
    push qword %1
    jmp isr_common
%endmacro

%macro ISR_ERR 1
global isr%1
isr%1:
    push qword %1
    jmp isr_common
%endmacro

ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_NOERR 29
ISR_NOERR 30
ISR_NOERR 31

; 硬件 IRQ（PIC 重映射后位于 0x20..0x2F）
ISR_NOERR 32
ISR_NOERR 33
ISR_NOERR 34
ISR_NOERR 35
ISR_NOERR 36
ISR_NOERR 37
ISR_NOERR 38
ISR_NOERR 39
ISR_NOERR 40
ISR_NOERR 41
ISR_NOERR 42
ISR_NOERR 43
ISR_NOERR 44
ISR_NOERR 45
ISR_NOERR 46
ISR_NOERR 47

; M9.2：I/O APIC GSI 16..23 使用 0x30..0x37
ISR_NOERR 48
ISR_NOERR 49
ISR_NOERR 50
ISR_NOERR 51
ISR_NOERR 52
ISR_NOERR 53
ISR_NOERR 54
ISR_NOERR 55

; 本地 APIC 定时器（0x40 = 64）
ISR_NOERR 64
; M11.1：跨 CPU resched IPI（0x41 = 65）
ISR_NOERR 65

; M9.14：MSI/MSI-X 向量池 0x50..0xFE（175 个）。每个 MSI 向量一个桩，
; idt.cpp 经下面 .data 里的 msi_isr_table 逐向量装门，isr_common 走同一
; 条 interrupt_dispatch 路径（MSI 为边沿投递，只需 LAPIC EOI）。
; 显式列出而非 %rep + %assign：NASM 宏参数不会自动展开 %assign 变量，
; 生成 175 个错名桩会静默把整片向量指向同一个标签。
ISR_NOERR 80
ISR_NOERR 81
ISR_NOERR 82
ISR_NOERR 83
ISR_NOERR 84
ISR_NOERR 85
ISR_NOERR 86
ISR_NOERR 87
ISR_NOERR 88
ISR_NOERR 89
ISR_NOERR 90
ISR_NOERR 91
ISR_NOERR 92
ISR_NOERR 93
ISR_NOERR 94
ISR_NOERR 95
ISR_NOERR 96
ISR_NOERR 97
ISR_NOERR 98
ISR_NOERR 99
ISR_NOERR 100
ISR_NOERR 101
ISR_NOERR 102
ISR_NOERR 103
ISR_NOERR 104
ISR_NOERR 105
ISR_NOERR 106
ISR_NOERR 107
ISR_NOERR 108
ISR_NOERR 109
ISR_NOERR 110
ISR_NOERR 111
ISR_NOERR 112
ISR_NOERR 113
ISR_NOERR 114
ISR_NOERR 115
ISR_NOERR 116
ISR_NOERR 117
ISR_NOERR 118
ISR_NOERR 119
ISR_NOERR 120
ISR_NOERR 121
ISR_NOERR 122
ISR_NOERR 123
ISR_NOERR 124
ISR_NOERR 125
ISR_NOERR 126
ISR_NOERR 127
ISR_NOERR 128
ISR_NOERR 129
ISR_NOERR 130
ISR_NOERR 131
ISR_NOERR 132
ISR_NOERR 133
ISR_NOERR 134
ISR_NOERR 135
ISR_NOERR 136
ISR_NOERR 137
ISR_NOERR 138
ISR_NOERR 139
ISR_NOERR 140
ISR_NOERR 141
ISR_NOERR 142
ISR_NOERR 143
ISR_NOERR 144
ISR_NOERR 145
ISR_NOERR 146
ISR_NOERR 147
ISR_NOERR 148
ISR_NOERR 149
ISR_NOERR 150
ISR_NOERR 151
ISR_NOERR 152
ISR_NOERR 153
ISR_NOERR 154
ISR_NOERR 155
ISR_NOERR 156
ISR_NOERR 157
ISR_NOERR 158
ISR_NOERR 159
ISR_NOERR 160
ISR_NOERR 161
ISR_NOERR 162
ISR_NOERR 163
ISR_NOERR 164
ISR_NOERR 165
ISR_NOERR 166
ISR_NOERR 167
ISR_NOERR 168
ISR_NOERR 169
ISR_NOERR 170
ISR_NOERR 171
ISR_NOERR 172
ISR_NOERR 173
ISR_NOERR 174
ISR_NOERR 175
ISR_NOERR 176
ISR_NOERR 177
ISR_NOERR 178
ISR_NOERR 179
ISR_NOERR 180
ISR_NOERR 181
ISR_NOERR 182
ISR_NOERR 183
ISR_NOERR 184
ISR_NOERR 185
ISR_NOERR 186
ISR_NOERR 187
ISR_NOERR 188
ISR_NOERR 189
ISR_NOERR 190
ISR_NOERR 191
ISR_NOERR 192
ISR_NOERR 193
ISR_NOERR 194
ISR_NOERR 195
ISR_NOERR 196
ISR_NOERR 197
ISR_NOERR 198
ISR_NOERR 199
ISR_NOERR 200
ISR_NOERR 201
ISR_NOERR 202
ISR_NOERR 203
ISR_NOERR 204
ISR_NOERR 205
ISR_NOERR 206
ISR_NOERR 207
ISR_NOERR 208
ISR_NOERR 209
ISR_NOERR 210
ISR_NOERR 211
ISR_NOERR 212
ISR_NOERR 213
ISR_NOERR 214
ISR_NOERR 215
ISR_NOERR 216
ISR_NOERR 217
ISR_NOERR 218
ISR_NOERR 219
ISR_NOERR 220
ISR_NOERR 221
ISR_NOERR 222
ISR_NOERR 223
ISR_NOERR 224
ISR_NOERR 225
ISR_NOERR 226
ISR_NOERR 227
ISR_NOERR 228
ISR_NOERR 229
ISR_NOERR 230
ISR_NOERR 231
ISR_NOERR 232
ISR_NOERR 233
ISR_NOERR 234
ISR_NOERR 235
ISR_NOERR 236
ISR_NOERR 237
ISR_NOERR 238
ISR_NOERR 239
ISR_NOERR 240
ISR_NOERR 241
ISR_NOERR 242
ISR_NOERR 243
ISR_NOERR 244
ISR_NOERR 245
ISR_NOERR 246
ISR_NOERR 247
ISR_NOERR 248
ISR_NOERR 249
ISR_NOERR 250
ISR_NOERR 251
ISR_NOERR 252
ISR_NOERR 253
ISR_NOERR 254

global isr_default
isr_default:
    push qword 0
    push qword 0xFF
    jmp isr_common

isr_common:
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rbp
    push rdx
    push rcx
    push rbx
    push rax

    mov rdi, rsp
    cld
    call interrupt_dispatch

    pop rax
    pop rbx
    pop rcx
    pop rdx
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15
    add rsp, 16
    iretq

; Fault-safe bounded user copies. A fault in REP MOVSB is redirected by
; exception.cpp to the matching fixup, which returns 1 (EFAULT) to Rust.
; SysV AMD64: rdi=destination, rsi=source, rdx=length; eax=0 success, 1 fault.
global wenkernel_copy_from_user_asm
global wenkernel_copy_from_user_fault_begin
global wenkernel_copy_from_user_fault_end
global wenkernel_copy_from_user_fault_fixup
wenkernel_copy_from_user_asm:
    test rdx, rdx
    jz copy_from_ok
    cld
    mov rcx, rdx                 ; REP MOVSB consumes RCX, not the SysV length arg RDX
wenkernel_copy_from_user_fault_begin:
    rep movsb
wenkernel_copy_from_user_fault_end:
copy_from_ok:                    ; cannot use .local: fault_end is global label, changes local label ownership
    xor eax, eax
    ret
wenkernel_copy_from_user_fault_fixup:
    mov eax, 1
    ret

global wenkernel_copy_to_user_asm
global wenkernel_copy_to_user_fault_begin
global wenkernel_copy_to_user_fault_end
global wenkernel_copy_to_user_fault_fixup
wenkernel_copy_to_user_asm:
    test rdx, rdx
    jz copy_to_ok
    cld
    mov rcx, rdx                 ; REP MOVSB consumes RCX, not the SysV length arg RDX
wenkernel_copy_to_user_fault_begin:
    rep movsb
wenkernel_copy_to_user_fault_end:
copy_to_ok:                      ; same: avoid .local, global label changes ownership
    xor eax, eax
    ret
wenkernel_copy_to_user_fault_fixup:
    mov eax, 1
    ret

; 可恢复 #PF 测试：对非法地址取数触发 #PF，由处理器跳过该指令后继续。
global pf_probe_test
pf_probe_test:
    lea rcx, [rel .fault]
    mov [rel pf_probe_fault], rcx
    lea rcx, [rel .resume]
    mov [rel pf_probe_resume], rcx
    mov rax, 0x0000008000000000
.fault:
    mov rdx, [rax]
.resume:
    xor eax, eax
    ret

section .data
global pf_probe_fault
global pf_probe_resume
pf_probe_fault:  dq 0
pf_probe_resume: dq 0

; M9.14：MSI 向量桩地址表，索引 i 对应向量 0x50 + i（175 项）。
global msi_isr_table
msi_isr_table:
    dq isr80, isr81, isr82, isr83, isr84, isr85, isr86, isr87,
    dq isr88, isr89, isr90, isr91, isr92, isr93, isr94, isr95,
    dq isr96, isr97, isr98, isr99, isr100, isr101, isr102, isr103,
    dq isr104, isr105, isr106, isr107, isr108, isr109, isr110, isr111,
    dq isr112, isr113, isr114, isr115, isr116, isr117, isr118, isr119,
    dq isr120, isr121, isr122, isr123, isr124, isr125, isr126, isr127,
    dq isr128, isr129, isr130, isr131, isr132, isr133, isr134, isr135,
    dq isr136, isr137, isr138, isr139, isr140, isr141, isr142, isr143,
    dq isr144, isr145, isr146, isr147, isr148, isr149, isr150, isr151,
    dq isr152, isr153, isr154, isr155, isr156, isr157, isr158, isr159,
    dq isr160, isr161, isr162, isr163, isr164, isr165, isr166, isr167,
    dq isr168, isr169, isr170, isr171, isr172, isr173, isr174, isr175,
    dq isr176, isr177, isr178, isr179, isr180, isr181, isr182, isr183,
    dq isr184, isr185, isr186, isr187, isr188, isr189, isr190, isr191,
    dq isr192, isr193, isr194, isr195, isr196, isr197, isr198, isr199,
    dq isr200, isr201, isr202, isr203, isr204, isr205, isr206, isr207,
    dq isr208, isr209, isr210, isr211, isr212, isr213, isr214, isr215,
    dq isr216, isr217, isr218, isr219, isr220, isr221, isr222, isr223,
    dq isr224, isr225, isr226, isr227, isr228, isr229, isr230, isr231,
    dq isr232, isr233, isr234, isr235, isr236, isr237, isr238, isr239,
    dq isr240, isr241, isr242, isr243, isr244, isr245, isr246, isr247,
    dq isr248, isr249, isr250, isr251, isr252, isr253, isr254,

