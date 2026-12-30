/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_SERIAL_UART_H
#define WENKERNEL_DRIVERS_SERIAL_UART_H

/*
 * M9.3：16550/16550A 兼容 UART 轮询驱动。
 *
 * 该层只负责端口寄存器级操作，不实现行规程；控制台语义在 kernel/tty。
 * 所有收发路径都必须有上界，不能在缺失设备或异常状态下死等。
 */

#define UART_COM1 0x3F8
#define UART_COM2 0x2F8

#define UART_ISA_IRQ_COM1 4
#define UART_ISA_IRQ_COM2 3

/* 寄存器偏移（DLAB=0；base+0/base+1 在 DLAB=1 时为除数寄存器）。 */
#define UART_REG_DATA 0
#define UART_REG_IER  1
#define UART_REG_IIR  2
#define UART_REG_FCR  2
#define UART_REG_LCR  3
#define UART_REG_MCR  4
#define UART_REG_LSR  5
#define UART_REG_MSR  6
#define UART_REG_SCR  7

/* LSR 位。 */
#define UART_LSR_DATA_READY 0x01
#define UART_LSR_OVERRUN    0x02
#define UART_LSR_PARITY     0x04
#define UART_LSR_FRAMING    0x08
#define UART_LSR_BREAK      0x10
#define UART_LSR_THRE       0x20
#define UART_LSR_TEMT       0x40

/* IIR 中断类型。 */
#define UART_IIR_NO_INT     0x01
#define UART_IIR_TYPE_MASK  0x0E
#define UART_IIR_THRE       0x02
#define UART_IIR_RX_DATA    0x04
#define UART_IIR_LINE_STATUS 0x06
#define UART_IIR_RX_TIMEOUT 0x0C
#define UART_IIR_MODEM      0x00

#ifdef __cplusplus
extern "C" {
#endif

/* 探测端口是否存在（SCR scratch 回读）。返回 1/0。 */
int uart_probe(unsigned short base);

/* 配置 115200 8N1、FIFO，并关闭全部中断。返回 1/0。 */
int uart_init(unsigned short base);

/* 发送一个字节；THRE 等待有上界，超时返回 -1（不重试、不挂死）。 */
int uart_write_byte(unsigned short base, unsigned char value);

/* 非阻塞收字节：返回 1 并写入 out，或返回 0。 */
int uart_read_byte(unsigned short base, unsigned char* out);

/* 非阻塞查询。 */
int uart_rx_ready(unsigned short base);
int uart_tx_ready(unsigned short base);
unsigned char uart_line_status(unsigned short base);

/* 丢弃 RX FIFO 中的残留（有上界）。 */
void uart_flush_rx(unsigned short base);

/* 中断控制：只开关 RX data available（IER bit0），不启用 THRE 中断。 */
void uart_enable_rx_irq(unsigned short base);
void uart_disable_irq(unsigned short base);

/* 在内部回环模式下验证发送/接收通路，结束后恢复正常模式。 */
int uart_loopback_test(unsigned short base);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_DRIVERS_SERIAL_UART_H */
