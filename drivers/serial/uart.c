/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "drivers/serial/uart.h"
#include "kernel/lib/io.h"

/*
 * 轮询上界：正常 UART 的 THRE 在几个端口读之后就会置位。
 * 使用固定自旋次数而不是无限循环，保证无 UART/时钟异常时日志路径仍可返回。
 *
 * M36：200000 太短、4000000 又太长。`-serial file:out/serial.log` 落在
 * WSL 的 /mnt/c（drvfs），宿主侧写盘拥塞时 QEMU 的 16550 FIFO 会长时间
 * 不排空；这里按「超时丢字符」处理即可，不能等几秒——日志路径是关中断
 * 持锁的，等太久整机（包括时钟中断）都会被拖停。200000 次读 LSR 在
 * KVM 下约 0.1~0.2 秒；真正超时后还跳过后续 UART_TX_SKIP_AFTER_TIMEOUT
 * 个字符，避免一整行逐字符各等一次。
 */
#define UART_TX_TIMEOUT_SPINS 200000u
#define UART_TX_SKIP_AFTER_TIMEOUT 256u
#define UART_RX_DRAIN_LIMIT 256u
#define UART_LOOPBACK_SPINS 20000u

/* M26：发送 FIFO 剩余槽位缓存（见 uart_write_byte 的注释）。 */
static unsigned short s_tx_base = 0;
static unsigned s_tx_room = 0;
static unsigned s_fifo_depth = 1;
static unsigned s_tx_backoff = 0;

static unsigned char uart_read_reg(unsigned short base, unsigned char reg) {
    return io_inb((unsigned short)(base + reg));
}

static void uart_write_reg(unsigned short base, unsigned char reg, unsigned char value) {
    io_outb((unsigned short)(base + reg), value);
}

int uart_probe(unsigned short base) {
    if (base == 0) {
        return 0;
    }
    /* 无设备时常见读回 0xFF；先做一次廉价过滤。 */
    if (uart_read_reg(base, UART_REG_LSR) == 0xFF) {
        return 0;
    }

    unsigned char old = uart_read_reg(base, UART_REG_SCR);
    uart_write_reg(base, UART_REG_SCR, 0xA5);
    unsigned char first = uart_read_reg(base, UART_REG_SCR);
    uart_write_reg(base, UART_REG_SCR, 0x5A);
    unsigned char second = uart_read_reg(base, UART_REG_SCR);
    uart_write_reg(base, UART_REG_SCR, old);

    return first == 0xA5 && second == 0x5A;
}

int uart_init(unsigned short base) {
    if (base == 0) {
        return 0;
    }
    /* 关中断 -> DLAB -> 115200 8N1 -> FIFO -> OUT2/RTS/DSR。 */
    uart_write_reg(base, UART_REG_IER, 0x00);
    uart_write_reg(base, UART_REG_LCR, 0x80);
    uart_write_reg(base, UART_REG_DATA, 0x01); /* divisor = 1 (115200) */
    uart_write_reg(base, UART_REG_IER, 0x00);
    uart_write_reg(base, UART_REG_LCR, 0x03); /* 8 data, no parity, 1 stop */
    /* enable + clear FIFO；交互控制台用 1 字节触发，短输入不依赖 RX timeout。 */
    uart_write_reg(base, UART_REG_FCR, 0x07);
    uart_write_reg(base, UART_REG_MCR, 0x0B); /* OUT2 + RTS + DSR */
    /* IIR bit7..6 == 0b11 表示 FIFO 已启用（16450 会忽略 FCR，必须按 1 算，
     * 否则下面按 16 字节批量写会撑爆单字节 THR）。 */
    const unsigned char iir = uart_read_reg(base, UART_REG_IIR);
    s_fifo_depth = ((iir & 0xC0u) == 0xC0u) ? 16u : 1u;
    s_tx_base = base;
    s_tx_room = 0;
    return 1;
}

int uart_tx_ready(unsigned short base) {
    return (uart_read_reg(base, UART_REG_LSR) & UART_LSR_THRE) != 0;
}

/*
 * 发送路径的瓶颈在端口 I/O 次数，不在字节数：KVM 下每次 in/out 都是一次
 * VM exit（微秒级），逐字节"读 LSR + 写 DATA"两跳就能把控制台吞吐压到
 * 几十 KB/s，而且 CPU 全程在自旋（看起来"一直很忙"）。
 *
 * THRE 置位 = 发送 FIFO 空 = 一次可以连续塞满整个 FIFO，因此这里缓存
 * "还剩几个槽"，只有用完才重新读一次 LSR：端口 I/O 从每字节 2 次降到
 * 约 1.06 次（DATA 那一次无法避免）。计数器只做加减，单核上是原子的，
 * 不需要关中断；ISR 里的回显与任务上下文的输出共用同一份缓存也安全。
 */
int uart_write_byte(unsigned short base, unsigned char value) {
    if (base != s_tx_base) {
        /* 换端口（COM1/COM2）：重算该端口的 FIFO 深度，不能沿用别的端口
         * 的 16 —— 没有 FIFO 的 UART 上连写 16 字节会丢 15 个。 */
        s_tx_base = base;
        s_tx_room = 0;
        s_tx_backoff = 0;
        const unsigned char iir = uart_read_reg(base, UART_REG_IIR);
        s_fifo_depth = ((iir & 0xC0u) == 0xC0u) ? 16u : 1u;
    }
    /* 刚发生过 TX 超时（宿主串口后端卡住）：丢弃这一批字符，不再逐个
     * 自旋等 THRE，让内核尽快回到正常执行。 */
    if (s_tx_backoff != 0) {
        s_tx_backoff--;
        return -1;
    }
    if (s_tx_room == 0) {
        unsigned spins = 0;
        while (!uart_tx_ready(base)) {
            if (++spins >= UART_TX_TIMEOUT_SPINS) {
                s_tx_backoff = UART_TX_SKIP_AFTER_TIMEOUT;
                return -1;
            }
        }
        s_tx_room = s_fifo_depth;
    }
    uart_write_reg(base, UART_REG_DATA, value);
    s_tx_room--;
    return 0;
}

int uart_rx_ready(unsigned short base) {
    return (uart_read_reg(base, UART_REG_LSR) & UART_LSR_DATA_READY) != 0;
}

int uart_read_byte(unsigned short base, unsigned char* out) {
    if (out == 0) {
        return 0;
    }
    if (!uart_rx_ready(base)) {
        return 0;
    }
    *out = uart_read_reg(base, UART_REG_DATA);
    return 1;
}

unsigned char uart_line_status(unsigned short base) {
    return uart_read_reg(base, UART_REG_LSR);
}

void uart_flush_rx(unsigned short base) {
    for (unsigned i = 0; i < UART_RX_DRAIN_LIMIT; ++i) {
        if (!uart_rx_ready(base)) {
            return;
        }
        (void)uart_read_reg(base, UART_REG_DATA);
    }
}

void uart_enable_rx_irq(unsigned short base) {
    uart_write_reg(base, UART_REG_IER, 0x01);
}

void uart_disable_irq(unsigned short base) {
    uart_write_reg(base, UART_REG_IER, 0x00);
}

int uart_loopback_test(unsigned short base) {
    if (base == 0) {
        return 0;
    }
    unsigned char old_mcr = uart_read_reg(base, UART_REG_MCR);

    /* bit4=loopback；OUT2 保持置位，避免部分实现把中断线拉低。 */
    uart_write_reg(base, UART_REG_MCR, 0x1B);
    uart_flush_rx(base);

    if (uart_write_byte(base, 0x5A) != 0) {
        uart_write_reg(base, UART_REG_MCR, old_mcr);
        return 0;
    }

    int ok = 0;
    for (unsigned i = 0; i < UART_LOOPBACK_SPINS; ++i) {
        unsigned char lsr = uart_read_reg(base, UART_REG_LSR);
        if (lsr & UART_LSR_DATA_READY) {
            unsigned char got = uart_read_reg(base, UART_REG_DATA);
            ok = (got == 0x5A) && ((lsr & (UART_LSR_OVERRUN | UART_LSR_PARITY |
                                           UART_LSR_FRAMING | UART_LSR_BREAK)) == 0);
            break;
        }
    }

    uart_flush_rx(base);
    uart_write_reg(base, UART_REG_MCR, old_mcr);
    return ok;
}
