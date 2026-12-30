/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_CONFIG_SERIAL_H
#define WENKERNEL_CONFIG_SERIAL_H

/* 串口 COM1 端口基址（16550 UART） */
#define SERIAL_COM1 0x3F8

#ifdef __cplusplus
extern "C" {
#endif

void serial_init(void);
void serial_putchar(char c);
void serial_write(const char* data, unsigned long len);
void serial_write_str(const char* s);
void serial_puts_line(const char* s);
void serial_write_hex(unsigned long long value);
void serial_write_dec(unsigned long long value);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_CONFIG_SERIAL_H */
