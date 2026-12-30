/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_CHECKSUM_H
#define WENKERNEL_NET_CHECKSUM_H

/* Internet one's-complement 校验和——ipv4/tcp/udp/icmp 共用。
 * 性能（M11 perf 轮）：以 64 位累加器一次吃 8 字节（4 个 16 位大端字），
 * 结尾折叠进 32 位，消除旧实现每 2 字节一次的循环体/移位开销；
 * 数学上与逐 16 位字累加等价（模 end-around-carry），结果逐位一致。 */

#include <stddef.h>
#include <stdint.h>

namespace wenkernel::net {

inline uint32_t checksum_accumulate(uint32_t sum, const void* data, unsigned length) {
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    uint64_t acc = sum;
    while (length >= 8) {
        acc += (static_cast<uint64_t>(bytes[0]) << 8) | bytes[1];
        acc += (static_cast<uint64_t>(bytes[2]) << 8) | bytes[3];
        acc += (static_cast<uint64_t>(bytes[4]) << 8) | bytes[5];
        acc += (static_cast<uint64_t>(bytes[6]) << 8) | bytes[7];
        bytes += 8;
        length -= 8;
    }
    while (length >= 2) {
        acc += (static_cast<uint64_t>(bytes[0]) << 8) | bytes[1];
        bytes += 2;
        length -= 2;
    }
    if (length != 0) {
        acc += static_cast<uint64_t>(bytes[0]) << 8;
    }
    /* 64 -> 32 折叠：uint32 输入 + 任意现实长度下 acc 不会溢出 64 位，
     * 循环最多两次收敛。 */
    while (acc >> 32) {
        acc = (acc & 0xFFFFFFFFull) + (acc >> 32);
    }
    return static_cast<uint32_t>(acc);
}

inline uint16_t checksum_finish(uint32_t sum) {
    uint64_t acc = sum;
    while (acc >> 16) {
        acc = (acc & 0xFFFFull) + (acc >> 16);
    }
    return static_cast<uint16_t>(~acc);
}

inline uint16_t checksum16(const void* data, unsigned length) {
    return checksum_finish(checksum_accumulate(0, data, length));
}

} // namespace wenkernel::net

#endif /* WENKERNEL_NET_CHECKSUM_H */

