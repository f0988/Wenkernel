/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_CPU_VERSION_H
#define WENKERNEL_ARCH_X86_64_CPU_VERSION_H

namespace wenkernel::arch {

constexpr const char* version_str() {
    return "x86_64 long-mode CPU online (C++, constexpr OK)";
}

}  // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_CPU_VERSION_H */

