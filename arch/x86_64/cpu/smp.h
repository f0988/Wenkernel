/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_CPU_SMP_H
#define WENKERNEL_ARCH_X86_64_CPU_SMP_H

namespace wenkernel::arch {

/* M11.1：按 MADT 逐个唤醒 AP（INIT-SIPI，超时补第二个 SIPI）。
 * 在 kmain 的 rust_hello() 之后、launch_persistent_init() 之前调用，
 * 保证全部内核自测在单核下跑完。返回是否至少唤醒了一个 AP。 */
bool smp_init();

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_CPU_SMP_H */

