/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SCHED_ACCT_H
#define WENKERNEL_KERNEL_SCHED_ACCT_H

#include <stdint.h>

/*
 * M19: BSD process accounting (acct(2)).
 *
 * Records use the Linux acct_v3 layout (64 bytes, include/uapi/linux/acct.h)
 * so sa(8) and other user-space tools can parse the file directly.
 *
 * Hooks:
 *   - create_child_common() -> acct_task_forked()   (AFORK, start time)
 *   - execve success        -> acct_task_exec()     (clear AFORK)
 *   - task_exit_code()      -> acct_task_exit()     (append one record)
 *   - handle_page_fault()   -> acct_note_fault()    (minor/major fault count)
 */

namespace wenkernel::sched {

struct Task;

/* ac_flag bits (Linux uapi). */
constexpr uint8_t ACCT_FLAG_FORK = 0x01; /* forked without exec */
constexpr uint8_t ACCT_FLAG_SU   = 0x02; /* saved uid/gid changed */
constexpr uint8_t ACCT_FLAG_CORE = 0x08; /* dumped core */
constexpr uint8_t ACCT_FLAG_XSIG = 0x10; /* killed by a signal */

/* Fork/bookkeeping hooks. Safe to call from any task context. */
void acct_task_forked(Task* t);
void acct_task_exec(Task* t);
void acct_task_exit(Task* t, int64_t exit_code);

/* Page-fault accounting for the current task. `major` reclassifies the
 * fault counted by the caller as major (swap-in) instead of minor. */
void acct_note_fault(bool major);

/* Boot-time self-test (kmain, after the root filesystem is mounted). */
bool acct_selftest();

} // namespace wenkernel::sched

/* C bridges (Rust syscall / procfs layers). */
extern "C" {

/* acct(path): NULL disables accounting. Requires CAP_SYS_PACCT.
 * Returns 0 or a negative errno. */
long wenkernel_acct_enable(const char* path);

/* /proc/sys/kernel/acct parameters (highwater, lowwater, frequency). */
int wenkernel_acct_get_params(int* highwater, int* lowwater, int* frequency);
int wenkernel_acct_set_params(int highwater, int lowwater, int frequency);

}

#endif /* WENKERNEL_KERNEL_SCHED_ACCT_H */
