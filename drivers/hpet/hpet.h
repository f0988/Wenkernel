/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_DRIVERS_HPET_HPET_H
#define WENKERNEL_DRIVERS_HPET_HPET_H

#include <stdint.h>



namespace wenkernel::hpet {

bool init();


bool present();



unsigned long long read_counter();



unsigned long long frequency_hz();


int selftest();

} // namespace wenkernel::hpet

#endif /* WENKERNEL_DRIVERS_HPET_HPET_H */

