/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_driver.h - the one driver-wide object of winrbd.sys. An original file (nothing of WNBD's driver.h is in it), hence
 * LGPL-2.1-or-later; the WNBD-derived file that defines the object is wrb_driver.c.
 */
#ifndef WRB_DRIVER_H
#define WRB_DRIVER_H

#include "wrb_common.h"

/* A private copy of the RegistryPath DriverEntry received (the original is only valid during DriverEntry). Non-paged, set once,
 * freed in unload. The adapter reads its Parameters key from it. */
extern UNICODE_STRING WrbServiceKey;

/*
 * Keep the driver image in memory for good: one extra reference on the driver object that is never released, and no DriverUnload. The engine
 * calls it when the WSK shim had to quarantine a slot (a close that never finished): an IRP of that slot may still complete into the code and
 * the memory of this image, so the image must not go away (design 5.3 / 3.6, risk R20: the mechanism is unverified until the stuck-close test).
 * PASSIVE_LEVEL. Harmless to call twice.
 */
_IRQL_requires_(PASSIVE_LEVEL) VOID WrbDriverPin(VOID);

#endif /* WRB_DRIVER_H */
