/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_hostops.h - the core's host table (wr_host_ops) for the kernel: random, log, and the optional primitive overrides.
 */
#ifndef WRB_HOSTOPS_H
#define WRB_HOSTOPS_H

#include "wrb_common.h"

#include "winrbd/wr_host.h"

/* Fill *Ops: random from the system-preferred CNG RNG (PASSIVE_LEVEL; there is no weak fallback: the core fails the connection
 * on WR_E_HOST_RANDOM), log to DbgPrintEx with the record's static message and numbers, no primitive overrides in part A. */
VOID WrbHostOpsInit(_Out_ wr_host_ops *Ops);

#endif /* WRB_HOSTOPS_H */
