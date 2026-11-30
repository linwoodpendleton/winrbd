/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_core_cfg.h - the portable core's host configuration for the Windows kernel (WR_HOST_CONFIG_HEADER).
 *
 * core/include/winrbd/wr_port.h includes this first (the project defines WR_HOST_CONFIG_HEADER) and takes the memory primitives from
 * it. The kernel exports memcpy, memmove and memset from ntoskrnl, and the compiler inlines the small ones; nothing else of the C
 * library is reachable from the core (the harness gate core_no_libc checks the same three). The fixed-width types come from
 * km/stdint.h.
 */
#ifndef WRB_CORE_CFG_H
#define WRB_CORE_CFG_H

#include <stddef.h>
#include <string.h> /* the WDK's km/crt/string.h */

#define WR_MEMCPY(d, s, n) memcpy((d), (s), (n))
#define WR_MEMMOVE(d, s, n) memmove((d), (s), (n))
#define WR_MEMSET(d, c, n) memset((d), (c), (n))
#define WR_MEMCMP(a, b, n) memcmp((a), (b), (n))

#endif /* WRB_CORE_CFG_H */
