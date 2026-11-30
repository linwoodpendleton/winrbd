/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_profile.h - the Windows kernel profile: one WRB_CONFIG in, every budget of the driver out.
 *
 * The core has three profiles (wr_config_profile_ipxe / _kernel / _harness). The Windows driver uses the kernel one
 * (non-paged, preallocated pools) and adds the driver's own budgets next to it: the bounce buffers between the SRB data and
 * the core, the WSK staging buffers, the I/O context pool. Everything the I/O path will ever touch is sized here, once,
 * before the first request, and allocated once at attach (docs/design/windows-driver.md sections 3.4 and 4).
 *
 * WrbProfileBuild() is a pure function: no allocation, no kernel call; it runs the same in a host test.
 */
#ifndef WRB_PROFILE_H
#define WRB_PROFILE_H

#include "wrb_config.h"

/* What the adapter tells storport (PORT_CONFIGURATION_INFORMATION.MaxNumberOfIO / MaxIOsPerLun) and what the I/O context pool is sized
 * from: one definition, so the pool can never be smaller than storport's own limit. */
#define WRB_MAX_IO_PER_ADAPTER 128u
#define WRB_MAX_IO_PER_LUN 64u

typedef struct WRB_PROFILE {
	wr_config Core;          /* the core's configuration: kernel profile + maps + OSD client + connection modes */
	wr_mem_req CoreMem;      /* what wr_client_mem_required() says (arena, bulk), 16-byte aligned regions */

	/* Bounce buffers: size classes, because a request needs ONE contiguous buffer (the core addresses it flat). */
	ULONG BounceSmallBytes;  /* size of a small slot (64 KiB: covers 4 KiB to 64 KiB requests) */
	ULONG BounceSmallCount;
	ULONG BounceLargeBytes;  /* size of a large slot = MaxTransfer */
	ULONG BounceLargeCount;

	/* WSK staging: per core connection slot, one receive buffer and one send ring, preallocated with their MDLs. */
	ULONG ConnSlots;         /* = Core.max_conns */
	ULONG StageRxBytes;
	ULONG StageTxBytes;

	ULONG IoContexts;        /* the I/O context pool: MaxNumberOfIO (storport) + Core.max_reqs (requests that outlive an SRB) */
	ULONG MaxNumberOfIO;     /* PORT_CONFIGURATION_INFORMATION.MaxNumberOfIO */
	ULONG MaxIOsPerLun;      /* ... .MaxIOsPerLun / InitialLunQueueDepth */

	SIZE_T NonPagedTotal;    /* arena + bulk + bounce + staging + I/O contexts (not counting the SRB extensions storport allocates) */
} WRB_PROFILE;

/* WR_OK, or WR_E_INVAL / WR_E_BUDGET / WR_E_OVERFLOW (an arithmetic overflow or a core refusal: the reason is the core's status). */
WR_MUST_CHECK wr_status WrbProfileBuild(_In_ const WRB_CONFIG *Cfg, _Out_ WRB_PROFILE *Out);

#endif /* WRB_PROFILE_H */
