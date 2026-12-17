/* SPDX-License-Identifier: LGPL-2.1-only */
/*
 * Copyright (c) 2019 SUSE LLC
 *
 * Licensed under LGPL-2.1 (see LICENSE)
 *
 * winrbd: derived from scsi_driver_extensions.h of WNBD 0.7.0 (third_party/wnbd/driver). The device list, the creation lock and the
 * user-space device interface are gone: one adapter has at most one disk, at the fixed address bus 0, target 0, LUN 0.
 */
#ifndef WRB_ADAPTER_H
#define WRB_ADAPTER_H

#include "wrb_common.h"
#include "wrb_engine.h"

struct WRB_BOOTEXP; /* lab builds only (wrb_bootexp.h) */

/* The adapter's per-HBA storage (DeviceExtension). One per root-enumerated winrbd device; there is normally exactly one. */
typedef struct WRB_EXTENSION {
	WRB_ENGINE *Engine; /* NULL = no configuration, or it failed: the adapter exists and shows no disk */
	NTSTATUS AttachStatus;
	volatile LONG ShutdownSrbs; /* SRB_FUNCTION_SHUTDOWN seen so far: the first is the disk's, the second is the adapter's own (design 31.2) */
	struct WRB_BOOTEXP *Exp; /* lab builds only (WRB_BOOT_EXPERIMENT): a local disk instead of the engine; NULL in every other build */
#ifdef WRB_BOOT_EXPERIMENT
	/* attach mode 2 (wrb_attachexp.h): the SRBs of the LUN scan that arrive before the image is open are held here and answered when it is */
	KSPIN_LOCK HeldLock;
	PVOID Held[8];
	ULONG HeldCount;
	ULONG HeldMs;
	BOOLEAN HeldTimerArmed;
#endif
} WRB_EXTENSION, *PWRB_EXTENSION;

/* The single disk's address. */
#define WRB_BUS 0
#define WRB_TARGET 0
#define WRB_LUN 0

/* A virtual miniport's HwFindAdapter has the seven-parameter form (LowerDevice after BusInformation): storport.h VIRTUAL_HW_FIND_ADAPTER. */
VIRTUAL_HW_FIND_ADAPTER WrbHwFindAdapter;
HW_INITIALIZE WrbHwInitialize;
/* HW_STARTIO takes a PSCSI_REQUEST_BLOCK; an SRB may be a STORAGE_REQUEST_BLOCK too, so the parameter is a PVOID (cast in DriverEntry). */
BOOLEAN WrbHwStartIo(_In_ PVOID DeviceExtension, _In_ PVOID Srb);
HW_RESET_BUS WrbHwResetBus;
HW_ADAPTER_CONTROL WrbHwAdapterControl;
HW_FREE_ADAPTER_RESOURCES WrbHwFreeAdapterResources;

#endif /* WRB_ADAPTER_H */
