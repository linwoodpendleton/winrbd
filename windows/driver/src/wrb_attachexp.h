/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_attachexp.h - LAB BUILDS ONLY (msbuild /p:WrbBootExp=true): the attach-ordering experiments of Phase 4 part B (docs/design/windows-driver.md 28.5).
 *
 * The question: the boot disk is the network, HwFindAdapter runs in the PnP start of the adapter, and the NIC's start is queued behind it (28.4): a wait in
 * HwFindAdapter can never see the network. Where else can the wait be? The value ExpAttachMode of the service's Parameters key selects:
 *
 *   0  the normal driver: HwFindAdapter waits AttachWaitMs for the image to open
 *   1  HwFindAdapter does not wait; the wait runs in a boot-driver reinitialization routine (IoRegisterBootDriverReinitialization), which the
 *      documentation says runs after all boot devices have been enumerated and started (so after the NIC's start), at PASSIVE_LEVEL in a system thread
 *
 *  2  HwFindAdapter does not wait and no routine is registered; the SRBs of the LUN scan (INQUIRY ...) that arrive while the image is not open yet are HELD
 *     (not answered "no device"), a 50 ms timer asks again, and they are answered as soon as the image is open (or after ExpLunWaitMs): the adapter's start returns
 *     at once (the NIC starts), the scan of its LUN is what takes the network's time
 *
 * ExpLunWaitMs (default 30000) is how long that routine then waits for the first INQUIRY that finds the LUN, ExpSettleMs (default 3000) how long it holds on
 * afterwards (the partition table and the volumes have to be read through the adapter before the boot device can be called started).
 */
#ifndef WRB_ATTACHEXP_H
#define WRB_ATTACHEXP_H

#include "wrb_common.h"
#include "wrb_engine.h"

/* DriverEntry, after StorPortInitialize succeeded: reads the experiment values and, in mode 1, registers the reinitialization routine. */
_IRQL_requires_(PASSIVE_LEVEL) VOID WrbAttachExpInit(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);
/* 0 or 1, as above. */
ULONG WrbAttachExpMode(VOID);
/* Mode 2: how long a held SRB waits for the image (ExpLunWaitMs). */
ULONG WrbAttachExpLunWaitMs(VOID);
/* HwFindAdapter: the engine the routine will wait for. */
VOID WrbAttachExpSetEngine(_In_ WRB_ENGINE *Eng);
/* HwStartIo, every EXECUTE_SCSI SRB after it was answered: counts the INQUIRYs that found the LUN and logs the first reads. <= DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL) VOID WrbAttachExpNoteSrb(_In_ PVOID Srb, _In_opt_ const WRB_ENGINE *Eng);

#endif /* WRB_ATTACHEXP_H */
