/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_bootexp.h - LAB BUILDS ONLY (msbuild /p:WrbBootExp=true): a local disk behind the adapter, with no network and no core.
 *
 * Phase 4 part A, milestone 2 asks whether Windows accepts this virtual root-enumerated Storport miniport as the adapter of the BOOT
 * disk, apart from the question whether the network is up (docs/design/windows-driver.md 13.3, 27). The experiment needs a disk behind
 * the adapter whose bytes the driver has without a socket:
 *
 *   ExpMode 1   a RAM disk of ExpMiB mebibytes, zero filled (the adapter shows a blank disk: does the loader load the driver and does the
 *               kernel make the device node, with the system disk elsewhere)
 *   ExpMode 2   the PCI memory region of a QEMU `ivshmem-plain` device (vendor 1af4, device 1110, BAR 2) as a disk of ExpMiB mebibytes: the
 *               host maps the very file the guest's firmware reads as its boot disk, so the disk the loader booted from is also the disk
 *               this adapter serves, and the system volume is behind the adapter
 *
 * The values are DWORDs of the service's Parameters key (ExpMode, ExpMiB, ExpBlock). Without ExpMode the driver is the normal one. Never
 * part of a release, never signed except in the throwaway guest.
 */
#ifndef WRB_BOOTEXP_H
#define WRB_BOOTEXP_H

#include "wrb_common.h"

typedef struct WRB_BOOTEXP WRB_BOOTEXP;

/* PASSIVE_LEVEL. STATUS_NOT_FOUND: ExpMode is not set (the caller goes on as the normal driver). On success *Exp is the disk and *MaxTransfer its limit. */
_IRQL_requires_(PASSIVE_LEVEL) NTSTATUS WrbBootExpAttach(_In_ PCUNICODE_STRING ServiceKey, _Outptr_ WRB_BOOTEXP **Exp, _Out_ PULONG MaxTransfer);
/* One EXECUTE_SCSI SRB, answered at once (the disk is memory). <= DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL) UCHAR WrbBootExpExecute(_In_ WRB_BOOTEXP *Exp, _In_ PVOID Srb);
_IRQL_requires_(PASSIVE_LEVEL) VOID WrbBootExpDetach(_In_ WRB_BOOTEXP *Exp);

#endif /* WRB_BOOTEXP_H */
