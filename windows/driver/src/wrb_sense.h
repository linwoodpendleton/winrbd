/* SPDX-License-Identifier: LGPL-2.1-only */
/*
 * Copyright (c) 2019 SUSE LLC
 *
 * Licensed under LGPL-2.1 (see LICENSE)
 *
 * winrbd: derived from SetSrbStatus() of WNBD 0.7.0 (third_party/wnbd/driver/util.c). Changes: it takes plain arguments instead of
 * WNBD's WNBD_STATUS, and the INFORMATION field is written as the four big-endian bytes the fixed sense format has (WNBD stores
 * eight bytes through a UINT64 pointer into the four-byte Information array, which overwrites AdditionalSenseLength and the first
 * bytes of CommandSpecificInformation). WrbIoResultFromStatus (wrb_sense_map.c) is new and not part of the derived code.
 */
#ifndef WRB_SENSE_H
#define WRB_SENSE_H

#include "wrb_common.h"
#include "wrb_io.h"
#include "wrb_scsi_fmt.h"

/* Complete-status plumbing for a failed SCSI command: SCSI status CHECK CONDITION with fixed-format sense data (current errors)
 * when the SRB has a sense buffer and autosense is not disabled, SRB status ERROR (+ AUTOSENSE_VALID when the sense was
 * written). Information: when InfoValid, the 32-bit INFORMATION field of the sense data (the LBA of a medium error). */
_IRQL_requires_max_(DISPATCH_LEVEL) VOID WrbSetSense(_Inout_ PVOID Srb, _In_ UCHAR ScsiStatus, _In_ UCHAR SenseKey, _In_ UCHAR Asc, _In_ UCHAR Ascq,
		 _In_ BOOLEAN InfoValid, _In_ ULONG Information);

/*
 * The outcome of a request that came back from the core, as the WRB_IO_RESULT the pool's Fill writes into the SRB (wrb_io.h): the table of
 * design section 10 (WrbMapStatus). A CHECK CONDITION carries its sense triple (and the first LBA as INFORMATION for a range or medium
 * error), WR_E_CANCELLED is SRB_STATUS_ABORTED, the two timeout statuses SRB_STATUS_TIMEOUT, WR_OK success. Pure arithmetic: any IRQL.
 * IsWrite: the request was a write, flush, discard or write-zeroes (a medium error says "write error" then). Lba: its first LBA.
 * The engine calls this for every request the core returns, then WrbIoComplete.
 */
VOID WrbIoResultFromStatus(_In_ wr_status St, _In_ BOOLEAN IsWrite, _In_ ULONGLONG Lba, _Out_ WRB_IO_RESULT *Out);

#endif /* WRB_SENSE_H */
