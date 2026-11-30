/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_scsi.h - SCSI command emulation for the one disk: what Windows asks and what we answer (design section 7).
 *
 * Commands that need no I/O (INQUIRY, the VPD pages, MODE SENSE, READ CAPACITY, REPORT LUNS, TEST UNIT READY, ...) are answered
 * here, from the disk information of the engine, in HwStartIo at DISPATCH_LEVEL. Commands that need the cluster (READ, WRITE,
 * SYNCHRONIZE CACHE, UNMAP, WRITE SAME) are turned into a WRB_IO and queued to the engine.
 *
 * Two halves: the decision (what a CDB means, which sense, which byte range) is pure C99 in wrb_scsi_fmt.h / wrb_scsi_cmd.c /
 * wrb_scsi_io.c / wrb_scsi_vpd.c / wrb_sense_map.c and is unit-tested on Linux; wrb_scsi.c is the kernel half that moves bytes
 * between the SRB and the decision and queues the I/O.
 */
#ifndef WRB_SCSI_H
#define WRB_SCSI_H

#include "wrb_common.h"
#include "wrb_engine.h"
#include "wrb_scsi_fmt.h"

/*
 * Execute one SRB_FUNCTION_EXECUTE_SCSI. Returns the SRB status. *Pending is set TRUE when the SRB was queued to the engine (the
 * engine completes it; the caller must not touch the SRB again, and the returned status is SRB_STATUS_PENDING). Never blocks, never
 * allocates; <= DISPATCH_LEVEL. Eng == NULL: no disk was attached, the LUN is absent. A request whose data buffer storport could not map
 * (low memory, design 3.3 P3) is answered SRB_STATUS_BUSY.
 */
_IRQL_requires_max_(DISPATCH_LEVEL) UCHAR WrbScsiExecute(_In_opt_ WRB_ENGINE *Eng, _In_ PVOID Srb, _Out_ PBOOLEAN Pending);

/*
 * The one thing this layer needs from the engine that wrb_engine.h does not declare: the I/O context pool the engine created
 * (WrbIoPoolCreate). It is defined in wrb_engine.c. There is deliberately no fallback definition here: a driver that lost the engine's
 * definition must fail to link, not link and answer every I/O command with SRB_STATUS_BUSY (which Storport retries for ever).
 */
_IRQL_requires_max_(DISPATCH_LEVEL) _Ret_maybenull_ WRB_IO_POOL *WrbEnginePool(_In_ WRB_ENGINE *Eng);

#endif /* WRB_SCSI_H */
