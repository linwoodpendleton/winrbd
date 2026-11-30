/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_scsi.c - the kernel half of the SCSI emulation (see wrb_scsi.h): one SRB in, one decision from the pure decoder, the decision
 * applied to the SRB or queued to the engine.
 *
 * IRQL <= DISPATCH_LEVEL, nothing here blocks, allocates or waits (docs/design/windows-driver.md 3.3, 7). Stack: the disk information
 * (about 400 bytes), the pure disk view, the 256-byte answer buffer and the decision, about 1 KiB in all.
 *
 * Kernel APIs used (boot-start availability: all are part of ntoskrnl / storport and are used by boot miniports; none touches the
 * registry, a file or a user-mode service; the IRQL column is the documented maximum):
 *   SrbGetCdb, SrbGetCdbLength, SrbGetDataBuffer, SrbGetDataTransferLength, SrbSetDataTransferLength, SrbGetSrbFlags, SrbSetScsiStatus,
 *   SrbGetSrbStatus, SrbGetMiniportContext (srbhelper.h inlines over the SRB; no call)        <= DISPATCH_LEVEL
 *   RtlCopyMemory, RtlZeroMemory (inline / intrinsics)                                         any
 *   WrbSetSense (wrb_sense.c), WrbIoAcquire / Arm / Unqueue / PoolMaxTransfer (wrb_io.c), WrbEngine* (wrb_engine.c): this driver's own, <= DISPATCH_LEVEL
 */
#include "wrb_scsi.h"
#include "wrb_io.h"
#include "wrb_sense.h"
#include "wrb_srb_helper.h"

static UCHAR WrbSrbCode(uint32_t Code)
{
	return Code == WRB_SCS_DATA_OVERRUN ? SRB_STATUS_DATA_OVERRUN : SRB_STATUS_INVALID_REQUEST;
}

/* The engine's disk information as the pure view, and the state of the LUN: absent (no image was ever open), not ready (an open disk that
 * has failed, or a state that says open while the information is gone), ready (READY or STALLED: a stalled disk holds its requests). */
static WRB_LU_STATE WrbLuState(const WRB_ENGINE *Eng, WRB_DISK_INFO *Info, WRB_SCSI_DISK *Disk, BOOLEAN *HaveDisk)
{
	WRB_ENGINE_STATE State;

	*HaveDisk = FALSE;
	if (Eng == NULL) {
		return WRB_LU_ABSENT;
	}
	State = WrbEngineState(Eng);
	switch (State) {
	case WRB_ES_READY:
	case WRB_ES_STALLED:
	case WRB_ES_FAILED: /* a failure after an open keeps the information; a failure of the open has none: the LUN never existed */
		if (WrbEngineDiskInfo(Eng, Info)) {
			*HaveDisk = TRUE;
			RtlZeroMemory(Disk, sizeof(*Disk));
			Disk->block_count = Info->BlockCount;
			Disk->block_size = Info->BlockSize;
			Disk->object_size = Info->ObjectSize;
			Disk->max_transfer = Info->MaxTransfer;
			Disk->read_only = Info->ReadOnly ? 1 : 0;
			Disk->unmap_supported = Info->UnmapSupported ? 1 : 0;
			Disk->fsid_known = Info->FsidKnown ? 1 : 0;
			Disk->pool_id = Info->PoolId;
			RtlCopyMemory(Disk->fsid, Info->Fsid, sizeof(Disk->fsid));
			RtlCopyMemory(Disk->image_id, Info->ImageId, sizeof(Disk->image_id) - 1u);
			Disk->image_id[sizeof(Disk->image_id) - 1u] = '\0';
			return State == WRB_ES_FAILED ? WRB_LU_NOT_READY : WRB_LU_READY;
		}
		return State == WRB_ES_FAILED ? WRB_LU_ABSENT : WRB_LU_NOT_READY;
	default: /* NEW, STARTING, STOPPING: no LUN (design 3.2) */
		return WRB_LU_ABSENT;
	}
}

/* Build the context, hand it to the engine. After the engine took it the SRB may complete at any moment on another processor: nothing of
 * it is read again. */
static UCHAR WrbScsiQueue(WRB_ENGINE *Eng, PVOID Srb, const WRB_SCSI_OUT *Out, PUCHAR Data, ULONG DataLen, PBOOLEAN Pending)
{
	WRB_IO_POOL *Pool = WrbEnginePool(Eng);
	WRB_SRB_EXT *Ext = (WRB_SRB_EXT *)SrbGetMiniportContext(Srb);
	WRB_IO *Io;
	WRB_IO_KIND Kind;
	PUCHAR Buf = NULL;
	ULONG BufLen = 0;

	if (Pool == NULL) {
		return SRB_STATUS_BUSY;
	}
	/* The disk information promises transfers up to MaxTransfer; a bounce slot that is smaller (an engine / profile mismatch) would make
	 * WrbIoArm refuse every large request, and BUSY is retried for ever (storport re-queues it until its own 60 s timer fires a reset). Fail
	 * it once instead: INVALID_REQUEST is not retried, so the mismatch shows up at the first large I/O and not as a hang. */
	if ((Out->io_kind == WRB_SCIO_READ || Out->io_kind == WRB_SCIO_WRITE) && Out->length > (ULONGLONG)WrbIoPoolMaxTransfer(Pool)) {
		SrbSetDataTransferLength(Srb, 0);
		return SRB_STATUS_INVALID_REQUEST;
	}
	if (Ext == NULL) { /* SrbExtensionSize is set in DriverEntry: a miss is a storport bug, not a retry */
		return SRB_STATUS_ERROR;
	}
	switch (Out->io_kind) {
	case WRB_SCIO_READ:
		Kind = WRB_IOK_READ;
		Buf = Data;
		BufLen = DataLen;
		break;
	case WRB_SCIO_WRITE:
		Kind = WRB_IOK_WRITE;
		Buf = Data;
		BufLen = DataLen;
		break;
	case WRB_SCIO_FLUSH:
		Kind = WRB_IOK_FLUSH;
		break;
	case WRB_SCIO_DISCARD:
		Kind = WRB_IOK_UNMAP;
		break;
	case WRB_SCIO_WRITE_ZEROES:
		Kind = WRB_IOK_WRITE_SAME;
		break;
	default:
		return SRB_STATUS_INVALID_REQUEST;
	}

	Io = WrbIoAcquire(Pool);
	if (Io == NULL) {
		return SRB_STATUS_BUSY; /* the pool is empty: storport retries (design 3.3) */
	}
	if (!WrbIoArm(Io, Srb, Buf, BufLen, Kind, Out->offset, Out->length, Ext)) {
		return SRB_STATUS_BUSY; /* the context went back to the pool; the usual cause is the unmapped buffer of P3 */
	}
	if (!WrbEngineQueueIo(Eng, Io)) {
		/* The engine is stopping: the SRB is ours to fail, unless a reset completed it in the meantime. */
		if (WrbIoUnqueue(Io)) {
			return SRB_STATUS_NO_DEVICE;
		}
	}
	*Pending = TRUE;
	return SRB_STATUS_PENDING;
}

_Use_decl_annotations_ UCHAR WrbScsiExecute(WRB_ENGINE *Eng, PVOID Srb, PBOOLEAN Pending)
{
	WRB_DISK_INFO Info;
	WRB_SCSI_DISK Disk;
	WRB_SCSI_IN In;
	WRB_SCSI_OUT Out;
	UCHAR Resp[WRB_SCSI_RESP_MAX];
	BOOLEAN HaveDisk;
	PUCHAR Cdb = (PUCHAR)SrbGetCdb(Srb);
	PUCHAR Data = (PUCHAR)SrbGetDataBuffer(Srb);
	ULONG DataLen = SrbGetDataTransferLength(Srb);
	ULONG Flags = SrbGetSrbFlags(Srb);
	ULONG N;

	*Pending = FALSE;

	if (Cdb == NULL) {
		return SRB_STATUS_INVALID_REQUEST;
	}
	/* Storport could not map the data buffer (low memory, design 3.3 P3): retry. Part A is a data disk; Phase 4 must not do this. */
	if (Data == NULL && DataLen != 0) {
		SrbSetDataTransferLength(Srb, 0);
		return SRB_STATUS_BUSY;
	}

	In.lu_state = (uint32_t)WrbLuState(Eng, &Info, &Disk, &HaveDisk);
	In.disk = HaveDisk ? &Disk : NULL;
	In.cdb = Cdb;
	In.cdb_len = SrbGetCdbLength(Srb);
	In.data = Data;
	In.data_len = DataLen;
	In.dir = ((Flags & SRB_FLAGS_DATA_IN) ? WRB_DIR_IN : 0u) | ((Flags & SRB_FLAGS_DATA_OUT) ? WRB_DIR_OUT : 0u);

	WrbScsiDecode(&In, &Out, Resp);

	switch (Out.disposition) {
	case WRB_SCD_GOOD:
		SrbSetScsiStatus(Srb, SCSISTAT_GOOD);
		return SRB_STATUS_SUCCESS;

	case WRB_SCD_DATA:
		N = Out.resp_len < DataLen ? Out.resp_len : DataLen; /* never more than the SRB owns; Data is non-NULL whenever DataLen is not 0 */
		if (N != 0) {
			RtlCopyMemory(Data, Resp, N);
		}
		SrbSetDataTransferLength(Srb, N);
		SrbSetScsiStatus(Srb, SCSISTAT_GOOD);
		return N < Out.resp_len ? SRB_STATUS_DATA_OVERRUN : SRB_STATUS_SUCCESS; /* a short buffer: overrun, with the length set */

	case WRB_SCD_CHECK:
		SrbSetDataTransferLength(Srb, 0);
		WrbSetSense(Srb, SCSISTAT_CHECK_CONDITION, Out.key, Out.asc, Out.ascq, Out.info_valid ? TRUE : FALSE, Out.info);
		return SrbGetSrbStatus(Srb);

	case WRB_SCD_SRB:
		SrbSetDataTransferLength(Srb, 0);
		return WrbSrbCode(Out.srb_code);

	default: /* WRB_SCD_IO */
#if DBG
		/* Checked builds: the decoder's range against WNBD's own helper, over the real CDB union. */
		if (Out.io_kind == WRB_SCIO_READ || Out.io_kind == WRB_SCIO_WRITE) {
			UINT64 Off = 0;
			UINT32 Len = 0;
			UINT32 Fua = 0;

			SrbCdbGetRange((PCDB)Cdb, &Off, &Len, &Fua);
			NT_ASSERT(Off == Out.lba && (UINT64)Len * Disk.block_size == Out.length);
		}
#endif
		return WrbScsiQueue(Eng, Srb, &Out, Data, DataLen, Pending);
	}
}
