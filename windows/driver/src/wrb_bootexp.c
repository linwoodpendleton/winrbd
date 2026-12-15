/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_bootexp.c - LAB BUILDS ONLY: the local disk of the boot-adapter experiment (wrb_bootexp.h). Compiled only with msbuild /p:WrbBootExp=true.
 *
 * What it uses, and where each is documented: RtlQueryRegistryValues (PASSIVE_LEVEL), ExAllocatePool2 / ExFreePoolWithTag, HalGetBusDataByOffset /
 * HalSetBusDataByOffset (PCI configuration space by bus and slot: the legacy interface, deprecated but exported; the adapter is root enumerated and
 * so gets no resource list from PnP), MmMapIoSpaceEx / MmUnmapIoSpace (<= DISPATCH_LEVEL), RtlCopyMemory. None of it is needed by the normal driver.
 * The SCSI side is the pure decoder of the normal driver (WrbScsiDecode); only the I/O is different: a memory copy, done in HwStartIo.
 */
#include "wrb_bootexp.h"
#include "wrb_log.h"
#include "wrb_scsi_fmt.h"
#include "wrb_sense.h"
#include "wrb_srb_helper.h"

#define WRB_EXP_TAG 'XbrW'
#define WRB_EXP_MAX_TRANSFER (1024u * 1024u)
#define WRB_EXP_RAM_MAX_MIB 1024u

struct WRB_BOOTEXP {
	PUCHAR Base;      /* the RAM block, or the whole mapped region */
	ULONGLONG Bytes;  /* the disk's size */
	BOOLEAN Ram;
	BOOLEAN Whole;    /* the region is mapped as a whole (Base); else it is mapped window by window per request */
	PHYSICAL_ADDRESS Phys;
	WRB_SCSI_DISK Disk;
};

static const WCHAR WrbExpParams[] = { L'\\', L'P', L'a', L'r', L'a', L'm', L'e', L't', L'e', L'r', L's', L'\0' };

static ULONG WrbExpDword(PCWSTR Path, PCWSTR Name, ULONG Default)
{
	RTL_QUERY_REGISTRY_TABLE T[2];
	ULONG V = 0xFFFFFFFFu;
	NTSTATUS S;

	RtlZeroMemory(T, sizeof(T));
	T[0].Flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_TYPECHECK | RTL_QUERY_REGISTRY_NOEXPAND;
	T[0].Name = (PWSTR)Name;
	T[0].EntryContext = &V;
	T[0].DefaultType = (ULONG)(REG_DWORD << RTL_QUERY_REGISTRY_TYPECHECK_SHIFT) | REG_NONE;
	S = RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, Path, T, NULL, NULL);
	return (NT_SUCCESS(S) && V != 0xFFFFFFFFu) ? V : Default;
}

/* HalGetBusDataByOffset / HalSetBusDataByOffset: deprecated, still exported; the only way to read the configuration space of a device that nobody gave
 * this root-enumerated adapter resources for. */
#pragma warning(push)
#pragma warning(disable : 4996)
/* The PCI function of the ivshmem device: bus 0 to 7, device 0 to 31, function 0 to 7. TRUE with the BAR 2 address and its slot number. */
static BOOLEAN WrbExpFindIvshmem(PHYSICAL_ADDRESS *Bar2)
{
	ULONG Bus, Dev, Fn;
	PCI_SLOT_NUMBER Slot;
	ULONG Id, Lo, Hi;

	Slot.u.AsULONG = 0;
	for (Bus = 0; Bus < 8; Bus++) {
		for (Dev = 0; Dev < 32; Dev++) {
			for (Fn = 0; Fn < 8; Fn++) {
				Slot.u.bits.DeviceNumber = Dev;
				Slot.u.bits.FunctionNumber = Fn;
				if (HalGetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, &Id, 0, sizeof(Id)) != sizeof(Id) || Id == 0xFFFFFFFFu) {
					if (Fn == 0) {
						break; /* no function 0: no device */
					}
					continue;
				}
				if (Id == 0x11101AF4u) { /* device 1110 vendor 1af4: ivshmem-plain */
					USHORT Cmd = 0;
					ULONG Bars[6] = { 0 };

					/* the whole picture for the log: command register and the six BARs as the firmware and PnP left them */
					(VOID)HalGetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, &Cmd, 4, sizeof(Cmd));
					(VOID)HalGetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, Bars, 0x10, sizeof(Bars));
					WRB_LOG_INFO("bootexp: ivshmem bus %lu dev %lu fn %lu: command 0x%04x, BAR0 0x%08x BAR1 0x%08x BAR2 0x%08x BAR3 0x%08x\n", Bus, Dev, Fn,
						     (ULONG)Cmd, Bars[0], Bars[1], Bars[2], Bars[3]);
					Cmd = 0;

					if (HalGetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, &Lo, 0x18, sizeof(Lo)) != sizeof(Lo) ||
					    HalGetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, &Hi, 0x1C, sizeof(Hi)) != sizeof(Hi)) {
						return FALSE;
					}
					/* a 64-bit memory BAR: the address is the high dword and the low dword without its four type bits (the first run's check looked at
					 * the low dword alone and refused 0x20_0000_0000 = 128 GiB, whose low dword is 0x0000000c) */
					Bar2->QuadPart = (LONGLONG)(((ULONGLONG)(Lo & ~0xFu)) | (((ULONGLONG)Hi) << 32));
					if ((Lo & 1u) != 0 || Lo == 0xFFFFFFFFu || Bar2->QuadPart == 0) {
						WRB_LOG_ERROR("bootexp: ivshmem BAR 2 is not a memory address (low 0x%08x high 0x%08x)\n", Lo, Hi);
						return FALSE;
					}
					/* memory decoding on (command register bit 1): firmware set it; PnP may not have configured this unknown device yet */
					(VOID)HalGetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, &Cmd, 4, sizeof(Cmd));
					Cmd |= 0x2u;
					(VOID)HalSetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, &Cmd, 4, sizeof(Cmd));
					WRB_LOG_INFO("bootexp: ivshmem at bus %lu device %lu function %lu, BAR 2 high 0x%08x low 0x%08x\n", Bus, Dev, Fn, Hi, Lo);
					return TRUE;
				}
				if (Fn == 0) {
					UCHAR HeaderType = 0;

					(VOID)HalGetBusDataByOffset(PCIConfiguration, Bus, Slot.u.AsULONG, &HeaderType, 0x0E, 1);
					if ((HeaderType & 0x80u) == 0) {
						break; /* a single-function device */
					}
				}
			}
		}
	}
	return FALSE;
}

#pragma warning(pop)

_Use_decl_annotations_ NTSTATUS WrbBootExpAttach(PCUNICODE_STRING ServiceKey, WRB_BOOTEXP **Exp, PULONG MaxTransfer)
{
	WCHAR Path[260];
	WRB_BOOTEXP *E;
	ULONG Mode, Mib, Block;
	SIZE_T Len;

	*Exp = NULL;
	Len = ServiceKey->Length / sizeof(WCHAR);
	if (Len + RTL_NUMBER_OF(WrbExpParams) > RTL_NUMBER_OF(Path)) {
		return STATUS_NOT_FOUND;
	}
	RtlCopyMemory(Path, ServiceKey->Buffer, Len * sizeof(WCHAR));
	RtlCopyMemory(Path + Len, WrbExpParams, sizeof(WrbExpParams));
	Mode = WrbExpDword(Path, L"ExpMode", 0);
	if (Mode != 1 && Mode != 2) {
		return STATUS_NOT_FOUND;
	}
	Mib = WrbExpDword(Path, L"ExpMiB", 64);
	Block = WrbExpDword(Path, L"ExpBlock", 512);
	if (Mib == 0 || (Block != 512 && Block != 4096) || (Mode == 1 && Mib > WRB_EXP_RAM_MAX_MIB)) {
		WRB_LOG_ERROR("bootexp: bad ExpMiB or ExpBlock\n");
		return STATUS_INVALID_PARAMETER;
	}
	E = (WRB_BOOTEXP *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*E), WRB_EXP_TAG);
	if (E == NULL) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	E->Bytes = (ULONGLONG)Mib * 1024ull * 1024ull;
	if (Mode == 1) {
		E->Ram = TRUE;
		E->Whole = TRUE;
		E->Base = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)E->Bytes, WRB_EXP_TAG);
		if (E->Base == NULL) {
			ExFreePoolWithTag(E, WRB_EXP_TAG);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
	} else {
		if (!WrbExpFindIvshmem(&E->Phys)) {
			WRB_LOG_ERROR("bootexp: no ivshmem device found\n");
			ExFreePoolWithTag(E, WRB_EXP_TAG);
			return STATUS_NO_SUCH_DEVICE;
		}
		E->Base = (PUCHAR)MmMapIoSpaceEx(E->Phys, (SIZE_T)E->Bytes, PAGE_READWRITE);
		if (E->Base != NULL) {
			E->Whole = TRUE;
			WRB_LOG_INFO("bootexp: the whole region is mapped (%lu MiB)\n", Mib);
		} else {
			WRB_LOG_INFO("bootexp: the region cannot be mapped as a whole: windows per request\n");
		}
	}
	E->Disk.block_count = E->Bytes / Block;
	E->Disk.block_size = Block;
	E->Disk.object_size = 0;
	E->Disk.max_transfer = WRB_EXP_MAX_TRANSFER;
	(VOID)RtlStringCbCopyA(E->Disk.image_id, sizeof(E->Disk.image_id), Mode == 1 ? "p4-bootexp-ram" : "p4-bootexp-ivshmem");
	*MaxTransfer = WRB_EXP_MAX_TRANSFER;
	*Exp = E;
	WRB_LOG_INFO("bootexp: attached, mode %lu, %lu MiB, block %lu\n", Mode, Mib, Block);
	return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID WrbBootExpDetach(WRB_BOOTEXP *E)
{
	if (E->Ram) {
		ExFreePoolWithTag(E->Base, WRB_EXP_TAG);
	} else if (E->Whole && E->Base != NULL) {
		MmUnmapIoSpace(E->Base, (SIZE_T)E->Bytes);
	}
	ExFreePoolWithTag(E, WRB_EXP_TAG);
}

/* One memory transfer; FALSE when a window could not be mapped (the caller says BUSY: Storport retries). */
static BOOLEAN WrbExpCopy(WRB_BOOTEXP *E, ULONGLONG Off, PUCHAR Data, SIZE_T Len, BOOLEAN Write, BOOLEAN Zero)
{
	PUCHAR P;
	PHYSICAL_ADDRESS A;

	if (E->Whole) {
		P = E->Base + Off;
	} else {
		A.QuadPart = E->Phys.QuadPart + (LONGLONG)Off;
		P = (PUCHAR)MmMapIoSpaceEx(A, Len, PAGE_READWRITE);
		if (P == NULL) {
			return FALSE;
		}
	}
	if (Zero) {
		RtlZeroMemory(P, Len);
	} else if (Write) {
		RtlCopyMemory(P, Data, Len);
	} else {
		RtlCopyMemory(Data, P, Len);
	}
	if (!E->Whole) {
		MmUnmapIoSpace(P, Len);
	}
	return TRUE;
}

_Use_decl_annotations_ UCHAR WrbBootExpExecute(WRB_BOOTEXP *E, PVOID Srb)
{
	WRB_SCSI_IN In;
	WRB_SCSI_OUT Out;
	UCHAR Resp[WRB_SCSI_RESP_MAX];
	PUCHAR Cdb = (PUCHAR)SrbGetCdb(Srb);
	PUCHAR Data = (PUCHAR)SrbGetDataBuffer(Srb);
	ULONG DataLen = SrbGetDataTransferLength(Srb);
	ULONG Flags = SrbGetSrbFlags(Srb);
	ULONG N;

	if (Cdb == NULL) {
		return SRB_STATUS_INVALID_REQUEST;
	}
	if (Data == NULL && DataLen != 0) {
		SrbSetDataTransferLength(Srb, 0);
		return SRB_STATUS_BUSY;
	}
	In.lu_state = WRB_LU_READY;
	In.disk = &E->Disk;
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
		N = Out.resp_len < DataLen ? Out.resp_len : DataLen;
		if (N != 0) {
			RtlCopyMemory(Data, Resp, N);
		}
		SrbSetDataTransferLength(Srb, N);
		SrbSetScsiStatus(Srb, SCSISTAT_GOOD);
		return N < Out.resp_len ? SRB_STATUS_DATA_OVERRUN : SRB_STATUS_SUCCESS;
	case WRB_SCD_CHECK:
		SrbSetDataTransferLength(Srb, 0);
		WrbSetSense(Srb, SCSISTAT_CHECK_CONDITION, Out.key, Out.asc, Out.ascq, Out.info_valid ? TRUE : FALSE, Out.info);
		return SrbGetSrbStatus(Srb);
	case WRB_SCD_SRB:
		SrbSetDataTransferLength(Srb, 0);
		return Out.srb_code == WRB_SCS_DATA_OVERRUN ? SRB_STATUS_DATA_OVERRUN : SRB_STATUS_INVALID_REQUEST;
	default: /* an I/O: memory copy */
		break;
	}
	if (Out.offset > E->Bytes || Out.length > E->Bytes - Out.offset) {
		return SRB_STATUS_INVALID_REQUEST;
	}
	switch (Out.io_kind) {
	case WRB_SCIO_READ:
	case WRB_SCIO_WRITE:
		if (Out.length > DataLen) {
			return SRB_STATUS_INVALID_REQUEST;
		}
		if (!WrbExpCopy(E, Out.offset, Data, (SIZE_T)Out.length, Out.io_kind == WRB_SCIO_WRITE, FALSE)) {
			return SRB_STATUS_BUSY;
		}
		SrbSetDataTransferLength(Srb, (ULONG)Out.length);
		break;
	case WRB_SCIO_DISCARD:
	case WRB_SCIO_WRITE_ZEROES:
		if (Out.length != 0 && !WrbExpCopy(E, Out.offset, NULL, (SIZE_T)Out.length, TRUE, TRUE)) {
			return SRB_STATUS_BUSY;
		}
		break;
	case WRB_SCIO_FLUSH:
	default:
		break;
	}
	SrbSetScsiStatus(Srb, SCSISTAT_GOOD);
	return SRB_STATUS_SUCCESS;
}
