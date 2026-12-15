/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_handoff_find.c - WrbHandoffLoad(): the rBFT table from the firmware's ACPI tables into a WRB_CONFIG (design 28.2).
 *
 * Kernel APIs of this file (IRQL from the Microsoft pages; learn.microsoft.com/en-us/windows-hardware/drivers/ddi/aux_klib/):
 *   AuxKlibInitialize                          call before any other AuxKlib routine (nf-aux_klib-auxklibinitialize)
 *   AuxKlibEnumerateSystemFirmwareTables       PASSIVE_LEVEL; provider 'ACPI' returns the list of signatures (ULONGs) of the ACPI tables, OEM tables included
 *   AuxKlibGetSystemFirmwareTable              PASSIVE_LEVEL; the table id is the signature as a little-endian ULONG ("rBFT" = 0x54464272)
 *   ExAllocatePool2 / ExFreePoolWithTag        non-paged, PASSIVE_LEVEL here
 * Whether these calls work from the HwFindAdapter of a BOOT-START driver is not documented by Microsoft; part B measured it (results/README.md).
 *
 * The table is firmware memory that a loader wrote: it is copied into a private block, decoded from the copy (the codec says so), and the block
 * is wiped before it is freed because the table may carry the cephx key (handoff=key).
 */
#include "wrb_handoff_find.h"
#include "wrb_log.h"

#include <aux_klib.h> /* after wrb_common.h (ntddk.h): it includes ntimage.h, which needs the NT types */

#define WRB_ACPI_PROVIDER 0x41435049u /* 'ACPI' */
#define WRB_RBFT_TABLE_ID 0x54464272u /* "rBFT" as the little-endian ULONG of its four bytes 'r' 'B' 'F' 'T' */
#define WRB_ACPI_LIST_MAX 4096u       /* the list of table signatures: far above any real machine (a few dozen entries) */

typedef struct WRB_HANDOFF_SCRATCH {
	wr_handoff_info Info;                  /* strings and key point into Table */
	UCHAR Table[WR_HANDOFF_MAX_TABLE];
} WRB_HANDOFF_SCRATCH;

/* Is 'Id' in the list the provider returned? */
static BOOLEAN WrbHandoffListed(const ULONG *List, ULONG Count, ULONG Id)
{
	ULONG i;

	for (i = 0; i < Count; i++) {
		if (List[i] == Id) {
			return TRUE;
		}
	}
	return FALSE;
}

_Use_decl_annotations_ NTSTATUS WrbHandoffLoad(WRB_CONFIG *Cfg, int *CoreStatus, const char **Why)
{
	WRB_HANDOFF_SCRATCH *S = NULL;
	PULONG List = NULL;
	ULONG Need = 0;
	ULONG Got = 0;
	ULONG Count;
	ULONG Flags, Mons, Fam, InTable;
	NTSTATUS Status;
	wr_status St;

	*Why = NULL;
	*CoreStatus = 0;
	WrbConfigDefaults(Cfg);
	if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
		*Why = "the handoff table can only be read at PASSIVE_LEVEL";
		return STATUS_INVALID_DEVICE_STATE;
	}

	Status = AuxKlibInitialize();
	if (!NT_SUCCESS(Status)) {
		WRB_LOG_ERROR("handoff: AuxKlibInitialize failed 0x%08x\n", (ULONG)Status);
		*Why = "AuxKlibInitialize failed";
		return Status;
	}

	/* 1. Which ACPI tables does Windows know? The size call first (STATUS_BUFFER_TOO_SMALL gives the size). */
	Status = AuxKlibEnumerateSystemFirmwareTables(WRB_ACPI_PROVIDER, NULL, 0, &Need);
	if (Status != STATUS_BUFFER_TOO_SMALL || Need == 0 || Need > WRB_ACPI_LIST_MAX || (Need % sizeof(ULONG)) != 0) {
		WRB_LOG_WARN("handoff: ACPI table list: status 0x%08x, %lu bytes\n", (ULONG)Status, Need);
		*Why = "the firmware has no ACPI table list for the driver";
		return NT_SUCCESS(Status) ? STATUS_NOT_FOUND : Status;
	}
	List = (PULONG)ExAllocatePool2(POOL_FLAG_NON_PAGED, Need, WRB_TAG_MISC);
	if (List == NULL) {
		*Why = "out of memory reading the ACPI table list";
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	Status = AuxKlibEnumerateSystemFirmwareTables(WRB_ACPI_PROVIDER, List, Need, &Got);
	if (!NT_SUCCESS(Status) || Got > Need || (Got % sizeof(ULONG)) != 0) {
		WRB_LOG_WARN("handoff: ACPI table list read: status 0x%08x\n", (ULONG)Status);
		ExFreePoolWithTag(List, WRB_TAG_MISC);
		*Why = "the ACPI table list could not be read";
		return NT_SUCCESS(Status) ? STATUS_UNSUCCESSFUL : Status;
	}
	Count = Got / (ULONG)sizeof(ULONG);
	if (!WrbHandoffListed(List, Count, WRB_RBFT_TABLE_ID)) {
		WRB_LOG_INFO("handoff: %lu ACPI tables, none is rBFT\n", Count);
		ExFreePoolWithTag(List, WRB_TAG_MISC);
		*Why = "no rBFT table in the firmware's ACPI tables";
		return STATUS_NOT_FOUND;
	}
	ExFreePoolWithTag(List, WRB_TAG_MISC);

	/* 2. The table: its size first, bounded by the design maximum, then a private copy. */
	Need = 0;
	Status = AuxKlibGetSystemFirmwareTable(WRB_ACPI_PROVIDER, WRB_RBFT_TABLE_ID, NULL, 0, &Need);
	if (Status != STATUS_BUFFER_TOO_SMALL || Need < WR_HANDOFF_ACPI_HDR_LEN + WR_HANDOFF_FIXED_LEN || Need > WR_HANDOFF_MAX_TABLE) {
		WRB_LOG_ERROR("handoff: rBFT size call: status 0x%08x, %lu bytes\n", (ULONG)Status, Need);
		*Why = "the rBFT table has an impossible size";
		return (NT_SUCCESS(Status) || Status == STATUS_BUFFER_TOO_SMALL) ? STATUS_INVALID_PARAMETER : Status;
	}
	S = (WRB_HANDOFF_SCRATCH *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*S), WRB_TAG_MISC);
	if (S == NULL) {
		*Why = "out of memory reading the rBFT table";
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	Got = 0;
	Status = AuxKlibGetSystemFirmwareTable(WRB_ACPI_PROVIDER, WRB_RBFT_TABLE_ID, S->Table, Need, &Got);
	if (!NT_SUCCESS(Status) || Got != Need) {
		WRB_LOG_ERROR("handoff: rBFT read: status 0x%08x, %lu of %lu bytes\n", (ULONG)Status, Got, Need);
		*Why = "the rBFT table could not be read";
		Status = NT_SUCCESS(Status) ? STATUS_UNSUCCESSFUL : Status;
		goto done;
	}

	/* 3. Decode the copy (every structural rule of the table spec), then the config. A refused table says which rule, as a number. */
	St = wr_handoff_decode_table(S->Table, Need, &S->Info);
	if (St != WR_OK) {
		WRB_LOG_ERROR("handoff: rBFT refused, core status %d\n", (int)St);
		*CoreStatus = (int)St;
		*Why = "the rBFT table was refused by the decoder";
		Status = STATUS_INVALID_PARAMETER;
		goto done;
	}
	St = WrbConfigFromHandoff(&S->Info, Cfg);
	if (St != WR_OK) {
		WRB_LOG_ERROR("handoff: rBFT not usable, core status %d\n", (int)St);
		*CoreStatus = (int)St;
		*Why = "the rBFT table describes a disk this driver cannot open";
		Status = STATUS_INVALID_PARAMETER;
		goto done;
	}
	/* Only counts and flags, never a name, an address or a key. */
	Flags = (ULONG)S->Info.flags;
	Mons = (ULONG)S->Info.mon_count;
	Fam = (ULONG)S->Info.nic_family;
	InTable = (Flags & WR_HANDOFF_F_KEY) != 0 ? 1ul : 0ul;
	WRB_LOG_INFO("handoff: rBFT read, %lu bytes, flags 0x%02x, %lu monitors, secret in table %lu, nic family %lu\n", Need, Flags, Mons, InTable, Fam);
	Status = STATUS_SUCCESS;

done:
	RtlSecureZeroMemory(S, sizeof(*S)); /* the table copy and everything decoded out of it, the key included */
	ExFreePoolWithTag(S, WRB_TAG_MISC);
	if (!NT_SUCCESS(Status)) {
		WrbConfigWipe(Cfg);
	}
	return Status;
}
