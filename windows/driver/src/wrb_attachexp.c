/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_attachexp.c - LAB BUILDS ONLY: the attach-ordering experiments of Phase 4 part B (wrb_attachexp.h, design 28.5).
 *
 * Kernel APIs, and where each is documented (learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
 *   IoRegisterBootDriverReinitialization (ntddk/nf-ntddk-ioregisterbootdriverreinitialization): from DriverEntry, once; the routine is called "after all
 *     devices have been enumerated and started", PASSIVE_LEVEL, in a system thread
 *   RtlQueryRegistryValues (PASSIVE_LEVEL), KeDelayExecutionThread (PASSIVE_LEVEL), KeQueryInterruptTime (any), InterlockedIncrement (any)
 *   SrbGetCdb (srbhelper.h inline)
 */
#include "wrb_attachexp.h"
#include "wrb_log.h"
#include "wrb_srb_helper.h"

static volatile LONG WrbAxMode;
static ULONG WrbAxLunWaitMs = 30000;
static ULONG WrbAxSettleMs = 3000;
static WRB_ENGINE *volatile WrbAxEngine;
static volatile LONG WrbAxInquiries;
static volatile LONG WrbAxReads;
static volatile LONG64 WrbAxBytes;           /* what the kernel read through the adapter (reads of 512-byte blocks) */
static volatile LONG WrbAxMiBMap[1024];      /* one bit per MiB of the first 32 GiB: which MiB were read */
static volatile LONG WrbAxDistinctMiB;

static ULONG WrbAxDword(PCWSTR Path, PCWSTR Name, ULONG Default)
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

static VOID WrbAxSleep(ULONG Ms)
{
	LARGE_INTEGER D;

	D.QuadPart = -(LONGLONG)Ms * 10000;
	(VOID)KeDelayExecutionThread(KernelMode, FALSE, &D);
}

/* ---- the probe: when does the NIC start? (ExpProbe = 1) ----
 * LAB ONLY (WRB_BOOT_EXPERIMENT), off unless ExpProbe is set. The thread is free-running (at most ExpProbeMs, 60 s by default) and is not tied to the driver's
 * unload: do not unload the driver while it runs. The NIC driver's name below is the lab guest's (Intel e1000e, `e1i68x64`), not a general setting.
 * A system thread, from DriverEntry, that every 50 ms looks at two things and logs every change: the number of device objects of \Driver\<NIC driver> (AddDevice
 * made one) and the number of NET device interfaces (NDIS registers one when a miniport has started: GUID_DEVINTERFACE_NET). Both are documented calls
 * (IoEnumerateDeviceObjectList: ntddk, IoGetDeviceInterfaces: wdm, ObReferenceObjectByName: ntifs). The names of the interfaces are never logged, only counts. */
/* declared in ntifs.h, which cannot be mixed with the headers of the rest of the driver */
NTKERNELAPI NTSTATUS NTAPI ObReferenceObjectByName(_In_ PUNICODE_STRING ObjectName, _In_ ULONG Attributes, _In_opt_ PACCESS_STATE AccessState,
						    _In_opt_ ACCESS_MASK DesiredAccess, _In_ POBJECT_TYPE ObjectType, _In_ KPROCESSOR_MODE AccessMode,
						    _Inout_opt_ PVOID ParseContext, _Out_ PVOID *Object);
extern POBJECT_TYPE *IoDriverObjectType;
NTKERNELAPI NTSTATUS NTAPI IoEnumerateDeviceObjectList(_In_ PDRIVER_OBJECT DriverObject, _Out_writes_bytes_to_opt_(DeviceObjectListSize, *ActualNumberDeviceObjects * sizeof(PDEVICE_OBJECT))
						       PDEVICE_OBJECT *DeviceObjectList, _In_ ULONG DeviceObjectListSize, _Out_ PULONG ActualNumberDeviceObjects);
static const GUID WrbAxGuidNet = { 0xcac88484, 0x7515, 0x4c03, { 0x82, 0xe6, 0x71, 0xa8, 0x7a, 0xba, 0xc3, 0x61 } };
static ULONG WrbAxProbeMs = 60000;
static WCHAR WrbAxNicDriver[64] = L"\\Driver\\e1i68x64";

static ULONG WrbAxCountMultiSz(PWSTR List)
{
	ULONG N = 0;
	PWSTR P = List;

	while (*P != L'\0') {
		N++;
		while (*P != L'\0') {
			P++;
		}
		P++;
	}
	return N;
}

static VOID WrbAxProbeThread(PVOID Ctx)
{
	ULONG T;
	ULONG LastDev = 0xFFFFFFFFu;
	ULONG LastNet = 0xFFFFFFFFu;
	BOOLEAN LastDrv = FALSE;
	LONG LastReads = 0;
	UNICODE_STRING Name;

	UNREFERENCED_PARAMETER(Ctx);
	RtlInitUnicodeString(&Name, WrbAxNicDriver);
	for (T = 0; T < WrbAxProbeMs; T += 50) {
		PDRIVER_OBJECT Drv = NULL;
		PWSTR Syms = NULL;
		ULONG Dev = 0;
		ULONG Net = 0;

		if (NT_SUCCESS(ObReferenceObjectByName(&Name, OBJ_CASE_INSENSITIVE, NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID *)&Drv))) {
			ULONG Need = 0;

			if (!LastDrv) {
				WRB_LOG_INFO("probe: the NIC driver object exists\n");
				LastDrv = TRUE;
			}
			if (IoEnumerateDeviceObjectList(Drv, NULL, 0, &Need) == STATUS_BUFFER_TOO_SMALL) {
				Dev = Need; /* the number of device objects, not bytes */
			}
			ObDereferenceObject(Drv);
		}
		if (NT_SUCCESS(IoGetDeviceInterfaces(&WrbAxGuidNet, NULL, 0, &Syms)) && Syms != NULL) {
			Net = WrbAxCountMultiSz(Syms);
			ExFreePool(Syms);
		}
		if (T % 250 == 0 && WrbAxReads != LastReads) {
			LastReads = WrbAxReads;
			WRB_LOG_INFO("probe: reads %ld, %ld KiB, distinct MiB %ld\n", LastReads, (LONG)(WrbAxBytes / 1024), WrbAxDistinctMiB);
		}
		if (Dev != LastDev || Net != LastNet) {
			WRB_LOG_INFO("probe: NIC driver device objects %lu, NET interfaces %lu\n", Dev, Net);
			LastDev = Dev;
			LastNet = Net;
		}
		WrbAxSleep(50);
	}
	WRB_LOG_INFO("probe: ends\n");
	PsTerminateSystemThread(STATUS_SUCCESS);
}

static DRIVER_REINITIALIZE WrbAxBootReinit;
static VOID WrbAxBootReinit(PDRIVER_OBJECT DriverObject, PVOID Context, ULONG Count)
{
	WRB_ENGINE *Eng = WrbAxEngine;
	ULONG Waited = 0;
	BOOLEAN Ready;

	UNREFERENCED_PARAMETER(DriverObject);
	UNREFERENCED_PARAMETER(Context);
	WRB_LOG_INFO("attachexp: boot reinitialization routine, call %lu, engine %lu, state %lu\n", Count, (ULONG)(Eng != NULL), Eng != NULL ? (ULONG)WrbEngineState(Eng) : 0ul);
	if (Eng == NULL) {
		return;
	}
	Ready = WrbEngineWaitAttached(Eng);
	WRB_LOG_INFO("attachexp: the wait for the open image ended, ready %lu, state %lu\n", (ULONG)Ready, (ULONG)WrbEngineState(Eng));
	if (!Ready) {
		return;
	}
	while (WrbAxInquiries == 0 && Waited < WrbAxLunWaitMs) {
		WrbAxSleep(20);
		Waited += 20;
	}
	WRB_LOG_INFO("attachexp: first INQUIRY of the LUN seen %lu, after %lu ms more\n", (ULONG)(WrbAxInquiries != 0), Waited);
	WrbAxSleep(WrbAxSettleMs);
	WRB_LOG_INFO("attachexp: the routine returns, %ld reads seen\n", WrbAxReads);
}

_Use_decl_annotations_ VOID WrbAttachExpInit(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	static const WCHAR Params[] = L"\\Parameters";
	WCHAR Path[260];
	SIZE_T Len = RegistryPath->Length / sizeof(WCHAR);

	if (Len + RTL_NUMBER_OF(Params) > RTL_NUMBER_OF(Path)) {
		return;
	}
	RtlCopyMemory(Path, RegistryPath->Buffer, Len * sizeof(WCHAR));
	RtlCopyMemory(Path + Len, Params, sizeof(Params));
	WrbAxMode = (LONG)WrbAxDword(Path, L"ExpAttachMode", 0);
	WrbAxLunWaitMs = WrbAxDword(Path, L"ExpLunWaitMs", 30000);
	WrbAxSettleMs = WrbAxDword(Path, L"ExpSettleMs", 3000);
	WRB_LOG_INFO("attachexp: mode %ld, lun wait %lu ms, settle %lu ms\n", WrbAxMode, WrbAxLunWaitMs, WrbAxSettleMs);
	if (WrbAxMode == 1) {
		IoRegisterBootDriverReinitialization(DriverObject, WrbAxBootReinit, NULL);
	}
	if (WrbAxDword(Path, L"ExpProbe", 0) != 0) {
		HANDLE Th = NULL;

		WrbAxProbeMs = WrbAxDword(Path, L"ExpProbeMs", 60000);
		if (NT_SUCCESS(PsCreateSystemThread(&Th, THREAD_ALL_ACCESS, NULL, NULL, NULL, WrbAxProbeThread, NULL))) {
			(VOID)ZwClose(Th);
		}
	}
}

ULONG WrbAttachExpLunWaitMs(VOID)
{
	return WrbAxLunWaitMs;
}

ULONG WrbAttachExpMode(VOID)
{
	return (ULONG)WrbAxMode;
}

_Use_decl_annotations_ VOID WrbAttachExpSetEngine(WRB_ENGINE *Eng)
{
	WrbAxEngine = Eng;
}

_Use_decl_annotations_ VOID WrbAttachExpNoteSrb(PVOID Srb, const WRB_ENGINE *Eng)
{
	PUCHAR Cdb = (PUCHAR)SrbGetCdb(Srb);
	LONG N;
	ULONGLONG Lba, Len, First, Last, M;

	if (Cdb == NULL) {
		return;
	}
	if (Cdb[0] == 0x12 && Eng != NULL && WrbEngineState(Eng) == WRB_ES_READY) {
		if (InterlockedIncrement(&WrbAxInquiries) == 1) {
			WRB_LOG_INFO("attachexp: the first INQUIRY that finds the LUN\n");
		}
	} else if (Cdb[0] == 0x28 || Cdb[0] == 0x88) {
		N = InterlockedIncrement(&WrbAxReads);
		if (N <= 4) {
			WRB_LOG_INFO("attachexp: read %ld, opcode 0x%02x\n", N, (ULONG)Cdb[0]);
		}
		if (Cdb[0] == 0x28) {
			Lba = ((ULONGLONG)Cdb[2] << 24) | ((ULONGLONG)Cdb[3] << 16) | ((ULONGLONG)Cdb[4] << 8) | Cdb[5];
			Len = ((ULONGLONG)Cdb[7] << 8) | Cdb[8];
		} else {
			Lba = ((ULONGLONG)Cdb[2] << 56) | ((ULONGLONG)Cdb[3] << 48) | ((ULONGLONG)Cdb[4] << 40) | ((ULONGLONG)Cdb[5] << 32) |
			      ((ULONGLONG)Cdb[6] << 24) | ((ULONGLONG)Cdb[7] << 16) | ((ULONGLONG)Cdb[8] << 8) | Cdb[9];
			Len = ((ULONGLONG)Cdb[10] << 24) | ((ULONGLONG)Cdb[11] << 16) | ((ULONGLONG)Cdb[12] << 8) | Cdb[13];
		}
		InterlockedAdd64(&WrbAxBytes, (LONG64)(Len * 512ull));
		if (Len != 0) {
			First = (Lba * 512ull) >> 20;
			Last = ((Lba + Len) * 512ull - 1ull) >> 20;
			for (M = First; M <= Last && M < 32768ull; M++) {
				LONG Bit = (LONG)(1u << (M & 31u));

				if ((InterlockedOr(&WrbAxMiBMap[M >> 5], Bit) & Bit) == 0) {
					InterlockedIncrement(&WrbAxDistinctMiB);
				}
			}
		}
	}
}
