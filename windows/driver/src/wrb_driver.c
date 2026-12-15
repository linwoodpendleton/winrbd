/* SPDX-License-Identifier: LGPL-2.1-only */
/*
 * Copyright (c) 2019 SUSE LLC
 *
 * Licensed under LGPL-2.1 (see LICENSE)
 *
 * winrbd: derived from driver.c of WNBD 0.7.0 (third_party/wnbd/driver). Kept: the HW_INITIALIZATION_DATA registration of a storport
 * virtual miniport. Dropped: ETW and WPP registration, the persistent-options registry key, and the PnP / unload hooks that veto
 * device removal (they are needed for a boot disk, not for the skeleton; design section 3.6). Changed: single bus, target and LUN;
 * SrbExtensionSize holds a context reference; MapBuffers maps the data of reads and writes too. Added: WrbDriverPin (the
 * engine's answer to a WSK slot that could not be closed).
 */
#include "wrb_driver.h"
#include "wrb_adapter.h"
#include "wrb_io.h"
#include "wrb_log.h"
#include "wrb_wsk.h"
#ifdef WRB_BOOT_EXPERIMENT
#include "wrb_attachexp.h"
#endif

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD WrbDriverUnload;

UNICODE_STRING WrbServiceKey;
static PDRIVER_UNLOAD WrbStorPortUnload;
static PDRIVER_OBJECT WrbDriverObject;
static volatile LONG WrbPinned;

_Use_decl_annotations_ NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	HW_INITIALIZATION_DATA Init;
	NTSTATUS Status;
	PWCHAR Copy;

	ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
	WrbDriverObject = DriverObject;
	WRB_LOG_INFO("DriverEntry\n"); /* the first line of the boot timeline (design 27.4) */

	/* Keep the service key path: the pointer we are given is only valid during DriverEntry. */
	Copy = (PWCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)RegistryPath->Length + sizeof(WCHAR), WRB_TAG_MISC);
	if (Copy == NULL) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	RtlCopyMemory(Copy, RegistryPath->Buffer, RegistryPath->Length);
	Copy[RegistryPath->Length / sizeof(WCHAR)] = L'\0';
	WrbServiceKey.Buffer = Copy;
	WrbServiceKey.Length = RegistryPath->Length;
	WrbServiceKey.MaximumLength = (USHORT)(RegistryPath->Length + sizeof(WCHAR));

	RtlZeroMemory(&Init, sizeof(Init));
	Init.HwInitializationDataSize = sizeof(Init);

	Init.HwAdapterControl = WrbHwAdapterControl;
	/* The HwFindAdapter member of HW_INITIALIZATION_DATA is a PVOID: the seven-parameter virtual form does not fit the six-parameter
	 * PHW_FIND_ADAPTER type, which is why WNBD casts it too. */
#pragma warning(suppress : 4152)
	Init.HwFindAdapter = (PVOID)WrbHwFindAdapter;
	Init.HwFreeAdapterResources = WrbHwFreeAdapterResources;
	Init.HwInitialize = WrbHwInitialize;
	Init.HwResetBus = WrbHwResetBus;
	Init.HwStartIo = (PHW_STARTIO)WrbHwStartIo;
	/* HwBuildIo stays NULL: Microsoft says a virtual miniport sets it to NULL, and all SRB work happens in HwStartIo. */

	Init.AdapterInterfaceType = Internal;
	Init.DeviceExtensionSize = sizeof(WRB_EXTENSION);
	Init.SpecificLuExtensionSize = 0;
	Init.SrbExtensionSize = sizeof(WRB_SRB_EXT);

	/* The data of reads and writes is mapped by storport: the engine copies between it and the bounce buffers at PASSIVE_LEVEL. */
	Init.MapBuffers = STOR_MAP_ALL_BUFFERS_INCLUDING_READ_WRITE;
	/* The three "must be TRUE" members and the one address scheme of the HW_INITIALIZATION_DATA page (WNBD leaves NeedPhysicalAddresses
	 * and AddressTypeFlags unset and works; the page says must, so they are set and the first load in a guest checks that nothing changes). */
	Init.NeedPhysicalAddresses = TRUE;
	Init.AddressTypeFlags = ADDRESS_TYPE_FLAG_BTL8;
	Init.TaggedQueuing = TRUE;
	Init.AutoRequestSense = TRUE;
	Init.MultipleRequestPerLu = TRUE;

	Init.FeatureSupport = STOR_FEATURE_VIRTUAL_MINIPORT | STOR_FEATURE_FULL_PNP_DEVICE_CAPABILITIES |
			      STOR_FEATURE_ADAPTER_NOT_REQUIRE_IO_PORT;
	Init.SrbTypeFlags = SRB_TYPE_FLAG_STORAGE_REQUEST_BLOCK | SRB_TYPE_FLAG_SCSI_REQUEST_BLOCK;

	Status = StorPortInitialize(DriverObject, RegistryPath, &Init, NULL);
	if (!NT_SUCCESS(Status)) {
		WRB_LOG_ERROR("StorPortInitialize failed: 0x%08x\n", Status);
		ExFreePoolWithTag(WrbServiceKey.Buffer, WRB_TAG_MISC);
		RtlZeroMemory(&WrbServiceKey, sizeof(WrbServiceKey));
		return Status;
	}

#ifdef WRB_BOOT_EXPERIMENT
	WrbAttachExpInit(DriverObject, RegistryPath); /* Phase 4 part B lab: where does the attach wait run (design 28.5) */
#endif
	WrbStorPortUnload = DriverObject->DriverUnload;
	DriverObject->DriverUnload = WrbDriverUnload;
	return Status;
}

_Use_decl_annotations_ VOID WrbDriverPin(VOID)
{
	WRB_ASSERT_PASSIVE();
	if (WrbDriverObject != NULL && InterlockedExchange(&WrbPinned, 1) == 0) {
		ObReferenceObject(WrbDriverObject);
		/* A driver without an unload routine cannot be unloaded through the service path; the extra reference above holds the PnP path. Code
		 * Analysis warns about any access to this member outside DriverEntry: this is the one deliberate exception, for the rare stuck-close case. */
#pragma warning(suppress : 28175)
		WrbDriverObject->DriverUnload = NULL;
		WRB_LOG_ERROR("the driver stays loaded: a network close did not finish, its completion code must stay mapped\n");
	}
}

_Use_decl_annotations_ VOID WrbDriverUnload(PDRIVER_OBJECT DriverObject)
{
	WRB_ASSERT_PASSIVE();

	if (WrbStorPortUnload != NULL) {
		WrbStorPortUnload(DriverObject);
	}
	WrbWskShutdown();
	if (WrbServiceKey.Buffer != NULL) {
		ExFreePoolWithTag(WrbServiceKey.Buffer, WRB_TAG_MISC);
		RtlZeroMemory(&WrbServiceKey, sizeof(WrbServiceKey));
	}
}
