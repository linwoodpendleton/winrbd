/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_bounce.c - the bounce-buffer allocator (see wrb_bounce.h).
 *
 * Layout: one control block (the WRB_BOUNCE header followed by the slot descriptors of both classes) and one data block per class.
 * A descriptor holds the free-list link first, so the list can be a plain SLIST of descriptors (the data bytes of a slot belong to
 * the I/O, never to the list), the slot's data pointer, and an InUse flag that makes a double release or a release of a slot that
 * was never taken detectable.
 *
 * Kernel APIs, with IRQL and boot-start availability (IRQL from the Microsoft page under learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/,
 * re-read 2026-11-29; all are ntoskrnl.exe exports every storage miniport links, so available to a boot-start driver, design 11):
 *   ExAllocatePool2 / ExFreePoolWithTag   <= DISPATCH_LEVEL [nf-wdm-exallocatepool2]; used at PASSIVE (create / destroy) only. Zero-filled
 *                                         unless POOL_FLAG_UNINITIALIZED; PAGE_SIZE or more is page aligned, less is 16-byte aligned on x64.
 *   ExInitializeSListHead                 any [nf-wdm-initializeslisthead, not re-read]
 *   InterlockedPushEntrySList / PopEntrySList   any level, list head and entries resident [nf-wdm-exinterlockedpushentryslist]
 *   InterlockedIncrement / Increment64 / Decrement / Exchange / CompareExchange   any [intrinsics]
 *   RtlSecureZeroMemory, RtlZeroMemory    any
 */
#include "wrb_bounce.h"
#include "wrb_log.h"

#define WRB_BOUNCE_ALIGN 64u /* slot stride: a whole number of cache lines (a multiple of 512, so MaxTransfer needs no rounding) */

/* A descriptor is 16-byte aligned (SLIST entries must be) and its Link is the first member. */
typedef struct DECLSPEC_ALIGN(MEMORY_ALLOCATION_ALIGNMENT) WRB_BOUNCE_SLOT {
	SLIST_ENTRY Link;
	PUCHAR Data;
	volatile LONG InUse;     /* 1 between a successful acquire and the matching release */
	ULONG Class;
	ULONG Index;
} WRB_BOUNCE_SLOT;

typedef struct WRB_BOUNCE_CLASS {
	DECLSPEC_ALIGN(MEMORY_ALLOCATION_ALIGNMENT) SLIST_HEADER Free;
	PUCHAR Data;             /* the class's one data block (NULL when the class is absent) */
	SIZE_T DataBytes;        /* its allocation size */
	WRB_BOUNCE_SLOT *Slots;  /* inside the control block */
	ULONG SlotBytes;         /* usable bytes of a slot (what the caller asked for, not the stride) */
	ULONG Stride;            /* SlotBytes rounded up to WRB_BOUNCE_ALIGN */
	ULONG Count;
	volatile LONG InUse;
	volatile LONG HighWater;
} WRB_BOUNCE_CLASS;

/* The descriptors start right behind the header: both sizes must keep every SLIST_ENTRY 16-byte aligned. */
C_ASSERT((sizeof(WRB_BOUNCE_SLOT) % MEMORY_ALLOCATION_ALIGNMENT) == 0);

struct WRB_BOUNCE {
	WRB_BOUNCE_CLASS Class[3];          /* [0] unused: the class numbers are 1 and 2 */
	SIZE_T ControlBytes;
	volatile LONG64 Acquired;
	volatile LONG64 Empty;
	volatile LONG64 BadRelease;
};

C_ASSERT((sizeof(WRB_BOUNCE) % MEMORY_ALLOCATION_ALIGNMENT) == 0);

static SIZE_T WrbBounceRound(SIZE_T Bytes)
{
	return (Bytes + (WRB_BOUNCE_ALIGN - 1u)) & ~(SIZE_T)(WRB_BOUNCE_ALIGN - 1u);
}

/* One class's parameters are consistent: a class either has both a size and a count, or neither. */
static BOOLEAN WrbBounceClassParamsOk(ULONG Bytes, ULONG Count)
{
	return (Bytes == 0u) == (Count == 0u);
}

_Use_decl_annotations_ NTSTATUS WrbBounceCreate(const WRB_BOUNCE_PARAMS *Params, WRB_BOUNCE **Out)
{
	WRB_BOUNCE *B;
	SIZE_T Control;
	SIZE_T SlotsTotal;
	ULONG ClassNo;
	ULONG I;
	PUCHAR Cursor;
	ULONG Bytes[3];
	ULONG Count[3];
	PUCHAR Blocks[3] = {NULL, NULL, NULL}; /* the data blocks allocated so far: what the failure path frees */

	WRB_ASSERT_PASSIVE();
	if (Out == NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	*Out = NULL;
	if (Params == NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	if (!WrbBounceClassParamsOk(Params->SmallBytes, Params->SmallCount) ||
	    !WrbBounceClassParamsOk(Params->LargeBytes, Params->LargeCount)) {
		return STATUS_INVALID_PARAMETER;
	}
	if (Params->SmallCount == 0u && Params->LargeCount == 0u) {
		return STATUS_INVALID_PARAMETER; /* an allocator without a slot cannot serve anything */
	}
	if (Params->SmallCount != 0u && Params->LargeCount != 0u && Params->LargeBytes < Params->SmallBytes) {
		/* The class a request needs is chosen by length (small first): a large class smaller than the small one is a mix-up. EQUAL is allowed:
		 * MaxTransfer may be as low as 64 KiB, which is the small slot size, and the large class is then simply never used (the profile can
		 * pass LargeCount 0 to save its memory). */
		return STATUS_INVALID_PARAMETER;
	}

	Bytes[0] = 0u;
	Count[0] = 0u;
	Bytes[WRB_BOUNCE_CLASS_SMALL] = Params->SmallBytes;
	Count[WRB_BOUNCE_CLASS_SMALL] = Params->SmallCount;
	Bytes[WRB_BOUNCE_CLASS_LARGE] = Params->LargeBytes;
	Count[WRB_BOUNCE_CLASS_LARGE] = Params->LargeCount;

	/* The control block: the header, then the descriptors of class 1, then those of class 2. */
	SlotsTotal = (SIZE_T)Count[WRB_BOUNCE_CLASS_SMALL] + (SIZE_T)Count[WRB_BOUNCE_CLASS_LARGE];
	if (!NT_SUCCESS(RtlSIZETMult(SlotsTotal, sizeof(WRB_BOUNCE_SLOT), &Control)) || !NT_SUCCESS(RtlSIZETAdd(Control, sizeof(WRB_BOUNCE), &Control))) {
		return STATUS_INTEGER_OVERFLOW; /* cannot happen on x64 with 32-bit counts; the check keeps a 32-bit build honest */
	}
	B = (WRB_BOUNCE *)ExAllocatePool2(POOL_FLAG_NON_PAGED, Control, WRB_TAG_BOUNCE);
	if (B == NULL) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (((ULONG_PTR)B & (MEMORY_ALLOCATION_ALIGNMENT - 1u)) != 0u) { /* a pool block of this size is 16-byte aligned: a hard requirement of the lists */
		ExFreePoolWithTag(B, WRB_TAG_BOUNCE);
		return STATUS_DATATYPE_MISALIGNMENT;
	}
	RtlZeroMemory(B, Control); /* every pointer below starts NULL: the failure path frees only what exists (and nothing relies on the allocator's zeroing) */
	B->ControlBytes = Control;

	Cursor = (PUCHAR)(B + 1);
	for (ClassNo = WRB_BOUNCE_CLASS_SMALL; ClassNo <= WRB_BOUNCE_CLASS_LARGE; ClassNo++) {
		WRB_BOUNCE_CLASS *C = &B->Class[ClassNo];

		ExInitializeSListHead(&C->Free);
		C->Count = Count[ClassNo];
		C->SlotBytes = Bytes[ClassNo];
		C->Slots = (WRB_BOUNCE_SLOT *)Cursor;
		Cursor += (SIZE_T)C->Count * sizeof(WRB_BOUNCE_SLOT);
		if (C->Count == 0u) {
			continue;
		}
		{
			SIZE_T Stride = WrbBounceRound(C->SlotBytes);
			SIZE_T Total;

			if (Stride > MAXULONG || !NT_SUCCESS(RtlSIZETMult(Stride, C->Count, &Total))) {
				goto Fail;
			}
			C->Stride = (ULONG)Stride;
			C->DataBytes = Total;
			Blocks[ClassNo] = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, Total, WRB_TAG_BOUNCE);
			if (Blocks[ClassNo] == NULL) {
				goto Fail;
			}
			C->Data = Blocks[ClassNo];
		}
		for (I = 0; I < C->Count; I++) {
			WRB_BOUNCE_SLOT *S = &C->Slots[I];

			S->Data = C->Data + (SIZE_T)I * C->Stride;
			S->InUse = 0;
			S->Class = ClassNo;
			S->Index = I;
		}
		/* Push in reverse so the first acquire returns slot 0 (nothing depends on it; it makes the tests and a memory dump readable). */
		for (I = C->Count; I > 0u; I--) {
			(void)InterlockedPushEntrySList(&C->Free, &C->Slots[I - 1u].Link);
		}
	}
	*Out = B;
	return STATUS_SUCCESS;

Fail:
	for (ClassNo = WRB_BOUNCE_CLASS_SMALL; ClassNo <= WRB_BOUNCE_CLASS_LARGE; ClassNo++) {
		if (Blocks[ClassNo] != NULL) {
			ExFreePoolWithTag(Blocks[ClassNo], WRB_TAG_BOUNCE);
		}
	}
	ExFreePoolWithTag(B, WRB_TAG_BOUNCE);
	return STATUS_INSUFFICIENT_RESOURCES;
}

_Use_decl_annotations_ BOOLEAN WrbBounceDestroy(WRB_BOUNCE *Bounce)
{
	ULONG ClassNo;

	WRB_ASSERT_PASSIVE();
	for (ClassNo = WRB_BOUNCE_CLASS_SMALL; ClassNo <= WRB_BOUNCE_CLASS_LARGE; ClassNo++) {
		if (Bounce->Class[ClassNo].InUse != 0) {
			WRB_LOG_ERROR("bounce destroy refused: a slot of class %lu is still in use\n", ClassNo);
			NT_ASSERT(FALSE);
			return FALSE;
		}
	}
	for (ClassNo = WRB_BOUNCE_CLASS_SMALL; ClassNo <= WRB_BOUNCE_CLASS_LARGE; ClassNo++) {
		WRB_BOUNCE_CLASS *C = &Bounce->Class[ClassNo];

		if (C->Data != NULL) {
			RtlSecureZeroMemory(C->Data, C->DataBytes);
			ExFreePoolWithTag(C->Data, WRB_TAG_BOUNCE);
			C->Data = NULL;
		}
	}
	RtlSecureZeroMemory(Bounce, Bounce->ControlBytes);
	ExFreePoolWithTag(Bounce, WRB_TAG_BOUNCE);
	return TRUE;
}

_Use_decl_annotations_ WRB_BOUNCE_RESULT WrbBounceAcquire(WRB_BOUNCE *Bounce, ULONG Length, ULONG *Class, ULONG *Index, PUCHAR *Data)
{
	ULONG ClassNo;
	WRB_BOUNCE_CLASS *C;
	WRB_BOUNCE_SLOT *S;
	LONG Now;
	LONG Seen;

	if (Class == NULL || Index == NULL || Data == NULL) {
		return WRB_BOUNCE_INVALID;
	}
	*Class = WRB_BOUNCE_CLASS_NONE;
	*Index = 0u;
	*Data = NULL;
	if (Length == 0u) {
		return WRB_BOUNCE_INVALID;
	}

	if (Bounce->Class[WRB_BOUNCE_CLASS_SMALL].Count != 0u && Length <= Bounce->Class[WRB_BOUNCE_CLASS_SMALL].SlotBytes) {
		ClassNo = WRB_BOUNCE_CLASS_SMALL;
	} else if (Bounce->Class[WRB_BOUNCE_CLASS_LARGE].Count != 0u && Length <= Bounce->Class[WRB_BOUNCE_CLASS_LARGE].SlotBytes) {
		ClassNo = WRB_BOUNCE_CLASS_LARGE;
	} else {
		return WRB_BOUNCE_TOO_BIG;
	}
	C = &Bounce->Class[ClassNo];

	S = (WRB_BOUNCE_SLOT *)InterlockedPopEntrySList(&C->Free);
	if (S == NULL) {
		(void)InterlockedIncrement64(&Bounce->Empty);
		return WRB_BOUNCE_EMPTY;
	}
	/* The flag is set after the pop: a slot on the list is never InUse, so a release of it (a double release) finds 0 and is refused. */
	if (InterlockedExchange(&S->InUse, 1) != 0) {
		/* A slot that was on the free list already marked in use: the list or a flag was corrupted. Do not hand it out (it stays off
		 * the list: one slot lost is better than one slot owned by two requests). */
		WRB_LOG_ERROR("bounce slot taken twice (class %lu, index %lu)\n", ClassNo, S->Index);
		NT_ASSERT(FALSE);
		return WRB_BOUNCE_EMPTY;
	}
	Now = InterlockedIncrement(&C->InUse);
	do {
		Seen = C->HighWater;
		if (Now <= Seen) {
			break;
		}
	} while (InterlockedCompareExchange(&C->HighWater, Now, Seen) != Seen);
	(void)InterlockedIncrement64(&Bounce->Acquired);

	*Class = ClassNo;
	*Index = S->Index;
	*Data = S->Data;
	return WRB_BOUNCE_OK;
}

_Use_decl_annotations_ BOOLEAN WrbBounceRelease(WRB_BOUNCE *Bounce, ULONG Class, ULONG Index)
{
	WRB_BOUNCE_CLASS *C;
	WRB_BOUNCE_SLOT *S;

	if (Class != WRB_BOUNCE_CLASS_SMALL && Class != WRB_BOUNCE_CLASS_LARGE) {
		(void)InterlockedIncrement64(&Bounce->BadRelease);
		return FALSE;
	}
	C = &Bounce->Class[Class];
	if (Index >= C->Count) {
		(void)InterlockedIncrement64(&Bounce->BadRelease);
		return FALSE;
	}
	S = &C->Slots[Index];
	if (InterlockedExchange(&S->InUse, 0) != 1) {
		(void)InterlockedIncrement64(&Bounce->BadRelease); /* not in use: a double release; nothing is pushed */
		return FALSE;
	}
	(void)InterlockedDecrement(&C->InUse);
	(void)InterlockedPushEntrySList(&C->Free, &S->Link);
	return TRUE;
}

_Use_decl_annotations_ ULONG WrbBounceSlotBytes(const WRB_BOUNCE *Bounce, ULONG Class)
{
	if (Class != WRB_BOUNCE_CLASS_SMALL && Class != WRB_BOUNCE_CLASS_LARGE) {
		return 0u;
	}
	return Bounce->Class[Class].SlotBytes;
}

_Use_decl_annotations_ ULONG WrbBounceMaxBytes(const WRB_BOUNCE *Bounce)
{
	ULONG A = Bounce->Class[WRB_BOUNCE_CLASS_SMALL].SlotBytes;
	ULONG L = Bounce->Class[WRB_BOUNCE_CLASS_LARGE].SlotBytes;

	return L > A ? L : A;
}

_Use_decl_annotations_ VOID WrbBounceGetStats(const WRB_BOUNCE *Bounce, WRB_BOUNCE_STATS *Stats)
{
	ULONG ClassNo;

	RtlZeroMemory(Stats, sizeof(*Stats));
	for (ClassNo = WRB_BOUNCE_CLASS_SMALL; ClassNo <= WRB_BOUNCE_CLASS_LARGE; ClassNo++) {
		Stats->SlotsTotal[ClassNo] = Bounce->Class[ClassNo].Count;
		Stats->SlotsInUse[ClassNo] = (ULONG)Bounce->Class[ClassNo].InUse;
		Stats->HighWater[ClassNo] = (ULONG)Bounce->Class[ClassNo].HighWater;
	}
	Stats->Acquired = (ULONGLONG)Bounce->Acquired;
	Stats->Empty = (ULONGLONG)Bounce->Empty;
	Stats->BadRelease = (ULONGLONG)Bounce->BadRelease;
}
