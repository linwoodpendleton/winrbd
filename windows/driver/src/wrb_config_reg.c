/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_config_reg.c - WrbConfigLoadRegistry(): the Parameters key of the service (docs/design/windows-driver.md section 8.2).
 *
 * The kernel half of the loader. It reads each value with its own RtlQueryRegistryValues call (so that a failure names the value:
 * a static reason per value and failure kind, never the value's text), with the three flags the Microsoft page asks of a driver:
 * RTL_QUERY_REGISTRY_DIRECT (the routine writes straight into storage we own: no allocation inside the routine, no callback),
 * RTL_QUERY_REGISTRY_TYPECHECK (a value of another type is STATUS_OBJECT_TYPE_MISMATCH, not a misread buffer) and
 * RTL_QUERY_REGISTRY_NOEXPAND (no environment expansion of REG_EXPAND_SZ, which the type check refuses anyway). The query table,
 * the paths and every buffer live in ONE non-paged block allocated here (attach time) and freed, after being zeroed, before return.
 * Everything that decides what a value may contain is in wrb_config_parse.c, which has no kernel call and is unit-tested on Linux.
 *
 * PASSIVE_LEVEL only. No logging here: the reason handed back in *Why is a static literal, and what the registry held is never
 * printed, traced or put in a status. The cephx key (Secret\Key) is read last, parsed at once, and its wide and ASCII copies are
 * zeroed on every path, including every error exit.
 */
#include "wrb_config.h"
#include "wrb_config_parse.h"

/* The limits the pure half repeats must agree with the validator's. */
C_ASSERT(WRB_CP_MIN_MAX_TRANSFER == WRB_MIN_MAX_TRANSFER);
C_ASSERT(WRB_CP_ABS_MAX_TRANSFER == WRB_ABS_MAX_TRANSFER);
C_ASSERT(WRB_CP_MAX_ATTACH_WAIT_MS == WRB_MAX_ATTACH_WAIT_MS);
C_ASSERT(WRB_CP_DWORD_PRESET == (ULONG)-4);
C_ASSERT(sizeof(WCHAR) == sizeof(uint16_t));

#define WRB_REG_SERVICE_MAX_CHARS 512u                  /* the service key path DriverEntry kept: far above the real 56 */
#define WRB_REG_NAME_CHARS 24u                          /* the longest value name ("OpenTimeoutMs") widened, with the NUL */
#define WRB_REG_WIDE_CHARS (WRB_CP_TEXT_MAX_CHARS + 2u) /* longest text, the terminator, and one more (wrb_config_parse.h) */
#define WRB_REG_ASCII_BYTES (WRB_CP_TEXT_MAX_CHARS + 1u)

/* Everything the loader needs, in one block: the table and the buffers are non-paged by construction. About 7 KiB. */
typedef struct WRB_REG_SCRATCH {
	RTL_QUERY_REGISTRY_TABLE Table[2]; /* one entry and the terminating zero entry */
	UNICODE_STRING Us;                 /* the destination of a REG_SZ: Buffer = Wide */
	ULONG Dword;                       /* the destination of a REG_DWORD, preset to WRB_CP_DWORD_PRESET */
	WCHAR Name[WRB_REG_NAME_CHARS];
	WCHAR PathParams[WRB_REG_SERVICE_MAX_CHARS + 16u]; /* <service>\Parameters */
	WCHAR PathSecret[WRB_REG_SERVICE_MAX_CHARS + 32u]; /* <service>\Parameters\Secret */
	WCHAR Wide[WRB_REG_WIDE_CHARS];                    /* a text value as the registry stores it; the key's wide copy */
	CHAR Ascii[WRB_REG_ASCII_BYTES];                   /* scratch for the monitor list and the key's ASCII copy */
} WRB_REG_SCRATCH;

/* Spelled out unit by unit (not L"..."): the file is also compiled on Linux by the harness, where a wide literal is 32 bits wide. */
static const WCHAR WrbSubParameters[] = { L'\\', L'P', L'a', L'r', L'a', L'm', L'e', L't', L'e', L'r', L's', L'\0' };
static const WCHAR WrbSubSecret[] = { L'\\', L'S', L'e', L'c', L'r', L'e', L't', L'\0' };

/* The reason of a missing Parameters key; WrbRegOverlay compares the pointer to tell "nothing configured" from "disabled". */
static const char WrbWhyNoParams[] = "no Parameters key: not configured";

/* A failed query, as a static reason and a status. A value that is not there is the caller's business (RtlQueryRegistryValues
 * returns success and leaves the destination alone), so NAME_NOT_FOUND here means the key itself is missing: the Secret key. */
static NTSTATUS WrbRegFail(_In_ const WRB_CP_FIELD *F, NTSTATUS Q, _Outptr_result_maybenull_ const char **Why)
{
	if (Q == STATUS_OBJECT_TYPE_MISMATCH) {
		*Why = F->WhyType;
		return STATUS_INVALID_PARAMETER;
	}
	if (Q == STATUS_BUFFER_TOO_SMALL || Q == STATUS_BUFFER_OVERFLOW) {
		*Why = F->WhyLong != NULL ? F->WhyLong : F->WhyBad; /* a DWORD longer than four bytes has no WhyLong */
		return STATUS_INVALID_PARAMETER;
	}
	if (Q == STATUS_OBJECT_NAME_NOT_FOUND || Q == STATUS_OBJECT_PATH_NOT_FOUND) {
		*Why = F->WhyMissing;
		return STATUS_INVALID_PARAMETER;
	}
	*Why = "the registry value could not be read";
	return Q;
}

/* One value of Path into the scratch block: Us / Wide for a REG_SZ, Dword for a REG_DWORD. Whatever was there before is gone. */
static NTSTATUS WrbRegQuery(_Inout_ WRB_REG_SCRATCH *S, _In_z_ PCWSTR Path, _In_ const WRB_CP_FIELD *F)
{
	PRTL_QUERY_REGISTRY_TABLE T = &S->Table[0];
	SIZE_T i;

	for (i = 0; F->Name[i] != '\0' && i + 1u < WRB_REG_NAME_CHARS; i++) {
		S->Name[i] = (WCHAR)(UCHAR)F->Name[i];
	}
	S->Name[i] = L'\0';

	RtlZeroMemory(S->Table, sizeof(S->Table));
	T->Flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_TYPECHECK | RTL_QUERY_REGISTRY_NOEXPAND;
	T->Name = S->Name;
	if (F->Kind == WRB_CPK_TEXT) {
		RtlSecureZeroMemory(S->Wide, sizeof(S->Wide));
		S->Us.Buffer = S->Wide;
		S->Us.Length = 0;
		S->Us.MaximumLength = (USHORT)((F->MaxChars + 2u) * sizeof(WCHAR)); /* room for the terminator and one extra character */
		T->EntryContext = &S->Us;
		T->DefaultType = (ULONG)(REG_SZ << RTL_QUERY_REGISTRY_TYPECHECK_SHIFT) | REG_NONE; /* expected REG_SZ, no default */
	} else {
		S->Dword = WRB_CP_DWORD_PRESET;
		T->EntryContext = &S->Dword;
		T->DefaultType = (ULONG)(REG_DWORD << RTL_QUERY_REGISTRY_TYPECHECK_SHIFT) | REG_NONE; /* expected REG_DWORD, no default */
	}
	return RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, Path, S->Table, NULL, NULL);
}

/* Query a text value; on success the characters are in S->Wide and *Chars is their count (the trailing NUL, if any, is still in:
 * the pure half drops it). */
static NTSTATUS WrbRegText(_Inout_ WRB_REG_SCRATCH *S, _In_z_ PCWSTR Path, WRB_CP_ID Id, _Out_ SIZE_T *Chars,
			   _Outptr_result_maybenull_ const char **Why)
{
	*Why = NULL;
	const WRB_CP_FIELD *F = WrbCpField(Id);
	NTSTATUS Q;

	*Chars = 0;
	Q = WrbRegQuery(S, Path, F);
	if (!NT_SUCCESS(Q)) {
		return WrbRegFail(F, Q, Why);
	}
	*Chars = (SIZE_T)(S->Us.Length / sizeof(WCHAR));
	return STATUS_SUCCESS;
}

/* Query a DWORD value; *Present is FALSE when the value is not there (the caller keeps its default). */
static NTSTATUS WrbRegDword(_Inout_ WRB_REG_SCRATCH *S, _In_z_ PCWSTR Path, WRB_CP_ID Id, _Inout_ uint32_t *Out,
			    _Out_ BOOLEAN *Present, _Outptr_result_maybenull_ const char **Why)
{
	*Why = NULL;
	const WRB_CP_FIELD *F = WrbCpField(Id);
	NTSTATUS Q;

	*Present = FALSE;
	Q = WrbRegQuery(S, Path, F);
	if (!NT_SUCCESS(Q)) {
		return WrbRegFail(F, Q, Why);
	}
	if (S->Dword == WRB_CP_DWORD_PRESET) {
		return STATUS_SUCCESS; /* absent: the default stays */
	}
	*Why = WrbCpDword(Id, S->Dword, Out);
	if (*Why != NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	*Present = TRUE;
	return STATUS_SUCCESS;
}

/* A name field into its place in the config. */
static NTSTATUS WrbRegName(_Inout_ WRB_REG_SCRATCH *S, _In_z_ PCWSTR Path, WRB_CP_ID Id, _Out_writes_(Cap) CHAR *Dst, SIZE_T Cap,
			   _Out_ BOOLEAN *Present, _Outptr_result_maybenull_ const char **Why)
{
	*Why = NULL;
	SIZE_T Chars;
	NTSTATUS St;
	int Got = 0;

	*Present = FALSE;
	St = WrbRegText(S, Path, Id, &Chars, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	*Why = WrbCpName(Id, (const uint16_t *)S->Wide, Chars, Dst, Cap, &Got);
	if (*Why != NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	*Present = Got != 0 ? TRUE : FALSE;
	return STATUS_SUCCESS;
}

/* The key: read, parsed, and both copies zeroed before this returns, on every path. */
static NTSTATUS WrbRegKey(_Inout_ WRB_REG_SCRATCH *S, _Inout_ WRB_CONFIG *Cfg, _Outptr_result_maybenull_ const char **Why)
{
	*Why = NULL;
	SIZE_T Chars = 0;
	NTSTATUS St;

	St = WrbRegText(S, S->PathSecret, WRB_CPF_KEY, &Chars, Why);
	if (NT_SUCCESS(St)) {
		*Why = WrbCpKey((const uint16_t *)S->Wide, Chars, S->Ascii, sizeof(S->Ascii), &Cfg->Cluster.key);
		if (*Why != NULL) {
			St = STATUS_INVALID_PARAMETER;
		} else {
			Cfg->Flags |= WRB_CF_KEY_PRESENT;
		}
	}
	RtlSecureZeroMemory(S->Wide, sizeof(S->Wide));
	RtlSecureZeroMemory(S->Ascii, sizeof(S->Ascii));
	return St;
}

/* Build "<service>\Parameters" and "<service>\Parameters\Secret". FALSE when the service key is unusable. */
static BOOLEAN WrbRegPaths(_Inout_ WRB_REG_SCRATCH *S, _In_ PCUNICODE_STRING ServiceKey)
{
	SIZE_T n;
	SIZE_T i;

	if (ServiceKey == NULL || ServiceKey->Buffer == NULL || ServiceKey->Length == 0 || (ServiceKey->Length % sizeof(WCHAR)) != 0) {
		return FALSE;
	}
	n = ServiceKey->Length / sizeof(WCHAR);
	if (n > WRB_REG_SERVICE_MAX_CHARS || ServiceKey->Buffer[0] != L'\\') {
		return FALSE; /* an absolute registry path starts with a backslash */
	}
	for (i = 0; i < n; i++) {
		if (ServiceKey->Buffer[i] == L'\0') {
			return FALSE;
		}
	}
	RtlCopyMemory(S->PathParams, ServiceKey->Buffer, n * sizeof(WCHAR));
	RtlCopyMemory(&S->PathParams[n], WrbSubParameters, sizeof(WrbSubParameters)); /* includes the NUL */
	RtlCopyMemory(S->PathSecret, S->PathParams, (n + RTL_NUMBER_OF(WrbSubParameters) - 1u) * sizeof(WCHAR));
	RtlCopyMemory(&S->PathSecret[n + RTL_NUMBER_OF(WrbSubParameters) - 1u], WrbSubSecret, sizeof(WrbSubSecret));
	return TRUE;
}

/* The monitor list into the cluster spec. */
static NTSTATUS WrbRegMonitors(_Inout_ WRB_REG_SCRATCH *S, _In_z_ PCWSTR Path, _Inout_ WRB_CONFIG *Cfg, _Out_ BOOLEAN *Present,
			       _Outptr_result_maybenull_ const char **Why)
{
	*Why = NULL;
	SIZE_T Chars;
	NTSTATUS St;
	int Got = 0;

	*Present = FALSE;
	St = WrbRegText(S, Path, WRB_CPF_MONITORS, &Chars, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	*Why = WrbCpMonitors((const uint16_t *)S->Wide, Chars, S->Ascii, sizeof(S->Ascii), Cfg->Cluster.mons, WR_MAX_MONS,
			     &Cfg->Cluster.n_mons, &Got);
	if (*Why != NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	*Present = Got != 0 ? TRUE : FALSE;
	return STATUS_SUCCESS;
}

/* Enable, the first value read, so that a missing Parameters key (nothing configured) is told apart from a missing value (on). */
static NTSTATUS WrbRegEnable(_Inout_ WRB_REG_SCRATCH *S, _In_z_ PCWSTR Path, _Outptr_result_maybenull_ const char **Why)
{
	*Why = NULL;
	const WRB_CP_FIELD *F = WrbCpField(WRB_CPF_ENABLE);
	NTSTATUS Q = WrbRegQuery(S, Path, F);
	uint32_t V = 0;

	if (Q == STATUS_OBJECT_NAME_NOT_FOUND || Q == STATUS_OBJECT_PATH_NOT_FOUND) {
		*Why = WrbWhyNoParams;
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	if (!NT_SUCCESS(Q)) {
		return WrbRegFail(F, Q, Why);
	}
	if (S->Dword == WRB_CP_DWORD_PRESET) {
		return STATUS_SUCCESS; /* no Enable value: on */
	}
	*Why = WrbCpDword(WRB_CPF_ENABLE, S->Dword, &V);
	if (*Why != NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	if (V == 0) {
		*Why = "disabled (Enable is 0)";
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return STATUS_SUCCESS;
}

/* The optional numbers of the Parameters key. Identity = TRUE reads all of them (the registry is the whole configuration); FALSE reads only the
 * ones that describe how this machine reaches the disk (block size, transfer size, timeouts, attach wait) and leaves ReadOnly and MsgrMode to
 * the handoff table, which is what a boot disk gets its identity and its mode from. */
static NTSTATUS WrbRegOptions(_Inout_ WRB_REG_SCRATCH *S, _In_z_ PCWSTR Params, _Inout_ WRB_CONFIG *Cfg, BOOLEAN Identity,
			      _Outptr_result_maybenull_ const char **Why)
{
	NTSTATUS St;
	BOOLEAN Present;
	uint32_t V = 0;

	*Why = NULL;
	if (Identity) {
		St = WrbRegDword(S, Params, WRB_CPF_READ_ONLY, &V, &Present, Why);
		if (!NT_SUCCESS(St)) {
			return St;
		}
		if (Present) {
			Cfg->ReadOnly = (UCHAR)V;
		}
		St = WrbRegDword(S, Params, WRB_CPF_MSGR_MODE, &V, &Present, Why);
		if (!NT_SUCCESS(St)) {
			return St;
		}
		if (Present) {
			Cfg->MsgrMode = (UCHAR)V;
		}
	}
	St = WrbRegDword(S, Params, WRB_CPF_BLOCK_SIZE, &V, &Present, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	if (Present) {
		Cfg->BlockSize = V;
	}
	St = WrbRegDword(S, Params, WRB_CPF_MAX_TRANSFER, &V, &Present, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	if (Present) {
		Cfg->MaxTransfer = V;
	}
	St = WrbRegDword(S, Params, WRB_CPF_OPEN_TIMEOUT, &V, &Present, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	if (Present) {
		Cfg->OpenTimeoutMs = V;
	}
	St = WrbRegDword(S, Params, WRB_CPF_IO_TIMEOUT, &V, &Present, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	if (Present) {
		Cfg->IoTimeoutMs = V;
	}
	St = WrbRegDword(S, Params, WRB_CPF_ATTACH_WAIT, &V, &Present, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	if (Present) {
		Cfg->AttachWaitMs = V;
	}
	*Why = WrbCpBlockPair(Cfg->BlockSize, Cfg->MaxTransfer);
	return *Why != NULL ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
}

/* The load proper. Statuses: SUCCESS; OBJECT_NAME_NOT_FOUND = nothing configured (no Parameters key, Enable = 0, or none of
 * Monitors / User / Pool / Image set: the INF creates an empty Parameters key); INVALID_PARAMETER = a value is wrong or a required
 * one is missing; anything else is the registry's own status. */
static NTSTATUS WrbRegLoad(_Inout_ WRB_REG_SCRATCH *S, _In_ PCUNICODE_STRING ServiceKey, _Inout_ WRB_CONFIG *Cfg,
			   _Outptr_result_maybenull_ const char **Why)
{
	static const WRB_CP_ID Identity[4] = { WRB_CPF_MONITORS, WRB_CPF_USER, WRB_CPF_POOL, WRB_CPF_IMAGE };
	PCWSTR Params = S->PathParams;
	NTSTATUS St;
	BOOLEAN Present;
	BOOLEAN Have[4] = { FALSE, FALSE, FALSE, FALSE };
	SIZE_T Count = 0;
	SIZE_T i;

	if (!WrbRegPaths(S, ServiceKey)) {
		*Why = "the service key path is not usable";
		return STATUS_INVALID_PARAMETER;
	}
	St = WrbRegEnable(S, Params, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}

	/* The four values that say where the disk is. Read all four (a wrong one is an error whatever the others are), then decide. */
	St = WrbRegMonitors(S, Params, Cfg, &Have[0], Why);
	if (NT_SUCCESS(St)) {
		St = WrbRegName(S, Params, WRB_CPF_USER, Cfg->Cluster.user, sizeof(Cfg->Cluster.user), &Have[1], Why);
	}
	if (NT_SUCCESS(St)) {
		St = WrbRegName(S, Params, WRB_CPF_POOL, Cfg->Pool, sizeof(Cfg->Pool), &Have[2], Why);
	}
	if (NT_SUCCESS(St)) {
		St = WrbRegName(S, Params, WRB_CPF_IMAGE, Cfg->Image, sizeof(Cfg->Image), &Have[3], Why);
	}
	if (!NT_SUCCESS(St)) {
		return St;
	}
	for (i = 0; i < RTL_NUMBER_OF(Have); i++) {
		if (Have[i]) {
			Count++;
		}
	}
	if (Count == 0) {
		*Why = "not configured (no monitors, user, pool or image)";
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	for (i = 0; i < RTL_NUMBER_OF(Have); i++) {
		if (!Have[i]) {
			*Why = WrbCpField(Identity[i])->WhyMissing;
			return STATUS_INVALID_PARAMETER;
		}
	}

	/* Optional text values. */
	St = WrbRegName(S, Params, WRB_CPF_IMAGE_ID, Cfg->ImageId, sizeof(Cfg->ImageId), &Present, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	St = WrbRegName(S, Params, WRB_CPF_DATA_POOL, Cfg->DataPool, sizeof(Cfg->DataPool), &Present, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}

	/* Optional numbers: an absent one keeps the default WrbConfigDefaults set. */
	St = WrbRegOptions(S, Params, Cfg, TRUE, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}

	/* The key last: it is in memory for the shortest time and nothing after it can fail and leave it behind. */
	return WrbRegKey(S, Cfg, Why);
}

/* The overlay of a boot disk: the cluster identity came from the handoff table; the registry adds only how this machine reaches it (the options
 * of WrbRegOptions with Identity FALSE) and, when the table carries no key, the key (Parameters\\Secret\\Key: design 8.4, the owner's decision O1).
 * No Parameters key is not an error (the defaults stay). Enable = 0 is: the same "disabled" answer as the data disk gets. */
static NTSTATUS WrbRegOverlay(_Inout_ WRB_REG_SCRATCH *S, _In_ PCUNICODE_STRING ServiceKey, _Inout_ WRB_CONFIG *Cfg,
			      _Outptr_result_maybenull_ const char **Why)
{
	NTSTATUS St;

	if (!WrbRegPaths(S, ServiceKey)) {
		*Why = "the service key path is not usable";
		return STATUS_INVALID_PARAMETER;
	}
	St = WrbRegEnable(S, S->PathParams, Why);
	if (St == STATUS_OBJECT_NAME_NOT_FOUND && *Why == WrbWhyNoParams) {
		*Why = NULL;
		return STATUS_SUCCESS;
	}
	if (!NT_SUCCESS(St)) {
		return St;
	}
	St = WrbRegOptions(S, S->PathParams, Cfg, FALSE, Why);
	if (!NT_SUCCESS(St)) {
		return St;
	}
	if ((Cfg->Flags & WRB_CF_KEY_PRESENT) == 0) {
		St = WrbRegKey(S, Cfg, Why);
		if (St == STATUS_INVALID_PARAMETER && *Why == WrbCpField(WRB_CPF_KEY)->WhyMissing) {
			*Why = NULL; /* no key anywhere: WrbConfigValidate says so, with the core's own status */
			return STATUS_SUCCESS;
		}
		return St;
	}
	return STATUS_SUCCESS;
}

_Use_decl_annotations_ NTSTATUS WrbConfigLoadRegistry(PCUNICODE_STRING ServiceKey, WRB_CONFIG *Cfg, const char **Why)
{
	WRB_REG_SCRATCH *S;
	NTSTATUS St;

	WrbConfigDefaults(Cfg);
	*Why = NULL;
	if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
		*Why = "the configuration can only be read at PASSIVE_LEVEL";
		return STATUS_INVALID_DEVICE_STATE;
	}

	S = (WRB_REG_SCRATCH *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*S), WRB_TAG_MISC); /* attach time; zeroed */
	if (S == NULL) {
		*Why = "out of memory reading the configuration";
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	St = WrbRegLoad(S, ServiceKey, Cfg, Why);

	RtlSecureZeroMemory(S, sizeof(*S)); /* the key's copies are already gone (WrbRegKey); this is the rest of the text */
	ExFreePoolWithTag(S, WRB_TAG_MISC);

	if (!NT_SUCCESS(St)) {
		WrbConfigWipe(Cfg); /* half a configuration (and maybe half a key) is not handed back */
	}
	return St;
}

_Use_decl_annotations_ NTSTATUS WrbConfigLoadOverlay(PCUNICODE_STRING ServiceKey, WRB_CONFIG *Cfg, const char **Why)
{
	WRB_REG_SCRATCH *S;
	NTSTATUS St;

	*Why = NULL;
	if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
		*Why = "the configuration can only be read at PASSIVE_LEVEL";
		return STATUS_INVALID_DEVICE_STATE;
	}
	S = (WRB_REG_SCRATCH *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*S), WRB_TAG_MISC);
	if (S == NULL) {
		*Why = "out of memory reading the configuration";
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	St = WrbRegOverlay(S, ServiceKey, Cfg, Why);
	RtlSecureZeroMemory(S, sizeof(*S));
	ExFreePoolWithTag(S, WRB_TAG_MISC);
	return St; /* on failure the caller wipes *Cfg: it holds the key of the table */
}
