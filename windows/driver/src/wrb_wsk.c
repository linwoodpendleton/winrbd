/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_wsk.c - the WSK transport shim: the core's sockets on Winsock Kernel (design section 5).
 *
 * Two halves. The driver-wide half (WskRegister, WskCaptureProviderNPI with a bounded wait, WskReleaseProviderNPI, WskDeregister) is
 * process state. The per-slot half is one WRB_WSK_SLOT per core connection slot: five preallocated IRPs (connect, send, receive, close, disconnect),
 * a receive staging buffer and a send ring with their MDLs built once. Every decision (what to do after a completion, when to cancel,
 * what to report to the core, how the ring moves, which errno) is made by the pure state machine in wrb_wsk_slot.c, which has a host
 * test; this file only executes those decisions with WSK calls.
 *
 * Threads and IRQL:
 *   - EVERY WSK call, every IRP reuse and every wr_conn_* call is made by the engine thread at PASSIVE_LEVEL (Action, Pump, Destroy).
 *   - A completion routine (<= DISPATCH_LEVEL, any thread) records {status, information}, publishes the slot's "done" bit with an
 *     interlocked operation, sets the wake event and returns STATUS_MORE_PROCESSING_REQUIRED. It calls no WSK function, touches no
 *     core state and frees nothing [MS: using-irps-with-winsock-kernel-functions].
 *   - Nothing is allocated after WrbWskCreate: the pool, the IRPs and the MDLs are made there and only there.
 *
 * Boot-start: WSK is the only network API used (netio.sys). Whether the WSK subsystem is up at the point a boot-start driver needs it is
 * not answered by any Microsoft page (design 5.1); the engine therefore retries WrbWskStartup on its own thread (WrbWskStartupWait).
 *
 * What the shim never does: log an address, a key or a byte of the wire (only numbers: slot index, status, a count).
 */
#include "wrb_wsk.h"
#include "wrb_log.h"

/* The pure file spells the NTSTATUS values it maps; the compiler checks every one against the header's constant. */
C_ASSERT((NTSTATUS)WRB_NTS_SUCCESS == STATUS_SUCCESS);
C_ASSERT((NTSTATUS)WRB_NTS_TIMEOUT == STATUS_TIMEOUT);
C_ASSERT((NTSTATUS)WRB_NTS_CANCELLED == STATUS_CANCELLED);
C_ASSERT((NTSTATUS)WRB_NTS_IO_TIMEOUT == STATUS_IO_TIMEOUT);
C_ASSERT((NTSTATUS)WRB_NTS_FILE_FORCED_CLOSED == STATUS_FILE_FORCED_CLOSED);
C_ASSERT((NTSTATUS)WRB_NTS_INSUFFICIENT_RESOURCES == STATUS_INSUFFICIENT_RESOURCES);
C_ASSERT((NTSTATUS)WRB_NTS_DEVICE_NOT_READY == STATUS_DEVICE_NOT_READY);
C_ASSERT((NTSTATUS)WRB_NTS_LOCAL_DISCONNECT == STATUS_LOCAL_DISCONNECT);
C_ASSERT((NTSTATUS)WRB_NTS_REMOTE_DISCONNECT == STATUS_REMOTE_DISCONNECT);
C_ASSERT((NTSTATUS)WRB_NTS_CONNECTION_DISCONNECTED == STATUS_CONNECTION_DISCONNECTED);
C_ASSERT((NTSTATUS)WRB_NTS_CONNECTION_RESET == STATUS_CONNECTION_RESET);
C_ASSERT((NTSTATUS)WRB_NTS_CONNECTION_REFUSED == STATUS_CONNECTION_REFUSED);
C_ASSERT((NTSTATUS)WRB_NTS_NETWORK_UNREACHABLE == STATUS_NETWORK_UNREACHABLE);
C_ASSERT((NTSTATUS)WRB_NTS_HOST_UNREACHABLE == STATUS_HOST_UNREACHABLE);
C_ASSERT((NTSTATUS)WRB_NTS_CONNECTION_ABORTED == STATUS_CONNECTION_ABORTED);

/* ---- driver-wide state ---------------------------------------------------------------------------------------------------------- */

/*
 * WskRegister's dispatch table and registration object: they must stay resident while the client is registered, so they are
 * driver globals. The core has no globals (a gate checks it); this file is the driver, and these are written at startup and shutdown
 * by the engine thread only.
 */
static const WSK_CLIENT_DISPATCH WrbWskDispatch = { MAKE_WSK_VERSION(1, 0), 0, NULL };
static WSK_REGISTRATION WrbWskRegistration;
static WSK_PROVIDER_NPI WrbWskProvider;
static BOOLEAN WrbWskRegistered;
static BOOLEAN WrbWskCaptured;

#define WRB_WSK_SLOT_LIMIT 1024u
#define WRB_WSK_STAGE_MIN 4096u
#define WRB_WSK_STAGE_MAX (16u * 1024u * 1024u)
#define WRB_WSK_STARTUP_SLICE_DEFAULT_MS 250u
#define WRB_WSK_STARTUP_PAUSE_MS 20u
#define WRB_WSK_SETTLE_POLL_MS 1u       /* Destroy polls the count of completion routines still running (5.3) */
#define WRB_WSK_SETTLE_MAX_MS 1000u     /* ... for at most this long, then the shim is kept (quarantine) rather than freed under them */
#define WRB_WSK_TOTAL_MAX (256ull * 1024ull * 1024ull) /* all staging buffers of one shim together: non-paged memory is not unlimited */
#define WRB_WSK_WAIT_SLICE_MS 50u

/* Phase 4 part A: the boot timeline of the network (docs/design/windows-driver.md 27.4). Each of these lines is logged once per driver load. */
static LONG WrbWskLoggedNotReady;
/* The connect results in the log (the boot timeline of the network, design 27.4, 29.3): one line when the status differs from the status of the line before
 * (and the first one), at most WRB_WSK_CONNECT_LOG_MAX lines per shim. The counters live in the WRB_WSK instance (one pump thread per instance). */
#define WRB_WSK_CONNECT_LOG_MAX 40

static ULONGLONG WrbWskNowMs(VOID)
{
	return KeQueryInterruptTime() / 10000ull; /* 100 ns units */
}

static VOID WrbWskSleepMs(ULONG Ms)
{
	LARGE_INTEGER Interval;

	Interval.QuadPart = -(LONGLONG)Ms * 10000;
	(VOID)KeDelayExecutionThread(KernelMode, FALSE, &Interval);
}

_Use_decl_annotations_ NTSTATUS WrbWskStartup(ULONG TimeoutMs)
{
	WSK_CLIENT_NPI ClientNpi;
	NTSTATUS Status;

	WRB_ASSERT_PASSIVE();

	if (WrbWskCaptured) {
		return STATUS_SUCCESS;
	}
	if (!WrbWskRegistered) {
		ClientNpi.ClientContext = NULL;
		ClientNpi.Dispatch = &WrbWskDispatch;
		Status = WskRegister(&ClientNpi, &WrbWskRegistration);
		if (!NT_SUCCESS(Status)) {
			WRB_LOG_ERROR("WskRegister failed: 0x%08x\n", Status);
			return Status;
		}
		WrbWskRegistered = TRUE;
	}
	Status = WskCaptureProviderNPI(&WrbWskRegistration, TimeoutMs, &WrbWskProvider);
	if (!NT_SUCCESS(Status)) {
		/* STATUS_DEVICE_NOT_READY: the subsystem is not up yet. The caller retries; the registration stays. */
		if (Status == STATUS_DEVICE_NOT_READY && InterlockedExchange(&WrbWskLoggedNotReady, 1) == 0) {
			WRB_LOG_INFO("WSK: provider not ready yet, retrying\n");
		}
		return Status;
	}
	WrbWskCaptured = TRUE;
	WRB_LOG_INFO("WSK: provider captured\n");
	return STATUS_SUCCESS;
}

_Use_decl_annotations_ NTSTATUS WrbWskStartupWait(ULONG TotalMs, ULONG SliceMs, PKEVENT Stop)
{
	ULONGLONG Start = WrbWskNowMs();
	NTSTATUS Status;

	WRB_ASSERT_PASSIVE();

	if (SliceMs == 0) {
		SliceMs = WRB_WSK_STARTUP_SLICE_DEFAULT_MS;
	}
	for (;;) {
		Status = WrbWskStartup(SliceMs);
		if (Status != STATUS_DEVICE_NOT_READY) {
			return Status; /* success, or a failure that waiting does not cure */
		}
		if (Stop != NULL && KeReadStateEvent(Stop) != 0) {
			return STATUS_CANCELLED;
		}
		if (TotalMs != 0 && WrbWskNowMs() - Start >= TotalMs) {
			return STATUS_DEVICE_NOT_READY;
		}
		WrbWskSleepMs(WRB_WSK_STARTUP_PAUSE_MS); /* a provider that answers NOT_READY at once must not make this a spin */
	}
}

_Use_decl_annotations_ VOID WrbWskShutdown(VOID)
{
	WRB_ASSERT_PASSIVE();

	if (WrbWskCaptured) {
		WskReleaseProviderNPI(&WrbWskRegistration);
		WrbWskCaptured = FALSE;
	}
	if (WrbWskRegistered) {
		WskDeregister(&WrbWskRegistration);
		WrbWskRegistered = FALSE;
	}
}

/* ---- the per-slot objects ------------------------------------------------------------------------------------------------------- */

/* The IRP of kind K is Op[index(K)]; the same bit K is what the completion routine publishes in DoneMask. */
#define WRB_OP_CONNECT 0
#define WRB_OP_SEND 1
#define WRB_OP_RECV 2
#define WRB_OP_CLOSE 3
#define WRB_OP_DISC 4
#define WRB_OP_COUNT 5

typedef struct WRB_WSK_OP {
	struct WRB_WSK_SLOT *Slot;
	ULONG Kind;                 /* WRB_K_* */
	PIRP Irp;
	volatile NTSTATUS Status;   /* written by the completion routine, read by the engine after it saw the done bit */
	volatile ULONG_PTR Info;
} WRB_WSK_OP;

typedef struct DECLSPEC_ALIGN(MEMORY_ALLOCATION_ALIGNMENT) WRB_WSK_SLOT {
	WRB_SLOT_SM Sm;             /* the pure state machine (engine thread only) */
	struct WRB_WSK *Owner;
	ULONG Index;
	volatile LONG DoneMask;     /* WRB_K_* bits published by the completion routines, consumed by the engine */
	PWSK_SOCKET Socket;         /* valid while Sm.HaveSocket */
	WRB_WSK_OP Op[WRB_OP_COUNT];
	PUCHAR Rx;                  /* staging buffer, page aligned, StageRx bytes, non-paged */
	PMDL RxMdl;
	PUCHAR Tx;                  /* send ring, page aligned, StageTx bytes, non-paged */
	PMDL TxMdl;
	WSK_BUF RxBuf;              /* the WSK_BUFs live here, not on the stack: WSK may read them until the IRP completes */
	WSK_BUF TxBuf;
	BOOLEAN ConnectBound;       /* the connect in flight was made with the table's local address */
	SOCKADDR_INET Local;        /* the socket addresses of the connect: kept until its IRP completes */
	SOCKADDR_INET Remote;
	wr_conn_id RefusedId;       /* a CONNECT refused because the slot was busy: answered by the next pump */
} WRB_WSK_SLOT;

struct WRB_WSK {
	ULONG Slots;
	ULONG StageRx;
	ULONG StageTx;
	volatile PKEVENT Wake;      /* the engine's event; swapped to Parking before teardown */
	volatile LONG Active;       /* completion routines between their entry and their last access to this structure */
	KEVENT Parking;             /* what the completions of a closing shim signal, and what Destroy waits on */
	BOOLEAN Faulted;
	NTSTATUS FaultStatus;
	ULONG AllowCount;
	wr_addr Allow[WRB_SLOT_ALLOW_MAX];
	LONG ConnLines;             /* connect lines logged (cap WRB_WSK_CONNECT_LOG_MAX) */
	LONG ConnSeen;              /* connects completed */
	LONG ConnRun;               /* connects since the last line that had the status of that line, the line's own connect included */
	NTSTATUS ConnLast;          /* the status of the last line */
	WRB_BIND_POLICY Bind;       /* bind IPv4 connects to LocalIpv4 (WRB_WSK_PARAMS) until the policy gives it up (wrb_wsk_slot.h) */
	UCHAR LocalIpv4[4];
	WRB_WSK_SLOT *Slot;         /* array of Slots entries, in the same allocation, after this header */
};

static ULONG WrbWskOpIndex(ULONG Kind)
{
	switch (Kind) {
	case WRB_K_CONNECT:
		return WRB_OP_CONNECT;
	case WRB_K_SEND:
		return WRB_OP_SEND;
	case WRB_K_RECV:
		return WRB_OP_RECV;
	case WRB_K_DISC:
		return WRB_OP_DISC;
	default:
		return WRB_OP_CLOSE;
	}
}

/*
 * The completion routine of all five kinds (<= DISPATCH_LEVEL). The order is the contract of 5.2: result first, then the done bit
 * (interlocked: a full barrier, so the engine that sees the bit sees the result), then the wake. The wake event is read BEFORE the bit
 * is published, and the routine is counted in WRB_WSK.Active from its first access to its last: the moment the bit is visible the
 * engine may consume it and run Destroy, but Destroy frees nothing (and returns the engine's event to the caller) until the count is
 * zero again. The count is raised before the bit is published, so a Destroy that has seen every IRP quiet cannot have missed a routine
 * that is still using the structure. (A fixed sleep instead of the count would be a race that a routine preempted at DISPATCH_LEVEL for
 * longer than the sleep would lose, with a write into freed memory as the result.)
 */
static IO_COMPLETION_ROUTINE WrbWskCompletion;

_Use_decl_annotations_ static NTSTATUS WrbWskCompletion(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
	WRB_WSK_OP *Op = (WRB_WSK_OP *)Context;
	WRB_WSK_SLOT *Slot;
	WRB_WSK *Owner;
	PKEVENT Wake;

	UNREFERENCED_PARAMETER(DeviceObject);

	if (Op == NULL) {
		return STATUS_MORE_PROCESSING_REQUIRED; /* the context is declared optional; ours is never NULL */
	}
	Slot = Op->Slot;
	Owner = Slot->Owner;
	(VOID)InterlockedIncrement(&Owner->Active); /* the IRP is not published yet, so Owner is alive */
	Op->Status = Irp->IoStatus.Status;
	Op->Info = Irp->IoStatus.Information;
	Wake = (PKEVENT)InterlockedCompareExchangePointer((PVOID volatile *)&Owner->Wake, NULL, NULL);
	(VOID)InterlockedOr(&Slot->DoneMask, (LONG)Op->Kind);
	(VOID)KeSetEvent(Wake, IO_NO_INCREMENT, FALSE);
	(VOID)InterlockedDecrement(&Owner->Active); /* the last access: Destroy may free everything from here on */
	return STATUS_MORE_PROCESSING_REQUIRED;
}

/* Reinitialise the IRP of a kind for its next use and record that it is posted. The IRP is completed by WSK whatever the call returns
 * [MS: nc-wsk-pfn_wsk_socket_connect, nc-wsk-pfn_wsk_close_socket: "Other status codes: an error occurred. The IRP will be completed with failure
 * status."], so the return value of a WSK call is deliberately not looked at: the completion is the only source of truth. */
static VOID WrbWskArm(WRB_WSK_SLOT *Slot, ULONG Kind)
{
	WRB_WSK_OP *Op = &Slot->Op[WrbWskOpIndex(Kind)];

	IoReuseIrp(Op->Irp, STATUS_UNSUCCESSFUL);
	IoSetCompletionRoutine(Op->Irp, WrbWskCompletion, Op, TRUE, TRUE, TRUE);
	WrbSlotPosted(&Slot->Sm, Kind);
}

/* ---- creation and destruction --------------------------------------------------------------------------------------------------- */

static VOID WrbWskFreeSlot(WRB_WSK_SLOT *Slot, ULONG StageRx, ULONG StageTx)
{
	ULONG i;

	for (i = 0; i < WRB_OP_COUNT; i++) {
		if (Slot->Op[i].Irp != NULL) {
			IoFreeIrp(Slot->Op[i].Irp);
			Slot->Op[i].Irp = NULL;
		}
	}
	if (Slot->RxMdl != NULL) {
		IoFreeMdl(Slot->RxMdl);
		Slot->RxMdl = NULL;
	}
	if (Slot->TxMdl != NULL) {
		IoFreeMdl(Slot->TxMdl);
		Slot->TxMdl = NULL;
	}
	if (Slot->Rx != NULL) {
		RtlSecureZeroMemory(Slot->Rx, StageRx); /* the bytes of the wire */
		ExFreePoolWithTag(Slot->Rx, WRB_TAG_STAGE);
		Slot->Rx = NULL;
	}
	if (Slot->Tx != NULL) {
		RtlSecureZeroMemory(Slot->Tx, StageTx);
		ExFreePoolWithTag(Slot->Tx, WRB_TAG_STAGE);
		Slot->Tx = NULL;
	}
}

static NTSTATUS WrbWskBuildSlot(WRB_WSK *Wsk, ULONG Index)
{
	WRB_WSK_SLOT *Slot = &Wsk->Slot[Index];
	ULONG i;
	static const ULONG Kinds[WRB_OP_COUNT] = { WRB_K_CONNECT, WRB_K_SEND, WRB_K_RECV, WRB_K_CLOSE, WRB_K_DISC };

	Slot->Owner = Wsk;
	Slot->Index = Index;
	WrbSlotInit(&Slot->Sm, Wsk->StageRx, Wsk->StageTx);

	Slot->Rx = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, Wsk->StageRx, WRB_TAG_STAGE);
	Slot->Tx = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, Wsk->StageTx, WRB_TAG_STAGE);
	if (Slot->Rx == NULL || Slot->Tx == NULL) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	/* A pool block of a page or more starts on a page boundary, so WSK_BUF.Offset is a plain offset into the buffer (no MDL byte offset). */
	if (((ULONG_PTR)Slot->Rx & (PAGE_SIZE - 1)) != 0 || ((ULONG_PTR)Slot->Tx & (PAGE_SIZE - 1)) != 0) {
		return STATUS_INTERNAL_ERROR;
	}
	Slot->RxMdl = IoAllocateMdl(Slot->Rx, Wsk->StageRx, FALSE, FALSE, NULL);
	Slot->TxMdl = IoAllocateMdl(Slot->Tx, Wsk->StageTx, FALSE, FALSE, NULL);
	if (Slot->RxMdl == NULL || Slot->TxMdl == NULL) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	MmBuildMdlForNonPagedPool(Slot->RxMdl);
	MmBuildMdlForNonPagedPool(Slot->TxMdl);
	for (i = 0; i < WRB_OP_COUNT; i++) {
		Slot->Op[i].Slot = Slot;
		Slot->Op[i].Kind = Kinds[i];
		Slot->Op[i].Irp = IoAllocateIrp(1, FALSE);
		if (Slot->Op[i].Irp == NULL) {
			return STATUS_INSUFFICIENT_RESOURCES;
		}
	}
	return STATUS_SUCCESS;
}

static ULONG WrbWskRoundStage(ULONG Bytes)
{
	return (Bytes + (PAGE_SIZE - 1)) & ~(ULONG)(PAGE_SIZE - 1);
}

_Use_decl_annotations_ NTSTATUS WrbWskCreate(const WRB_WSK_PARAMS *Params, WRB_WSK **Out)
{
	WRB_WSK *Wsk;
	SIZE_T Bytes;
	ULONG i;
	NTSTATUS Status;

	WRB_ASSERT_PASSIVE();
	*Out = NULL;

	if (Params == NULL || Params->Wake == NULL || Params->Slots == 0 || Params->Slots > WRB_WSK_SLOT_LIMIT ||
	    Params->StageRxBytes < WRB_WSK_STAGE_MIN || Params->StageRxBytes > WRB_WSK_STAGE_MAX ||
	    Params->StageTxBytes < WRB_WSK_STAGE_MIN || Params->StageTxBytes > WRB_WSK_STAGE_MAX ||
	    Params->AllowCount > WRB_SLOT_ALLOW_MAX || (Params->AllowCount != 0 && Params->Allow == NULL)) {
		return STATUS_INVALID_PARAMETER;
	}
	if ((ULONGLONG)Params->Slots * ((ULONGLONG)WrbWskRoundStage(Params->StageRxBytes) + WrbWskRoundStage(Params->StageTxBytes)) >
	    WRB_WSK_TOTAL_MAX) {
		return STATUS_INVALID_PARAMETER; /* slots x (receive + send staging) over the cap: a configuration error, not something to try */
	}
	Status = RtlSizeTMult(Params->Slots, sizeof(WRB_WSK_SLOT), &Bytes);
	if (NT_SUCCESS(Status)) {
		Status = RtlSizeTAdd(Bytes, sizeof(WRB_WSK) + MEMORY_ALLOCATION_ALIGNMENT, &Bytes);
	}
	if (!NT_SUCCESS(Status)) {
		return STATUS_INTEGER_OVERFLOW;
	}
	Wsk = (WRB_WSK *)ExAllocatePool2(POOL_FLAG_NON_PAGED, Bytes, WRB_TAG_MISC);
	if (Wsk == NULL) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	Wsk->Slots = Params->Slots;
	Wsk->StageRx = WrbWskRoundStage(Params->StageRxBytes);
	Wsk->StageTx = WrbWskRoundStage(Params->StageTxBytes);
	Wsk->Wake = Params->Wake;
	KeInitializeEvent(&Wsk->Parking, SynchronizationEvent, FALSE);
	WrbBindInit(&Wsk->Bind, Params->HaveLocalIpv4, WrbWskNowMs()); /* the grace of the bound address counts from the adapter's start (design 30.2) */
	RtlCopyMemory(Wsk->LocalIpv4, Params->LocalIpv4, sizeof(Wsk->LocalIpv4));
	Wsk->AllowCount = Params->AllowCount;
	for (i = 0; i < Params->AllowCount; i++) {
		Wsk->Allow[i] = Params->Allow[i];
	}
	/* The slot array follows the header, at the alignment the slot type needs. */
	Wsk->Slot = (WRB_WSK_SLOT *)(((ULONG_PTR)(Wsk + 1) + (MEMORY_ALLOCATION_ALIGNMENT - 1)) & ~(ULONG_PTR)(MEMORY_ALLOCATION_ALIGNMENT - 1));

	for (i = 0; i < Wsk->Slots; i++) {
		Status = WrbWskBuildSlot(Wsk, i);
		if (!NT_SUCCESS(Status)) {
			ULONG k;

			for (k = 0; k <= i; k++) {
				WrbWskFreeSlot(&Wsk->Slot[k], Wsk->StageRx, Wsk->StageTx);
			}
			ExFreePoolWithTag(Wsk, WRB_TAG_MISC);
			WRB_LOG_ERROR("WSK shim: preallocation failed: 0x%08x\n", Status);
			return Status;
		}
	}
	*Out = Wsk;
	return STATUS_SUCCESS;
}

/* ---- WSK calls (engine thread, PASSIVE_LEVEL) ------------------------------------------------------------------------------------- */

static VOID WrbWskPostConnect(WRB_WSK_SLOT *Slot)
{
	WrbWskArm(Slot, WRB_K_CONNECT);
	(VOID)WrbWskProvider.Dispatch->WskSocketConnect(WrbWskProvider.Client, SOCK_STREAM, IPPROTO_TCP, (PSOCKADDR)&Slot->Local,
							(PSOCKADDR)&Slot->Remote, 0, NULL, NULL, NULL, NULL, NULL,
							Slot->Op[WRB_OP_CONNECT].Irp);
}

static VOID WrbWskPostClose(WRB_WSK_SLOT *Slot)
{
	PWSK_PROVIDER_BASIC_DISPATCH Dispatch = (PWSK_PROVIDER_BASIC_DISPATCH)Slot->Socket->Dispatch;

	WrbWskArm(Slot, WRB_K_CLOSE);
	(VOID)Dispatch->WskCloseSocket(Slot->Socket, Slot->Op[WRB_OP_CLOSE].Irp);
}

/* A polite close (design 5.6): our FIN, graceful, no data. The IRP is completed by WSK whatever the call returns. */
static VOID WrbWskPostDisconnect(WRB_WSK_SLOT *Slot)
{
	PWSK_PROVIDER_CONNECTION_DISPATCH Dispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)Slot->Socket->Dispatch;

	WrbWskArm(Slot, WRB_K_DISC);
	(VOID)Dispatch->WskDisconnect(Slot->Socket, NULL, 0, Slot->Op[WRB_OP_DISC].Irp);
}

static VOID WrbWskPostRecv(WRB_WSK_SLOT *Slot, ULONG Length)
{
	PWSK_PROVIDER_CONNECTION_DISPATCH Dispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)Slot->Socket->Dispatch;

	Slot->RxBuf.Mdl = Slot->RxMdl;
	Slot->RxBuf.Offset = 0;
	Slot->RxBuf.Length = Length;
	WrbWskArm(Slot, WRB_K_RECV);
	WrbSlotRecvPosted(&Slot->Sm, Length);
	(VOID)Dispatch->WskReceive(Slot->Socket, &Slot->RxBuf, 0, Slot->Op[WRB_OP_RECV].Irp);
}

static VOID WrbWskPostSend(WRB_WSK_SLOT *Slot, ULONG Offset, ULONG Length)
{
	PWSK_PROVIDER_CONNECTION_DISPATCH Dispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)Slot->Socket->Dispatch;

	Slot->TxBuf.Mdl = Slot->TxMdl;
	Slot->TxBuf.Offset = Offset;
	Slot->TxBuf.Length = Length;
	WrbWskArm(Slot, WRB_K_SEND);
	WrbSlotSendPosted(&Slot->Sm, Length);
	(VOID)Dispatch->WskSend(Slot->Socket, &Slot->TxBuf, WSK_FLAG_NODELAY, Slot->Op[WRB_OP_SEND].Irp);
}

/* ---- one slot, one pass ------------------------------------------------------------------------------------------------------------- */

/* Consume the completions that are published for IRPs that are in flight. TRUE when at least one was consumed. */
static BOOLEAN WrbWskReap(WRB_WSK_SLOT *Slot, wr_client *Client, ULONGLONG NowMs, BOOLEAN *Progress)
{
	LONG Done = InterlockedOr(&Slot->DoneMask, 0); /* an interlocked read: the barrier that pairs with the completion routine's */
	BOOLEAN Any = FALSE;

	if ((Done & (LONG)WRB_K_CONNECT) != 0 && (Slot->Sm.Inflight & WRB_K_CONNECT) != 0) {
		WRB_WSK_OP *Op = &Slot->Op[WRB_OP_CONNECT];
		NTSTATUS Status = Op->Status;
		ULONG_PTR Info = Op->Info;
		WRB_CONNECT_RESULT R;
		WRB_BIND_CLASS BindClass;
		WRB_WSK *Wsk;

		(VOID)InterlockedAnd(&Slot->DoneMask, ~(LONG)WRB_K_CONNECT);
		if (NT_SUCCESS(Status) && Status != STATUS_TIMEOUT && Info == 0) {
			Status = STATUS_UNSUCCESSFUL; /* a success without a socket would be dereferenced by the next receive: a provider fault, a failed connect */
		}
		/* What the completion says about the table's address: only the stack's own refusal of the local address counts against it; a refusal, a time-out,
		 * an unreachable network, a reset or a connect the slot cancelled say nothing about it (owner decision of 2026-12-16, design 31.3). */
		BindClass = WrbBindClassify((int32_t)Status);
		R = WrbSlotConnectDone(&Slot->Sm, Status, NowMs);
		Wsk = Slot->Owner;
		Wsk->ConnSeen++;
		if (Wsk->ConnSeen == 1 || Status != Wsk->ConnLast) {
			if (Wsk->ConnLines < WRB_WSK_CONNECT_LOG_MAX) {
				Wsk->ConnLines++;
				if (Wsk->ConnSeen == 1) {
					WRB_LOG_INFO("WSK: connect 1 finished, status 0x%08x\n", (ULONG)Status);
				} else {
					WRB_LOG_INFO("WSK: connect %ld finished, status 0x%08x (after %ld connects with status 0x%08x)\n", Wsk->ConnSeen, (ULONG)Status,
						     Wsk->ConnRun, (ULONG)Wsk->ConnLast);
				}
			}
			Wsk->ConnLast = Status;
			Wsk->ConnRun = 1;
		} else {
			Wsk->ConnRun++;
		}
		/* The table's address is given up after WRB_BIND_FALLBACK_FAILS address failures in a row, counted only from WRB_BIND_GRACE_MS after the adapter's start
		 * (owner decisions of 2026-12-15 and 2026-12-16, design 29.5, 30.2, 31.3): once, no address in the line. The lab serial sink formats into 512 bytes (time stamp and
		 * prefix included; 192 until design 31.6) and replaces a longer line by "(log line too long)": keep this one short anyway (the first version of the rule's line was 216 bytes and was lost in a run). */
		if (BindClass != WRB_BC_IGNORE && WrbBindNoteConnect(&Wsk->Bind, Slot->ConnectBound, BindClass == WRB_BC_OK, NowMs)) {
			WRB_LOG_WARN("WSK: %lu bound connects in a row refused as an unusable local address (last status 0x%08x): from now on connects use the wildcard local address\n",
				     (ULONG)WRB_BIND_FALLBACK_FAILS, (ULONG)Status);
		}
		Slot->ConnectBound = FALSE;
		if (Slot->Sm.HaveSocket) {
			Slot->Socket = (PWSK_SOCKET)Info; /* IoStatus.Information is the socket on success [MS: nc-wsk-pfn_wsk_socket_connect] */
		}
		if (R == WRB_CR_UP && Client != NULL) {
			wr_conn_connected(Client, Slot->Sm.Id);
			*Progress = TRUE;
		}
		Any = TRUE;
	}
	if ((Done & (LONG)WRB_K_RECV) != 0 && (Slot->Sm.Inflight & WRB_K_RECV) != 0) {
		WRB_WSK_OP *Op = &Slot->Op[WRB_OP_RECV];
		NTSTATUS Status = Op->Status;
		ULONG_PTR Info = Op->Info;

		(VOID)InterlockedAnd(&Slot->DoneMask, ~(LONG)WRB_K_RECV);
		/* The byte count is network-controlled: the pure machine checks it against the length that was posted before it becomes an index. */
		if (WrbSlotRecvDone(&Slot->Sm, Status, (ULONGLONG)Info, NowMs) == WRB_RR_FAULT) {
			WRB_LOG_WARN("WSK slot %lu: receive completed with more bytes than posted\n", Slot->Index);
		}
		Any = TRUE;
	}
	if ((Done & (LONG)WRB_K_SEND) != 0 && (Slot->Sm.Inflight & WRB_K_SEND) != 0) {
		WRB_WSK_OP *Op = &Slot->Op[WRB_OP_SEND];
		NTSTATUS Status = Op->Status;
		ULONG_PTR Info = Op->Info;

		(VOID)InterlockedAnd(&Slot->DoneMask, ~(LONG)WRB_K_SEND);
		if (WrbSlotSendDone(&Slot->Sm, Status, (ULONGLONG)Info, NowMs) == WRB_SR_FAULT) {
			WRB_LOG_WARN("WSK slot %lu: send completed with zero or too many bytes\n", Slot->Index);
		}
		Any = TRUE;
	}
	if ((Done & (LONG)WRB_K_DISC) != 0 && (Slot->Sm.Inflight & WRB_K_DISC) != 0) {
		NTSTATUS Status = Slot->Op[WRB_OP_DISC].Status;

		(VOID)InterlockedAnd(&Slot->DoneMask, ~(LONG)WRB_K_DISC);
		WrbSlotDiscDone(&Slot->Sm, Status);
		Any = TRUE;
	}
	if ((Done & (LONG)WRB_K_CLOSE) != 0 && (Slot->Sm.Inflight & WRB_K_CLOSE) != 0) {
		(VOID)InterlockedAnd(&Slot->DoneMask, ~(LONG)WRB_K_CLOSE);
		WrbSlotCloseDone(&Slot->Sm);
		Slot->Socket = NULL; /* the socket object is gone, whatever the status of the close was */
		Any = TRUE;
	}
	return Any;
}

/* The slot is quiet and the core is told (when there is a core): the slot is free again. */
static VOID WrbWskRelease(WRB_WSK *Wsk, WRB_WSK_SLOT *Slot, wr_client *Client)
{
	if (Client != NULL) {
		wr_conn_closed(Client, Slot->Sm.Id, Slot->Sm.Err);
	}
	/* The staged wire bytes and the ring go; the next connection starts from nothing. */
	RtlSecureZeroMemory(Slot->Rx, Wsk->StageRx);
	RtlSecureZeroMemory(Slot->Tx, Wsk->StageTx);
	NT_ASSERT(Slot->DoneMask == 0 && Slot->Socket == NULL);
	WrbSlotReported(&Slot->Sm);
}

/*
 * Everything that is not data movement: completions, cancel / close, the report, the deadlines. Returns FALSE when the slot was
 * quarantined (nothing more to do with it, ever), TRUE otherwise.
 */
static BOOLEAN WrbWskStep(WRB_WSK *Wsk, WRB_WSK_SLOT *Slot, wr_client *Client, ULONGLONG NowMs, BOOLEAN *Progress)
{
	ULONG Iter;

	for (Iter = 0; Iter < 8; Iter++) {
		BOOLEAN Did = WrbWskReap(Slot, Client, NowMs, Progress);

		switch (WrbSlotNextCmd(&Slot->Sm)) {
		case WRB_SC_CANCEL_CONNECT:
			(VOID)IoCancelIrp(Slot->Op[WRB_OP_CONNECT].Irp); /* a completed IRP is not affected; its completion is consumed as usual */
			WrbSlotCancelPosted(&Slot->Sm);
			Did = TRUE;
			break;
		case WRB_SC_CANCEL_DISC:
			(VOID)IoCancelIrp(Slot->Op[WRB_OP_DISC].Irp); /* a completed IRP is not affected; its completion is consumed as usual */
			WrbSlotCancelDiscPosted(&Slot->Sm);
			Did = TRUE;
			break;
		case WRB_SC_POST_CLOSE:
			WrbWskPostClose(Slot);
			Did = TRUE;
			break;
		case WRB_SC_POST_DISCONNECT:
			WrbWskPostDisconnect(Slot);
			Did = TRUE;
			break;
		case WRB_SC_POST_DRAIN:
			WrbWskPostRecv(Slot, Slot->Sm.RxSize); /* the staging buffer is empty while closing; what arrives is thrown away */
			Did = TRUE;
			break;
		case WRB_SC_REPORT:
			WrbWskRelease(Wsk, Slot, Client);
			*Progress = TRUE;
			return TRUE;
		default:
			break;
		}
		switch (WrbSlotDeadline(&Slot->Sm, NowMs)) {
		case WRB_DL_CONNECT_TIMEOUT:
			Did = TRUE; /* the cancel follows in the next iteration */
			break;
		case WRB_DL_POLITE_OVER:
			Did = TRUE; /* the close follows in the next iteration; it cancels whatever of the goodbye is still pending */
			break;
		case WRB_DL_CLOSE_STUCK:
			/* WSK did not complete its IRPs within the close deadline. Nothing of the slot can be freed (an IRP may still complete into it)
			 * and the driver has to stay in memory: the engine learns it through WrbWskFaulted. */
			Wsk->Faulted = TRUE;
			Wsk->FaultStatus = STATUS_IO_TIMEOUT;
			WRB_LOG_ERROR("WSK slot %lu: close did not complete in time, slot quarantined\n", Slot->Index);
			return FALSE;
		default:
			break;
		}
		if (!Did) {
			break;
		}
	}
	return TRUE;
}

/* Receive and transmit for a connected slot. */
static VOID WrbWskMoveData(WRB_WSK_SLOT *Slot, wr_client *Client, BOOLEAN *Progress)
{
	WRB_SLOT_SM *Sm = &Slot->Sm;
	uint32_t Len = 0;
	uint32_t Off = 0;

	if (Sm->State != WRB_SS_UP) {
		return;
	}
	/* Receive: staged bytes go into the core's window; a core that takes less is backpressure, and then no new receive is posted. */
	if (Client != NULL && WrbSlotRxPending(Sm) != 0) {
		SIZE_T Taken = wr_conn_rx_push(Client, Sm->Id, Slot->Rx + Sm->RxOff, WrbSlotRxPending(Sm));

		if (Taken != 0) {
			WrbSlotRxTaken(Sm, (ULONG)Taken);
			*Progress = TRUE;
		}
	}
	if (WrbSlotWantRecv(Sm, &Len)) {
		WrbWskPostRecv(Slot, Len);
	}
	/* Transmit: copy what the core has pending into the ring (its bytes are ours from then on, like a socket buffer), consume it at once,
	 * send one contiguous run. */
	if (Client != NULL && WrbSlotTxRoom(Sm) != 0) {
		wr_iov Iov[WRB_SLOT_MAX_IOV];
		SIZE_T N = wr_conn_tx_peek(Client, Sm->Id, Iov, WRB_SLOT_MAX_IOV);

		if (N > WRB_SLOT_MAX_IOV) {
			N = WRB_SLOT_MAX_IOV; /* the core answers at most what was asked; an index never comes from a return value unchecked */
		}
		if (N != 0) {
			ULONG Copied = WrbSlotTxCopyIn(Sm, Slot->Tx, Iov, (ULONG)N);

			if (Copied != 0) {
				wr_conn_tx_consume(Client, Sm->Id, Copied);
				*Progress = TRUE;
			}
		}
	}
	if (WrbSlotWantSend(Sm, &Off, &Len)) {
		WrbWskPostSend(Slot, Off, Len);
	}
}

_Use_decl_annotations_ ULONGLONG WrbWskPump(WRB_WSK *Wsk, wr_client *Client, ULONGLONG NowMs)
{
	ULONGLONG Next = WR_DEADLINE_NONE;
	BOOLEAN Progress = FALSE;
	ULONG i;

	WRB_ASSERT_PASSIVE();

	for (i = 0; i < Wsk->Slots; i++) {
		WRB_WSK_SLOT *Slot = &Wsk->Slot[i];
		ULONGLONG Wake;

		if (Slot->RefusedId != WR_CONN_NONE) {
			wr_conn_closed(Client, Slot->RefusedId, WRB_ERR_EBUSY);
			Slot->RefusedId = WR_CONN_NONE;
			Progress = TRUE;
		}
		if (Slot->Sm.State == WRB_SS_FREE || Slot->Sm.State == WRB_SS_QUARANTINED) {
			continue;
		}
		if (WrbWskStep(Wsk, Slot, Client, NowMs, &Progress)) {
			WrbWskMoveData(Slot, Client, &Progress);
		}
		Wake = WrbSlotWake(&Slot->Sm);
		if (Wake < Next) {
			Next = Wake;
		}
	}
	return Progress ? NowMs : Next;
}

_Use_decl_annotations_ BOOLEAN WrbWskFaulted(const WRB_WSK *Wsk, NTSTATUS *Status)
{
	if (Status != NULL) {
		*Status = Wsk->Faulted ? Wsk->FaultStatus : STATUS_SUCCESS;
	}
	return Wsk->Faulted;
}

/* ---- actions --------------------------------------------------------------------------------------------------------------------------- */

static VOID WrbWskFillAddresses(const WRB_WSK *Wsk, WRB_WSK_SLOT *Slot, const wr_addr *Addr)
{
	Slot->ConnectBound = FALSE;
	RtlZeroMemory(&Slot->Local, sizeof(Slot->Local));
	RtlZeroMemory(&Slot->Remote, sizeof(Slot->Remote));
	if (Addr->family == WR_AF_IPV4) {
		Slot->Local.Ipv4.sin_family = AF_INET; /* the wildcard (the stack picks the route), unless the loader's NIC address is known and not given up (design 28.4, 29.5) */
		if (WrbBindUse(&Wsk->Bind)) {
			RtlCopyMemory(&Slot->Local.Ipv4.sin_addr, Wsk->LocalIpv4, 4);
			Slot->ConnectBound = TRUE;
		}
		Slot->Remote.Ipv4.sin_family = AF_INET;
		Slot->Remote.Ipv4.sin_port = RtlUshortByteSwap(Addr->port);
		RtlCopyMemory(&Slot->Remote.Ipv4.sin_addr, Addr->ip, 4);
	} else {
		Slot->Local.Ipv6.sin6_family = AF_INET6;
		Slot->Remote.Ipv6.sin6_family = AF_INET6;
		Slot->Remote.Ipv6.sin6_port = RtlUshortByteSwap(Addr->port);
		RtlCopyMemory(&Slot->Remote.Ipv6.sin6_addr, Addr->ip, 16);
	}
}

static VOID WrbWskActionConnect(WRB_WSK *Wsk, WRB_WSK_SLOT *Slot, const wr_action *Action, ULONGLONG NowMs)
{
	WRB_ADDR_VERDICT Verdict;

	if (!WrbSlotBegin(&Slot->Sm, Action->conn, NowMs, Action->timeout_ms)) {
		/* The core never asks for a second connection on a slot it has not been told is free; answer it anyway (the pump reports it). */
		WRB_LOG_WARN("WSK slot %lu: CONNECT for a busy slot\n", Slot->Index);
		if (Slot->RefusedId == WR_CONN_NONE) {
			Slot->RefusedId = Action->conn;
		}
		return;
	}
	if (Wsk->Faulted || !WrbWskCaptured) {
		(VOID)WrbSlotBeginClose(&Slot->Sm, WRB_ERR_ENETDOWN, NowMs);
		return;
	}
	Verdict = WrbSlotAddrCheck(&Action->addr, Wsk->Allow, Wsk->AllowCount);
	if (Verdict != WRB_ADDR_OK) {
		WRB_LOG_WARN("WSK slot %lu: address refused by policy (%lu)\n", Slot->Index, (ULONG)Verdict);
		(VOID)WrbSlotBeginClose(&Slot->Sm, WrbSlotAddrErrno(Verdict), NowMs);
		return;
	}
	WrbWskFillAddresses(Wsk, Slot, &Action->addr);
	WrbWskPostConnect(Slot);
}

_Use_decl_annotations_ VOID WrbWskAction(WRB_WSK *Wsk, const wr_action *Action, ULONGLONG NowMs)
{
	WRB_WSK_SLOT *Slot;
	ULONG Low;

	WRB_ASSERT_PASSIVE();

	if (Action->kind != WR_ACT_CONNECT && Action->kind != WR_ACT_CLOSE) {
		return; /* WR_ACT_TX_READY: the pump looks at every connected slot */
	}
	Low = Action->conn & 0xffffu;
	if (Low == 0 || Low > Wsk->Slots) {
		WRB_LOG_ERROR("WSK: action for a slot that does not exist\n");
		return;
	}
	Slot = &Wsk->Slot[Low - 1];

	if (Action->kind == WR_ACT_CONNECT) {
		WrbWskActionConnect(Wsk, Slot, Action, NowMs);
		return;
	}
	/* CLOSE: only for the connection this slot serves (a stale id is not ours to close). */
	if (Slot->Sm.Id != Action->conn) {
		return;
	}
	if (WrbSlotBeginClose(&Slot->Sm, WRB_ERR_NONE, NowMs)) {
		/* The cancel or the close goes out now; the completions and the report come with the pump. */
		switch (WrbSlotNextCmd(&Slot->Sm)) {
		case WRB_SC_CANCEL_CONNECT:
			(VOID)IoCancelIrp(Slot->Op[WRB_OP_CONNECT].Irp);
			WrbSlotCancelPosted(&Slot->Sm);
			break;
		case WRB_SC_POST_CLOSE:
			WrbWskPostClose(Slot);
			break;
		default:
			break;
		}
	}
}

/* ---- destruction ------------------------------------------------------------------------------------------------------------------------- */

_Use_decl_annotations_ BOOLEAN WrbWskDestroy(WRB_WSK *Wsk)
{
	ULONGLONG Deadline;
	BOOLEAN Quarantined = FALSE;
	ULONG i;

	WRB_ASSERT_PASSIVE();

	/* From now on the completions signal the shim's own event: the engine's event may be freed as soon as this returns. */
	(VOID)InterlockedExchangePointer((PVOID volatile *)&Wsk->Wake, &Wsk->Parking);

	Deadline = WrbWskNowMs() + WRB_SLOT_POLITE_MS + WRB_SLOT_CLOSE_DEADLINE_MS;
	for (i = 0; i < Wsk->Slots; i++) {
		/* A detach says goodbye: every connected socket gets a graceful disconnect and a bounded wait for the peer's end before the close
		 * (design 5.6); a socket that is not connected yet is cancelled as before. */
		(VOID)WrbSlotBeginClosePolite(&Wsk->Slot[i].Sm, WRB_ERR_NONE, WrbWskNowMs(), WRB_SLOT_POLITE_MS);
	}
	for (;;) {
		BOOLEAN AllQuiet = TRUE;
		ULONGLONG Now = WrbWskNowMs();
		BOOLEAN Progress = FALSE;
		LARGE_INTEGER Timeout;

		for (i = 0; i < Wsk->Slots; i++) {
			WRB_WSK_SLOT *Slot = &Wsk->Slot[i];

			if (Slot->Sm.State == WRB_SS_FREE || Slot->Sm.State == WRB_SS_QUARANTINED) {
				continue;
			}
			(VOID)WrbWskStep(Wsk, Slot, NULL, Now, &Progress); /* no core to tell: Client is NULL */
			if (Slot->Sm.State == WRB_SS_QUARANTINED) {
				continue;
			}
			if (Slot->Sm.State != WRB_SS_FREE) {
				AllQuiet = FALSE;
			}
		}
		if (AllQuiet) {
			break;
		}
		if (Now >= Deadline) {
			/* Whatever is still not quiet is stuck for good: quarantine it (the per-slot deadline normally got there first). */
			for (i = 0; i < Wsk->Slots; i++) {
				if (Wsk->Slot[i].Sm.State == WRB_SS_CLOSING || Wsk->Slot[i].Sm.State == WRB_SS_CONNECTING) {
					Wsk->Slot[i].Sm.State = WRB_SS_QUARANTINED;
				}
			}
			break;
		}
		Timeout.QuadPart = -(LONGLONG)WRB_WSK_WAIT_SLICE_MS * 10000;
		(VOID)KeWaitForSingleObject(&Wsk->Parking, Executive, KernelMode, FALSE, &Timeout);
	}
	for (i = 0; i < Wsk->Slots; i++) {
		if (Wsk->Slot[i].Sm.State == WRB_SS_QUARANTINED) {
			Quarantined = TRUE;
		}
	}
	/* A completion routine that published its bit a moment ago may still be inside KeSetEvent: wait until none is running (bounded). If one
	 * is still there after the bound, the structure is kept like a quarantined one rather than freed under it. */
	Deadline = WrbWskNowMs() + WRB_WSK_SETTLE_MAX_MS;
	while (InterlockedCompareExchange(&Wsk->Active, 0, 0) != 0 && WrbWskNowMs() < Deadline) {
		WrbWskSleepMs(WRB_WSK_SETTLE_POLL_MS);
	}
	if (InterlockedCompareExchange(&Wsk->Active, 0, 0) != 0) {
		Quarantined = TRUE;
	}

	if (Quarantined) {
		/* Free the slots that are clean; the quarantined ones keep every IRP, MDL and buffer, and so does the header they live in. */
		for (i = 0; i < Wsk->Slots; i++) {
			if (Wsk->Slot[i].Sm.State != WRB_SS_QUARANTINED) {
				WrbWskFreeSlot(&Wsk->Slot[i], Wsk->StageRx, Wsk->StageTx);
			}
		}
		Wsk->Faulted = TRUE;
		Wsk->FaultStatus = STATUS_IO_TIMEOUT;
		WRB_LOG_ERROR("WSK shim: destroyed with a quarantined slot, the driver must stay loaded\n");
		return FALSE;
	}
	for (i = 0; i < Wsk->Slots; i++) {
		WrbWskFreeSlot(&Wsk->Slot[i], Wsk->StageRx, Wsk->StageTx);
	}
	ExFreePoolWithTag(Wsk, WRB_TAG_MISC);
	return TRUE;
}
