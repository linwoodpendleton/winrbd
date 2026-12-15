/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_wsk.h - the WSK transport shim: the core's sockets on Winsock Kernel.
 *
 * One shim owns every socket of one core client. It is driven by ONE thread, the engine thread at PASSIVE_LEVEL, and does
 * nothing on its own: WSK completion routines (<= DISPATCH_LEVEL) only record a result in the connection slot and set the
 * engine's wake event; they never call WSK again and never touch the core (docs/design/windows-driver.md section 5).
 *
 * Socket slot i is the core's connection slot i (wr_conn_id & 0xffff) - 1: the core already bounds the number of connections
 * (Core.max_conns), and its ids carry a generation, so a late completion for a closed slot cannot be mistaken for the next
 * connection. Each slot owns preallocated, non-paged: five IRPs (connect, send, receive, close, disconnect), a receive staging buffer and a
 * send ring, each with a prebuilt MDL. The shim copies received bytes into the core with wr_conn_rx_push() (the core's rx window
 * is not allowed to stay open across wr_client_run, which an asynchronous WskReceive would need) and copies transmit bytes out
 * of wr_conn_tx_peek() into the ring (the core may then consume them at once, exactly as a kernel socket buffer would).
 *
 * Rules the module must keep (design 5.3 and 5.5):
 *   - A completion routine writes {status, information} first and publishes the slot's "done" bit with an interlocked operation
 *     last; the engine reads the bit first. A result is consumed once; an IRP is reused (IoReuseIrp) only after its bit was consumed.
 *   - The byte count of a completed WskReceive / WskSend is network-controlled data: it is checked against the length that was posted
 *     before it indexes a buffer or goes to the core (more than posted = a driver fault: close the socket). A send that completes with
 *     success and zero bytes counts as a failure, not as progress.
 *   - Every IRP of a slot (connect, send, receive, close, disconnect) has completed, or was never posted, before the slot's memory is freed. When
 *     that cannot be reached within the close deadline the slot is QUARANTINED: its memory is kept, WrbWskDestroy reports it, and the
 *     driver must not unload (the completion routine's code and the slot's memory must outlive the IRP).
 *   - A CONNECT address comes out of the core (bounds-checked, family and port set); the shim refuses an address that is unspecified,
 *     multicast, broadcast or a loopback address unless that is the configured monitor itself (a cluster map must not be able to
 *     point the client at services on the client's own host), and reports wr_conn_closed for it like any failed connect.
 */
#ifndef WRB_WSK_H
#define WRB_WSK_H

#include "wrb_common.h"

#include <wsk.h>

#include "winrbd/wr_client.h"
#include "wrb_wsk_slot.h"

typedef struct WRB_WSK WRB_WSK;

typedef struct WRB_WSK_PARAMS {
	ULONG Slots;             /* Core.max_conns, 1 to 1024 */
	ULONG StageRxBytes;      /* per slot, rounded up to a page, at most 16 MiB; Slots x (rx + tx) at most 256 MiB */
	ULONG StageTxBytes;      /* per slot, the send ring: same limits */
	PKEVENT Wake;            /* set by every completion; the engine waits on it. Initialized, in non-paged memory, valid until WrbWskDestroy returns. */
	/* The loopback exception (5.5): the addresses the client was configured with (the monitor literals as wr_addr). A CONNECT to a
	 * loopback address is refused unless it equals one of these. Optional: with AllowCount 0 every loopback address is refused. */
	const wr_addr *Allow;
	ULONG AllowCount;        /* at most WRB_SLOT_ALLOW_MAX; Allow is copied, the caller keeps its array */
	/* Phase 4 part B (design 28.4): the loader's NIC address. When HaveLocalIpv4, an IPv4 connect is BOUND to it (the address the handoff table's NIC
	 * block carried and the image's Tcpip interface key holds), so the disk's traffic leaves by the NIC iPXE used. Until the interface has the address
	 * the connect fails like any other failed connect and the core retries it. */
	BOOLEAN HaveLocalIpv4;
	UCHAR LocalIpv4[4];
} WRB_WSK_PARAMS;

/*
 * WskRegister + WskCaptureProviderNPI (a wait in milliseconds, never WSK_INFINITE_WAIT), once per driver (not per client): the provider is a global of the WSK subsystem.
 * PASSIVE_LEVEL. Returns STATUS_DEVICE_NOT_READY when the subsystem is not up yet (the engine retries on its own thread;
 * Microsoft says to wait for WSK readiness in a different thread than DriverEntry).
 */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbWskStartup(_In_ ULONG TimeoutMs);
/*
 * The engine's startup loop, in one place: WrbWskStartup(SliceMs) again and again while it answers STATUS_DEVICE_NOT_READY, until it
 * succeeds, fails for another reason, `Stop` (optional) becomes signalled (STATUS_CANCELLED) or TotalMs has passed (0 = no limit;
 * STATUS_DEVICE_NOT_READY). Every try waits at most SliceMs (0 = 250) inside WskCaptureProviderNPI, never WSK_INFINITE_WAIT. PASSIVE_LEVEL,
 * the engine thread only (the registration is process-wide state and is not locked).
 */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbWskStartupWait(_In_ ULONG TotalMs, _In_ ULONG SliceMs, _In_opt_ PKEVENT Stop);
_IRQL_requires_(PASSIVE_LEVEL) VOID WrbWskShutdown(VOID);

/* Preallocate every slot (IRPs, MDLs, buffers). PASSIVE_LEVEL. Nothing is allocated afterwards. */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbWskCreate(_In_ const WRB_WSK_PARAMS *Params, _Outptr_ WRB_WSK **Out);

/* Close every socket, wait for every IRP (bounded), free everything. PASSIVE_LEVEL. A connected socket is ended politely first: WskDisconnect and a
 * bounded wait (WRB_SLOT_POLITE_MS) for the peer's own end, then WskCloseSocket (design 5.6); every other close of the shim stays immediate (a reset). Returns FALSE when a slot had to be quarantined
 * (nothing of it was freed and the driver must pin itself in memory: DriverUnload is cleared, design 5.3); TRUE otherwise. */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK BOOLEAN WrbWskDestroy(_In_ WRB_WSK *Wsk);

/*
 * Perform one core action. Never blocks, PASSIVE_LEVEL. CONNECT: policy check, then WskSocketConnect; CLOSE: cancel the pending connect or
 * WskCloseSocket; TX_READY is ignored (the pump looks at every connected slot). The shim has no client pointer here, so a result the
 * core is owed (a refused or failed connect: wr_conn_closed) is not reported from this call but by the next WrbWskPump: the engine calls
 * the pump after draining the actions in the same pass (design 6.1). A CONNECT for a slot that is still busy is refused and answered
 * the same way (EBUSY): the core should never do that, and the answer keeps it from waiting for ever.
 */
_IRQL_requires_(PASSIVE_LEVEL) VOID WrbWskAction(_In_ WRB_WSK *Wsk, _In_ const wr_action *Action, _In_ ULONGLONG NowMs);

/*
 * One pass over every slot: reap completions, report them to the core (wr_conn_connected, wr_conn_closed, wr_conn_rx_push,
 * wr_conn_tx_consume), refill rings from wr_conn_tx_peek, post the next WskSend / WskReceive, enforce the connect and close
 * deadlines. Returns the earliest deadline of the shim (ms, monotonic) or WR_DEADLINE_NONE, and NowMs (= "run the core again at once") when
 * this pass handed the core something it has to look at (bytes pushed, bytes taken out of its transmit queue, a connect or close
 * reported): the engine then runs wr_client_run and pumps again; it does not sleep on a stale deadline. The pump makes no WSK call
 * that can block and posts at most one IRP per kind per slot per pass.
 */
_IRQL_requires_(PASSIVE_LEVEL) ULONGLONG WrbWskPump(_In_ WRB_WSK *Wsk, _In_ wr_client *Client, _In_ ULONGLONG NowMs);

/*
 * Has the shim hit a fault the engine must turn into FAILED? TRUE after a close that did not finish within WRB_SLOT_CLOSE_DEADLINE_MS
 * (the slot is quarantined, 5.3); *Status then holds STATUS_IO_TIMEOUT. Once TRUE it stays TRUE, and the shim refuses every new CONNECT
 * (answered like a failed connect) so that no further resource is put at risk. A provider that breaks its byte-count contract is not
 * a fault of this kind: that slot is closed and reconnected like any other failure.
 */
BOOLEAN WrbWskFaulted(_In_ const WRB_WSK *Wsk, _Out_opt_ NTSTATUS *Status);

#endif /* WRB_WSK_H */
