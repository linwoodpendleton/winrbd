/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_wsk_slot.h - the pure part of the WSK shim: the state machine of one connection slot, the errno mapping, the address policy and
 * the send-ring arithmetic.
 *
 * Nothing in this file (and in wrb_wsk_slot.c) touches a Windows header, an IRP, a socket or the core client: it takes plain numbers
 * and returns decisions, so the whole state machine runs in a host test (windows/driver/tests/, gcc / clang, ASan / UBSan) and the driver
 * (wrb_wsk.c) only executes what this file decides. Everything here belongs to the engine thread; nothing is atomic or locked.
 *
 * The machine, one slot (design 5.2 / 5.3):
 *
 *   FREE --Begin--> CONNECTING --ConnectDone(ok)--> UP --EOF / error / core CLOSE--> CLOSING --quiet--> (Reported) FREE
 *                       |                                                              ^
 *                       +--deadline / core CLOSE / policy refusal -----------------------+
 *   CLOSING --close deadline passed with an IRP still pending--> QUARANTINED (terminal: the slot's memory must outlive the IRP)
 *
 * A polite close (detach, design 5.6) is the same CLOSING state with one more step in front of the close: WskDisconnect (our FIN), then
 * receives that are thrown away until the peer's own end arrives (or an error), at most WRB_SLOT_POLITE_MS, then the close as usual (a disconnect
 * that is still pending at that point is cancelled first). A
 * socket closed after both ends said goodbye leaves with a FIN exchange; one that is closed at once leaves with a reset. Every other
 * close (the core's CLOSE action, an error, an EOF) stays immediate.
 *
 * "quiet" = no IRP of the slot is posted and there is no socket. Only then does the shim tell the core wr_conn_closed(), because that
 * call frees the core's slot and the core may reuse the same slot index (with a new generation) at once; the shim's buffers, IRPs and
 * socket must be free by then. The core is owed wr_conn_closed for every CONNECT it handed out (wri_client.h), including those that
 * never produced a socket.
 *
 * An IRP kind is "in flight" from the moment it is posted until the engine consumes its completion (WrbSlotXxxDone). WSK completes
 * every IRP it was given, whatever the call returned [MS: nc-wsk-pfn_wsk_socket_connect, nc-wsk-pfn_wsk_close_socket: "Other status
 * codes: an error occurred. The IRP will be completed with failure status."], so a posted kind always ends in exactly one Done call.
 */
#ifndef WRB_WSK_SLOT_H
#define WRB_WSK_SLOT_H

#include "winrbd/wr_types.h"

/* ---- limits ------------------------------------------------------------------------------------------------------------------ */

#define WRB_SLOT_CONNECT_DEFAULT_MS 30000u /* a CONNECT that carries no timeout still gets one: nothing in the shim waits for ever */
#define WRB_SLOT_CLOSE_DEADLINE_MS 5000u   /* a close that has not finished by then is a driver fault (design 5.3) */
#define WRB_SLOT_POLITE_MS 1000u           /* a polite close (disconnect and wait for the peer's end) gives up after this long and closes anyway (design 5.6) */
#define WRB_SLOT_MAX_IOV 8u                /* gather elements asked of wr_conn_tx_peek */
#define WRB_SLOT_ALLOW_MAX 8u              /* addresses the loopback exception can name (the configured monitors) */

/* ---- host errno values carried into the core's diagnostics ---------------------------------------------------------------------
 * The core only logs them (wr_conn_closed's host_errno). The numbering is the Windows CRT's (errno.h of the UCRT), which the kernel has no
 * header for. 0 = an orderly close. */
#define WRB_ERR_NONE 0
#define WRB_ERR_EIO 5
#define WRB_ERR_ENOMEM 12
#define WRB_ERR_EACCES 13
#define WRB_ERR_EBUSY 16
#define WRB_ERR_EINVAL 22
#define WRB_ERR_EADDRNOTAVAIL 101
#define WRB_ERR_ECANCELED 105
#define WRB_ERR_ECONNABORTED 106
#define WRB_ERR_ECONNREFUSED 107
#define WRB_ERR_ECONNRESET 108
#define WRB_ERR_ENETDOWN 116
#define WRB_ERR_ENETUNREACH 118
#define WRB_ERR_ETIMEDOUT 138

/* The NTSTATUS values the mapping knows, spelled out so the pure file needs no ntstatus.h. wrb_wsk.c asserts each against the real
 * STATUS_* constant at compile time (C_ASSERT), so a typo here cannot go unnoticed. */
#define WRB_NTS_SUCCESS 0
#define WRB_NTS_TIMEOUT 0x00000102
#define WRB_NTS_CANCELLED ((int32_t)0xC0000120)
#define WRB_NTS_IO_TIMEOUT ((int32_t)0xC00000B5)
#define WRB_NTS_FILE_FORCED_CLOSED ((int32_t)0xC00000B6)
#define WRB_NTS_INSUFFICIENT_RESOURCES ((int32_t)0xC000009A)
#define WRB_NTS_DEVICE_NOT_READY ((int32_t)0xC00000A3)
#define WRB_NTS_LOCAL_DISCONNECT ((int32_t)0xC000013B)
#define WRB_NTS_REMOTE_DISCONNECT ((int32_t)0xC000013C)
#define WRB_NTS_CONNECTION_DISCONNECTED ((int32_t)0xC000020C)
#define WRB_NTS_CONNECTION_RESET ((int32_t)0xC000020D)
#define WRB_NTS_CONNECTION_REFUSED ((int32_t)0xC0000236)
#define WRB_NTS_NETWORK_UNREACHABLE ((int32_t)0xC000023C)
#define WRB_NTS_HOST_UNREACHABLE ((int32_t)0xC000023D)
#define WRB_NTS_INVALID_ADDRESS_COMPONENT ((int32_t)0xC0000207) /* the stack refuses the connect's LOCAL address (MS-ERREF: the transport rejected the specified network address as invalid) */
#define WRB_NTS_CONNECTION_ABORTED ((int32_t)0xC0000241)

/*
 * errno for a failed operation: 0 for a success status, ETIMEDOUT for STATUS_IO_TIMEOUT / STATUS_TIMEOUT, ECANCELED for STATUS_CANCELLED, EIO
 * for a status the table does not know (never 0: a failure must not read as an orderly close). A connect that the shim's own deadline
 * cancelled is reported ETIMEDOUT, not ECANCELED: WrbSlotDeadline records that reason first, and the first reason of a slot wins.
 */
int32_t WrbSlotErrno(int32_t ntstatus);

/* ---- address policy (design 5.5) ------------------------------------------------------------------------------------------------ */

typedef enum WRB_ADDR_VERDICT {
	WRB_ADDR_OK = 0,
	WRB_ADDR_BAD = 1,       /* family not 4 / 6, or port 0 */
	WRB_ADDR_UNSPEC = 2,    /* 0.0.0.0, 0.0.0.0/8, ::, or an IPv4-compatible IPv6 address (::a.b.c.d) */
	WRB_ADDR_MULTICAST = 3, /* 224.0.0.0/4, ff00::/8 */
	WRB_ADDR_BROADCAST = 4, /* 255.255.255.255 (and its IPv4-mapped form) */
	WRB_ADDR_LOOPBACK = 5   /* 127.0.0.0/8, ::1 (and IPv4-mapped 127/8), unless it is one of the addresses in `allow` */
} WRB_ADDR_VERDICT;

/*
 * May the shim dial this address? An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is judged by the rules of the embedded IPv4 address, so it
 * cannot be used to slip past them. Loopback is allowed only when `a` equals (family, ip, port) one of the `allow_n` configured addresses;
 * the nonce is ignored. Everything else (private ranges, link-local) stays reachable: OSDs sit on the cluster network.
 */
WRB_ADDR_VERDICT WrbSlotAddrCheck(const wr_addr *a, const wr_addr *allow, uint32_t allow_n);
/* errno the refusal is reported with (EACCES for a policy refusal, EINVAL for a malformed address). */
int32_t WrbSlotAddrErrno(WRB_ADDR_VERDICT v);

/* ---- the bound local address, and when it is given up (Phase 4 part C, owner decisions of 2026-12-15 and 2026-12-16) -------------- */

/*
 * A boot disk binds its IPv4 connects to the NIC address the handoff table carried (design 28.4), so the disk's traffic leaves by the NIC the
 * firmware used. If that address is not on any interface of the running system (the image's own Tcpip key differs from the table's) every bound
 * connect fails for ever with STATUS_INVALID_ADDRESS_COMPONENT (28.4). The rule (owner decisions of 2026-12-16, design 30.2 and 31.3): only a failure that
 * says THE LOCAL ADDRESS CANNOT BE USED counts (WrbBindIsAddressStatus: the stack's own refusal of the address); a refused connect, a time-out, an
 * unreachable network or host, a reset, a connect the slot cancelled say something about the monitor or the network and nothing about the address, and
 * neither count nor reset the count. The interface of a boot NIC has no address for about 30 s of every boot (design 29.4, 29.5), so an address failure in
 * the first WRB_BIND_GRACE_MS (45 s) after the adapter's start is not counted either. After that, WRB_BIND_FALLBACK_FAILS address failures in a row make the
 * shim stop binding for good (the wildcard local address: the stack picks the route) and say so once. A bound connect that succeeds starts the count again.
 * Connects made after the fallback, and bound connects that were already in flight when it happened, change nothing. The age of a connect is the age at
 * its COMPLETION. The clock is the caller's (the engine's monotonic milliseconds); a reading before the start counts as age 0. Engine thread only; no
 * lock, no allocation, no log: the caller logs the one line when WrbBindNoteConnect returns 1.
 */
#define WRB_BIND_FALLBACK_FAILS 3u
#define WRB_BIND_GRACE_MS 45000u

typedef struct WRB_BIND_POLICY {
	uint8_t Have;       /* a table address is known and not given up: the next connect is bound */
	uint8_t FellBack;   /* the address was given up (Have is 0 for good) */
	uint8_t Pad[2];
	uint32_t Fails;     /* consecutive failed bound connects, after the grace, since the last success */
	uint64_t StartMs;   /* the clock reading when the policy was made (the adapter's start) */
} WRB_BIND_POLICY;

/* `now_ms` is the clock reading of the adapter's start: the grace is counted from it. */
void WrbBindInit(WRB_BIND_POLICY *p, int have_address, uint64_t now_ms);
/* Is the next IPv4 connect bound to the table's address? */
int WrbBindUse(const WRB_BIND_POLICY *p);
/* Does this status of a failed connect say that the connect's local address cannot be used? Only STATUS_INVALID_ADDRESS_COMPONENT (0xC0000207): the transport
 * rejected the specified network address as invalid [MS-ERREF NTSTATUS list]; it is the status the lab measured for a bound address that is on no interface
 * (design 28.4, 30.3). Not in the set, on purpose: STATUS_INVALID_ADDRESS 0xC0000141 (an invalid address HANDLE), STATUS_INVALID_ADDRESS_WILDCARD 0xC0000208
 * (a wildcard used wrongly), STATUS_ADDRESS_ALREADY_EXISTS 0xC000020A (a transport address that exists already: a port clash, and the shim binds port 0),
 * STATUS_ADDRESS_CLOSED 0xC000020B, STATUS_ADDRESS_NOT_ASSOCIATED 0xC0000239 (no address on the endpoint yet), and every refusal, time-out, reset, abort and
 * unreachable status (design 31.3). */
int WrbBindIsAddressStatus(int32_t ntstatus);

/*
 * What a completed connect says about the table's address: WRB_BC_OK: the connect succeeded (the address works); WRB_BC_FAIL: it failed with an address
 * status (WrbBindIsAddressStatus); WRB_BC_IGNORE: any other failure (refused, timed out, unreachable, reset, cancelled by the slot): nothing is learned.
 */
typedef enum WRB_BIND_CLASS {
	WRB_BC_IGNORE = 0,
	WRB_BC_FAIL = 1,
	WRB_BC_OK = 2
} WRB_BIND_CLASS;

WRB_BIND_CLASS WrbBindClassify(int32_t ntstatus);
/* A connect completed at `now_ms`. `was_bound`: it was made with the bound address; `ok`: it succeeded. Call it only for completions that WrbBindClassify
 * did not call IGNORE. A failure younger than WRB_BIND_GRACE_MS (counted from the start given to WrbBindInit) is not counted. Returns 1 exactly once: for the
 * completion that gave the address up. */
int WrbBindNoteConnect(WRB_BIND_POLICY *p, int was_bound, int ok, uint64_t now_ms);

/* ---- the state machine ----------------------------------------------------------------------------------------------------------- */

typedef enum WRB_SLOT_STATE {
	WRB_SS_FREE = 0,
	WRB_SS_CONNECTING = 1,
	WRB_SS_UP = 2,
	WRB_SS_CLOSING = 3,
	WRB_SS_QUARANTINED = 4
} WRB_SLOT_STATE;

/* IRP kinds, one bit each (the completion routines publish the same bits). */
#define WRB_K_CONNECT 0x1u
#define WRB_K_SEND 0x2u
#define WRB_K_RECV 0x4u
#define WRB_K_CLOSE 0x8u
#define WRB_K_DISC 0x10u  /* WskDisconnect (polite close only) */
#define WRB_K_ALL 0x1Fu

typedef struct WRB_SLOT_SM {
	uint32_t State;       /* WRB_SLOT_STATE */
	uint32_t Inflight;    /* WRB_K_* bits: posted, completion not consumed yet */
	wr_conn_id Id;        /* the core's connection id this slot serves (0 = none) */
	int32_t Err;          /* errno of the first reason the slot closed; 0 = orderly. Valid when ErrSet */
	uint8_t ErrSet;
	uint8_t HaveSocket;   /* a WSK socket exists (connect completed with success, close not yet completed) */
	uint8_t ClosePosted;  /* the close IRP was posted for the current socket */
	uint8_t CancelPosted; /* IoCancelIrp was called on the connect IRP */
	uint8_t Fault;        /* the provider broke its contract (byte count above what was posted): reported, then closed */
	uint8_t Polite;       /* CLOSING a connected socket politely: disconnect and drain before the close (cleared when it is over or has failed) */
	uint8_t DiscPosted;   /* the disconnect IRP was posted for the current socket */
	uint8_t DiscDone;     /* ... and its completion was consumed */
	uint8_t PeerEof;      /* the peer's end arrived while draining (a receive of zero bytes, or an error): the connection is over */
	uint8_t DiscCancelPosted; /* IoCancelIrp was called on the disconnect IRP (the polite phase ended with it still pending) */
	uint8_t Pad[2];
	uint64_t DeadlineMs;  /* CONNECTING: connect deadline; CLOSING: close deadline; else WR_DEADLINE_NONE */
	uint64_t PoliteUntilMs; /* CLOSING and Polite: when the polite phase ends (WR_DEADLINE_NONE otherwise) */

	uint32_t RxSize;      /* staging buffer size */
	uint32_t RxPosted;    /* length of the receive in flight */
	uint32_t RxHave;      /* bytes received into the staging buffer */
	uint32_t RxOff;       /* of which already pushed into the core */

	uint32_t TxSize;      /* ring size */
	uint32_t TxHead;      /* read position (the oldest byte not yet sent) */
	uint32_t TxLen;       /* bytes in the ring, in-flight ones included */
	uint32_t TxPosted;    /* length of the send in flight (they are the first TxPosted bytes from TxHead) */
} WRB_SLOT_SM;

/* What the driver has to do next for a slot (WrbSlotNextCmd). */
typedef enum WRB_SLOT_CMD {
	WRB_SC_NONE = 0,
	WRB_SC_CANCEL_CONNECT = 1, /* IoCancelIrp(connect IRP), then WrbSlotCancelPosted */
	WRB_SC_POST_CLOSE = 2,     /* WskCloseSocket, then WrbSlotPosted(WRB_K_CLOSE) */
	WRB_SC_REPORT = 3,         /* the slot is quiet: wr_conn_closed(id, Err), then WrbSlotReported */
	WRB_SC_POST_DISCONNECT = 4, /* polite close: WskDisconnect (graceful, no data), then WrbSlotPosted(WRB_K_DISC) */
	WRB_SC_POST_DRAIN = 5,     /* polite close: post a receive over the staging buffer (WrbSlotRecvPosted); its bytes are thrown away */
	WRB_SC_CANCEL_DISC = 6     /* the polite phase ended with the disconnect IRP still pending: IoCancelIrp(disconnect IRP), then WrbSlotCancelDiscPosted; the close follows */
} WRB_SLOT_CMD;

void WrbSlotInit(WRB_SLOT_SM *s, uint32_t rx_size, uint32_t tx_size);

/* FREE -> CONNECTING. Returns 0 (and changes nothing) when the slot is not FREE. A timeout of 0 becomes WRB_SLOT_CONNECT_DEFAULT_MS. */
int WrbSlotBegin(WRB_SLOT_SM *s, wr_conn_id id, uint64_t now_ms, uint32_t timeout_ms);

/* Record that an IRP of this kind was posted / that IoCancelIrp was called. */
void WrbSlotPosted(WRB_SLOT_SM *s, uint32_t kind);
void WrbSlotCancelPosted(WRB_SLOT_SM *s);
void WrbSlotCancelDiscPosted(WRB_SLOT_SM *s);

/*
 * Start closing (CONNECTING or UP -> CLOSING): the first reason wins (`err` = errno, 0 = orderly), the close deadline starts. Returns 1 when
 * the state changed, 0 when the slot was already CLOSING / QUARANTINED / FREE (the call then changes nothing, in particular not the reason).
 */
int WrbSlotBeginClose(WRB_SLOT_SM *s, int32_t err, uint64_t now_ms);

/*
 * The polite form of WrbSlotBeginClose, for a detach (design 5.6): a connected slot (UP) starts a polite close that lasts at most polite_ms,
 * then closes as usual; a slot in any other state (CONNECTING: a cancel, not a goodbye) behaves exactly as WrbSlotBeginClose. The hard close
 * deadline is polite_ms + WRB_SLOT_CLOSE_DEADLINE_MS. Returns 1 when the state changed, 0 otherwise.
 */
int WrbSlotBeginClosePolite(WRB_SLOT_SM *s, int32_t err, uint64_t now_ms, uint32_t polite_ms);
/* The disconnect IRP completed (any status; a failure ends the polite phase: the close follows at once). */
void WrbSlotDiscDone(WRB_SLOT_SM *s, int32_t ntstatus);
/*
 * Posting the close ends the polite phase for good (Polite and PoliteUntilMs are cleared by WrbSlotPosted(WRB_K_CLOSE)): the slot no longer wakes for a
 * polite deadline that has no meaning once the close is out. A disconnect IRP that is still pending when the phase ends is cancelled first
 * (WRB_SC_CANCEL_DISC precedes WRB_SC_POST_CLOSE), so that the close never goes out with that IRP left to the provider's goodwill.
 */

typedef enum WRB_CONNECT_RESULT {
	WRB_CR_UP = 0,         /* connected: tell the core, post the first receive */
	WRB_CR_CLOSE_SOCKET = 1, /* connected, but the slot was already closing: the socket exists and must be closed (WRB_SC_POST_CLOSE follows) */
	WRB_CR_FAILED = 2      /* no socket: the slot is closing with the status's errno (REPORT follows once quiet) */
} WRB_CONNECT_RESULT;

/* Consume the connect completion. `ntstatus` is IoStatus.Status. A success always means a socket exists (the caller stores IoStatus.Information). */
WRB_CONNECT_RESULT WrbSlotConnectDone(WRB_SLOT_SM *s, int32_t ntstatus, uint64_t now_ms);

typedef enum WRB_RECV_RESULT {
	WRB_RR_DATA = 0,    /* `info` bytes are in the staging buffer: RxHave / RxOff say where */
	WRB_RR_EOF = 1,     /* the peer closed gracefully: the slot is CLOSING with err 0 */
	WRB_RR_ERROR = 2,   /* a failure: the slot is CLOSING with its errno */
	WRB_RR_FAULT = 3,   /* success with more bytes than were posted: the slot is CLOSING (EIO), Fault set; nothing was accepted */
	WRB_RR_IGNORED = 4  /* the slot was closing already: the completion is consumed and dropped */
} WRB_RECV_RESULT;

WRB_RECV_RESULT WrbSlotRecvDone(WRB_SLOT_SM *s, int32_t ntstatus, uint64_t info, uint64_t now_ms);

typedef enum WRB_SEND_RESULT {
	WRB_SR_OK = 0,      /* `info` bytes left the ring (TxHead / TxLen advanced); a short count leaves the rest in the ring */
	WRB_SR_ERROR = 1,
	WRB_SR_FAULT = 2,   /* more than posted, or success with zero bytes (a send that makes no progress would be re-posted for ever) */
	WRB_SR_IGNORED = 3
} WRB_SEND_RESULT;

WRB_SEND_RESULT WrbSlotSendDone(WRB_SLOT_SM *s, int32_t ntstatus, uint64_t info, uint64_t now_ms);

/* The close IRP completed: whatever its status, the socket is gone (the WSK subsystem frees the socket object, [MS: nc-wsk-pfn_wsk_close_socket]). */
void WrbSlotCloseDone(WRB_SLOT_SM *s);

/* What to do next, given the current state; call until WRB_SC_NONE (or REPORT). */
WRB_SLOT_CMD WrbSlotNextCmd(const WRB_SLOT_SM *s);

/* CLOSING -> FREE after the core was told. Resets every counter; the buffer sizes stay. */
void WrbSlotReported(WRB_SLOT_SM *s);

typedef enum WRB_DEADLINE_RESULT {
	WRB_DL_NONE = 0,
	WRB_DL_CONNECT_TIMEOUT = 1, /* CONNECTING past its deadline: the slot began closing with ETIMEDOUT (a cancel of the connect IRP follows) */
	WRB_DL_CLOSE_STUCK = 2,     /* CLOSING past its deadline and not quiet: the slot is QUARANTINED */
	WRB_DL_POLITE_OVER = 3      /* a polite close ran out of time: it is no longer polite, the close follows (WRB_SC_POST_CLOSE) */
} WRB_DEADLINE_RESULT;

WRB_DEADLINE_RESULT WrbSlotDeadline(WRB_SLOT_SM *s, uint64_t now_ms);

/* The deadline the slot wants a wake-up for, or WR_DEADLINE_NONE. */
uint64_t WrbSlotWake(const WRB_SLOT_SM *s);

/* ---- receive staging -------------------------------------------------------------------------------------------------------------- */

/* Bytes received but not yet pushed into the core. */
uint32_t WrbSlotRxPending(const WRB_SLOT_SM *s);
/* The core took n of them. When everything is taken the staging buffer is empty again (RxHave = RxOff = 0). */
void WrbSlotRxTaken(WRB_SLOT_SM *s, uint32_t n);
/* UP, no receive in flight, nothing staged: post the next receive (length = *len = RxSize). */
int WrbSlotWantRecv(const WRB_SLOT_SM *s, uint32_t *len);
void WrbSlotRecvPosted(WRB_SLOT_SM *s, uint32_t len);

/* ---- send ring ---------------------------------------------------------------------------------------------------------------------- */

/* Free room in the ring. */
uint32_t WrbSlotTxRoom(const WRB_SLOT_SM *s);
/*
 * Copy up to WrbSlotTxRoom() bytes of the gather list into the ring (`ring` = the ring's memory, TxSize bytes), wrapping as needed, and
 * advance the length. Returns the bytes copied (the caller consumes exactly that many from the core). Never touches the bytes of a send in
 * flight: it only writes behind them.
 */
uint32_t WrbSlotTxCopyIn(WRB_SLOT_SM *s, uint8_t *ring, const wr_iov *iov, uint32_t n_iov);
/* UP, no send in flight, bytes waiting: the contiguous run to post (offset from the ring start, length). */
int WrbSlotWantSend(const WRB_SLOT_SM *s, uint32_t *off, uint32_t *len);
void WrbSlotSendPosted(WRB_SLOT_SM *s, uint32_t len);

#endif /* WRB_WSK_SLOT_H */
