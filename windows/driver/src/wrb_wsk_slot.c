/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_wsk_slot.c - the pure part of the WSK shim (see wrb_wsk_slot.h). No Windows header, no allocation, no global.
 */
#include "wrb_wsk_slot.h"

/* ---- helpers -------------------------------------------------------------------------------------------------------------------- */

static uint64_t add_sat(uint64_t a, uint64_t b)
{
	return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

/* NT_SUCCESS() without ntdef.h, except that STATUS_TIMEOUT (0x102, a "success" class value) is a timeout, not a success. */
static int nts_ok(int32_t st)
{
	return st >= 0 && st != WRB_NTS_TIMEOUT;
}

static uint32_t min_u32(uint32_t a, uint32_t b)
{
	return a < b ? a : b;
}

/* ---- errno mapping ------------------------------------------------------------------------------------------------------------- */

int32_t WrbSlotErrno(int32_t ntstatus)
{
	if (nts_ok(ntstatus)) {
		return WRB_ERR_NONE;
	}
	switch (ntstatus) {
	case WRB_NTS_CONNECTION_REFUSED:
		return WRB_ERR_ECONNREFUSED;
	case WRB_NTS_IO_TIMEOUT:
	case WRB_NTS_TIMEOUT:
		return WRB_ERR_ETIMEDOUT;
	case WRB_NTS_CANCELLED:
		return WRB_ERR_ECANCELED;
	case WRB_NTS_CONNECTION_RESET:
	case WRB_NTS_CONNECTION_DISCONNECTED:
	case WRB_NTS_REMOTE_DISCONNECT:
	case WRB_NTS_FILE_FORCED_CLOSED:
		return WRB_ERR_ECONNRESET;
	case WRB_NTS_CONNECTION_ABORTED:
	case WRB_NTS_LOCAL_DISCONNECT:
		return WRB_ERR_ECONNABORTED;
	case WRB_NTS_NETWORK_UNREACHABLE:
	case WRB_NTS_HOST_UNREACHABLE:
		return WRB_ERR_ENETUNREACH;
	case WRB_NTS_DEVICE_NOT_READY:
		return WRB_ERR_ENETDOWN;
	case WRB_NTS_INSUFFICIENT_RESOURCES:
		return WRB_ERR_ENOMEM;
	default:
		return WRB_ERR_EIO;
	}
}

/* ---- address policy -------------------------------------------------------------------------------------------------------------- */

static WRB_ADDR_VERDICT v4_verdict(const uint8_t *p)
{
	if (p[0] == 0u) {
		return WRB_ADDR_UNSPEC; /* 0.0.0.0/8: "this network", never a destination */
	}
	if (p[0] == 127u) {
		return WRB_ADDR_LOOPBACK;
	}
	if (p[0] >= 224u && p[0] <= 239u) {
		return WRB_ADDR_MULTICAST;
	}
	if (p[0] == 255u && p[1] == 255u && p[2] == 255u && p[3] == 255u) {
		return WRB_ADDR_BROADCAST;
	}
	return WRB_ADDR_OK;
}

static int all_zero(const uint8_t *p, uint32_t n)
{
	uint32_t i;

	for (i = 0; i < n; i++) {
		if (p[i] != 0u) {
			return 0;
		}
	}
	return 1;
}

static WRB_ADDR_VERDICT v6_verdict(const uint8_t *p)
{
	if (all_zero(p, 16u)) {
		return WRB_ADDR_UNSPEC;
	}
	if (all_zero(p, 15u) && p[15] == 1u) {
		return WRB_ADDR_LOOPBACK;
	}
	if (all_zero(p, 10u) && p[10] == 0xffu && p[11] == 0xffu) {
		return v4_verdict(p + 12); /* ::ffff:a.b.c.d is judged as a.b.c.d */
	}
	if (all_zero(p, 12u)) {
		return WRB_ADDR_UNSPEC; /* the deprecated IPv4-compatible form ::a.b.c.d: no stack routes it, refuse it outright */
	}
	if (p[0] == 0xffu) {
		return WRB_ADDR_MULTICAST;
	}
	return WRB_ADDR_OK;
}

static int addr_equal(const wr_addr *a, const wr_addr *b)
{
	uint32_t n = a->family == WR_AF_IPV4 ? 4u : 16u;
	uint32_t i;

	if (a->family != b->family || a->port != b->port) {
		return 0;
	}
	for (i = 0; i < n; i++) {
		if (a->ip[i] != b->ip[i]) {
			return 0;
		}
	}
	return 1;
}

WRB_ADDR_VERDICT WrbSlotAddrCheck(const wr_addr *a, const wr_addr *allow, uint32_t allow_n)
{
	WRB_ADDR_VERDICT v;
	uint32_t i;

	if (a == NULL || (a->family != WR_AF_IPV4 && a->family != WR_AF_IPV6) || a->port == 0u) {
		return WRB_ADDR_BAD;
	}
	v = a->family == WR_AF_IPV4 ? v4_verdict(a->ip) : v6_verdict(a->ip);
	if (v == WRB_ADDR_LOOPBACK && allow != NULL) {
		for (i = 0; i < allow_n; i++) {
			if (addr_equal(a, &allow[i])) {
				return WRB_ADDR_OK;
			}
		}
	}
	return v;
}

int32_t WrbSlotAddrErrno(WRB_ADDR_VERDICT v)
{
	switch (v) {
	case WRB_ADDR_OK:
		return WRB_ERR_NONE;
	case WRB_ADDR_BAD:
		return WRB_ERR_EINVAL;
	default:
		return WRB_ERR_EACCES;
	}
}

/* ---- the bound local address (see the header) ----------------------------------------------------------------------------------- */

void WrbBindInit(WRB_BIND_POLICY *p, int have_address, uint64_t now_ms)
{
	p->Have = have_address ? 1u : 0u;
	p->FellBack = 0u;
	p->Pad[0] = 0u;
	p->Pad[1] = 0u;
	p->Fails = 0u;
	p->StartMs = now_ms;
}

int WrbBindUse(const WRB_BIND_POLICY *p)
{
	return p->Have != 0u;
}

WRB_BIND_CLASS WrbBindClassify(uint32_t state_before, uint8_t err_set_before, int32_t err_before, int32_t ntstatus)
{
	if (nts_ok(ntstatus)) {
		return WRB_BC_OK;
	}
	if (state_before == WRB_SS_CONNECTING) {
		return WRB_BC_FAIL;
	}
	if (state_before == WRB_SS_CLOSING && err_set_before != 0u && err_before == WRB_ERR_ETIMEDOUT) {
		return WRB_BC_FAIL; /* the slot's own connect deadline passed and cancelled the connect: the address did not answer */
	}
	return WRB_BC_IGNORE;
}

int WrbBindNoteConnect(WRB_BIND_POLICY *p, int was_bound, int ok, uint64_t now_ms)
{
	if (!was_bound || p->Have == 0u) {
		return 0; /* a wildcard connect says nothing about the table's address; after the fallback nothing is counted */
	}
	if (ok) {
		p->Fails = 0u;
		return 0;
	}
	if (now_ms < p->StartMs || now_ms - p->StartMs < (uint64_t)WRB_BIND_GRACE_MS) {
		return 0; /* the boot NIC has no address yet (about 30 s at every boot, design 29.4): a failure now is not evidence against the table's address */
	}
	if (p->Fails < UINT32_MAX) {
		p->Fails++;
	}
	if (p->Fails < WRB_BIND_FALLBACK_FAILS) {
		return 0;
	}
	p->Have = 0u;
	p->FellBack = 1u;
	return 1;
}

/* ---- the state machine --------------------------------------------------------------------------------------------------------- */

static void reset_runtime(WRB_SLOT_SM *s)
{
	s->State = WRB_SS_FREE;
	s->Inflight = 0u;
	s->Id = WR_CONN_NONE;
	s->Err = 0;
	s->ErrSet = 0u;
	s->HaveSocket = 0u;
	s->ClosePosted = 0u;
	s->CancelPosted = 0u;
	s->Fault = 0u;
	s->Polite = 0u;
	s->DiscPosted = 0u;
	s->DiscDone = 0u;
	s->PeerEof = 0u;
	s->DiscCancelPosted = 0u;
	s->DeadlineMs = WR_DEADLINE_NONE;
	s->PoliteUntilMs = WR_DEADLINE_NONE;
	s->RxPosted = 0u;
	s->RxHave = 0u;
	s->RxOff = 0u;
	s->TxHead = 0u;
	s->TxLen = 0u;
	s->TxPosted = 0u;
}

void WrbSlotInit(WRB_SLOT_SM *s, uint32_t rx_size, uint32_t tx_size)
{
	WR_MEMSET(s, 0, sizeof(*s));
	s->RxSize = rx_size;
	s->TxSize = tx_size;
	reset_runtime(s);
}

int WrbSlotBegin(WRB_SLOT_SM *s, wr_conn_id id, uint64_t now_ms, uint32_t timeout_ms)
{
	if (s->State != WRB_SS_FREE || s->Inflight != 0u) {
		return 0;
	}
	reset_runtime(s);
	s->State = WRB_SS_CONNECTING;
	s->Id = id;
	s->DeadlineMs = add_sat(now_ms, timeout_ms != 0u ? timeout_ms : WRB_SLOT_CONNECT_DEFAULT_MS);
	return 1;
}

void WrbSlotPosted(WRB_SLOT_SM *s, uint32_t kind)
{
	s->Inflight |= kind;
	if (kind == WRB_K_CLOSE) {
		s->ClosePosted = 1u;
		s->Polite = 0u; /* the close is out: whatever of the goodbye is left is the close's to cancel, and no polite deadline means anything now */
		s->PoliteUntilMs = WR_DEADLINE_NONE;
	} else if (kind == WRB_K_DISC) {
		s->DiscPosted = 1u;
	}
}

void WrbSlotCancelPosted(WRB_SLOT_SM *s)
{
	s->CancelPosted = 1u;
}

void WrbSlotCancelDiscPosted(WRB_SLOT_SM *s)
{
	s->DiscCancelPosted = 1u;
}

int WrbSlotBeginClose(WRB_SLOT_SM *s, int32_t err, uint64_t now_ms)
{
	if (s->State != WRB_SS_CONNECTING && s->State != WRB_SS_UP) {
		return 0;
	}
	s->State = WRB_SS_CLOSING;
	if (!s->ErrSet) {
		s->Err = err;
		s->ErrSet = 1u;
	}
	s->DeadlineMs = add_sat(now_ms, WRB_SLOT_CLOSE_DEADLINE_MS);
	s->RxHave = 0u; /* nothing staged is worth pushing into a connection that is going away */
	s->RxOff = 0u;
	return 1;
}

int WrbSlotBeginClosePolite(WRB_SLOT_SM *s, int32_t err, uint64_t now_ms, uint32_t polite_ms)
{
	int was_up = (s->State == WRB_SS_UP && s->HaveSocket);

	if (!WrbSlotBeginClose(s, err, now_ms)) {
		return 0;
	}
	if (was_up && polite_ms != 0u) {
		s->Polite = 1u;
		s->PoliteUntilMs = add_sat(now_ms, polite_ms);
		s->DeadlineMs = add_sat(add_sat(now_ms, polite_ms), WRB_SLOT_CLOSE_DEADLINE_MS);
	}
	return 1;
}

void WrbSlotDiscDone(WRB_SLOT_SM *s, int32_t ntstatus)
{
	s->Inflight &= ~WRB_K_DISC;
	s->DiscDone = 1u;
	if (!nts_ok(ntstatus)) {
		s->Polite = 0u; /* the connection cannot be ended politely any more: close it */
	}
}

WRB_CONNECT_RESULT WrbSlotConnectDone(WRB_SLOT_SM *s, int32_t ntstatus, uint64_t now_ms)
{
	s->Inflight &= ~WRB_K_CONNECT;
	if (s->State == WRB_SS_QUARANTINED) {
		return WRB_CR_FAILED; /* consumed and dropped; the slot is never reused */
	}
	if (nts_ok(ntstatus)) {
		s->HaveSocket = 1u;
		if (s->State == WRB_SS_CONNECTING) {
			s->State = WRB_SS_UP;
			s->DeadlineMs = WR_DEADLINE_NONE;
			return WRB_CR_UP;
		}
		return WRB_CR_CLOSE_SOCKET;
	}
	s->HaveSocket = 0u;
	(void)WrbSlotBeginClose(s, WrbSlotErrno(ntstatus), now_ms);
	return WRB_CR_FAILED;
}

WRB_RECV_RESULT WrbSlotRecvDone(WRB_SLOT_SM *s, int32_t ntstatus, uint64_t info, uint64_t now_ms)
{
	uint32_t posted = s->RxPosted;

	s->Inflight &= ~WRB_K_RECV;
	s->RxPosted = 0u;
	if (s->State == WRB_SS_CLOSING && s->Polite) {
		/* draining after our disconnect (or the receive that was already pending when the close began): the bytes are thrown away; the peer's
		 * own end, or any failure, or a count that makes no sense, means the connection is over and nothing more is waited for */
		if (!nts_ok(ntstatus) || info == 0u || info > (uint64_t)posted) {
			s->PeerEof = 1u;
		}
		return WRB_RR_IGNORED;
	}
	if (s->State != WRB_SS_UP) {
		return WRB_RR_IGNORED;
	}
	if (!nts_ok(ntstatus)) {
		(void)WrbSlotBeginClose(s, WrbSlotErrno(ntstatus), now_ms);
		return WRB_RR_ERROR;
	}
	if (info > (uint64_t)posted) {
		s->Fault = 1u;
		(void)WrbSlotBeginClose(s, WRB_ERR_EIO, now_ms);
		return WRB_RR_FAULT;
	}
	if (info == 0u) {
		(void)WrbSlotBeginClose(s, WRB_ERR_NONE, now_ms);
		return WRB_RR_EOF;
	}
	s->RxHave = (uint32_t)info;
	s->RxOff = 0u;
	return WRB_RR_DATA;
}

WRB_SEND_RESULT WrbSlotSendDone(WRB_SLOT_SM *s, int32_t ntstatus, uint64_t info, uint64_t now_ms)
{
	uint32_t posted = s->TxPosted;

	s->Inflight &= ~WRB_K_SEND;
	s->TxPosted = 0u;
	if (s->State != WRB_SS_UP) {
		return WRB_SR_IGNORED;
	}
	if (!nts_ok(ntstatus)) {
		(void)WrbSlotBeginClose(s, WrbSlotErrno(ntstatus), now_ms);
		return WRB_SR_ERROR;
	}
	if (info > (uint64_t)posted || info == 0u || (uint64_t)s->TxLen < info) {
		s->Fault = 1u;
		(void)WrbSlotBeginClose(s, WRB_ERR_EIO, now_ms);
		return WRB_SR_FAULT;
	}
	s->TxHead = (uint32_t)(((uint64_t)s->TxHead + info) % s->TxSize);
	s->TxLen -= (uint32_t)info;
	return WRB_SR_OK;
}

void WrbSlotCloseDone(WRB_SLOT_SM *s)
{
	s->Inflight &= ~WRB_K_CLOSE;
	s->HaveSocket = 0u;
}

WRB_SLOT_CMD WrbSlotNextCmd(const WRB_SLOT_SM *s)
{
	if (s->State != WRB_SS_CLOSING) {
		return WRB_SC_NONE;
	}
	if ((s->Inflight & WRB_K_CONNECT) != 0u) {
		return s->CancelPosted ? WRB_SC_NONE : WRB_SC_CANCEL_CONNECT;
	}
	if (s->HaveSocket && !s->ClosePosted) {
		if (s->Polite) {
			if (!s->DiscPosted) {
				/* our FIN goes out behind the bytes already handed to the transport: not while a send is still in flight */
				return (s->Inflight & WRB_K_SEND) != 0u ? WRB_SC_NONE : WRB_SC_POST_DISCONNECT;
			}
			if (!s->PeerEof && (s->Inflight & WRB_K_RECV) == 0u) {
				return WRB_SC_POST_DRAIN;
			}
			if (!(s->DiscDone && s->PeerEof)) {
				return WRB_SC_NONE; /* wait for the disconnect to complete and for the peer's end; WrbSlotDeadline ends the wait */
			}
		}
		if ((s->Inflight & WRB_K_DISC) != 0u && !s->DiscCancelPosted) {
			return WRB_SC_CANCEL_DISC; /* the polite phase is over (Polite is clear here) with our disconnect still pending: cancel it, then close */
		}
		return WRB_SC_POST_CLOSE;
	}
	if (s->Inflight != 0u || s->HaveSocket) {
		return WRB_SC_NONE;
	}
	return WRB_SC_REPORT;
}

void WrbSlotReported(WRB_SLOT_SM *s)
{
	reset_runtime(s);
}

WRB_DEADLINE_RESULT WrbSlotDeadline(WRB_SLOT_SM *s, uint64_t now_ms)
{
	if (s->State == WRB_SS_CLOSING && s->Polite && now_ms >= s->PoliteUntilMs) {
		s->Polite = 0u; /* out of patience: whatever is still pending is cancelled by the close that follows */
		s->PoliteUntilMs = WR_DEADLINE_NONE;
		return WRB_DL_POLITE_OVER;
	}
	if (s->State == WRB_SS_CONNECTING && now_ms >= s->DeadlineMs) {
		(void)WrbSlotBeginClose(s, WRB_ERR_ETIMEDOUT, now_ms);
		return WRB_DL_CONNECT_TIMEOUT;
	}
	if (s->State == WRB_SS_CLOSING && now_ms >= s->DeadlineMs && WrbSlotNextCmd(s) != WRB_SC_REPORT) {
		s->State = WRB_SS_QUARANTINED;
		s->DeadlineMs = WR_DEADLINE_NONE;
		return WRB_DL_CLOSE_STUCK;
	}
	return WRB_DL_NONE;
}

uint64_t WrbSlotWake(const WRB_SLOT_SM *s)
{
	if (s->State == WRB_SS_CLOSING && s->Polite && s->PoliteUntilMs < s->DeadlineMs) {
		return s->PoliteUntilMs;
	}
	if (s->State == WRB_SS_CONNECTING || s->State == WRB_SS_CLOSING) {
		return s->DeadlineMs;
	}
	return WR_DEADLINE_NONE;
}

/* ---- receive staging -------------------------------------------------------------------------------------------------------- */

uint32_t WrbSlotRxPending(const WRB_SLOT_SM *s)
{
	return s->RxHave - s->RxOff;
}

void WrbSlotRxTaken(WRB_SLOT_SM *s, uint32_t n)
{
	uint32_t pending = WrbSlotRxPending(s);

	s->RxOff += min_u32(n, pending);
	if (s->RxOff == s->RxHave) {
		s->RxOff = 0u;
		s->RxHave = 0u;
	}
}

int WrbSlotWantRecv(const WRB_SLOT_SM *s, uint32_t *len)
{
	if (s->State != WRB_SS_UP || (s->Inflight & WRB_K_RECV) != 0u || s->RxHave != s->RxOff || s->RxSize == 0u) {
		return 0;
	}
	*len = s->RxSize;
	return 1;
}

void WrbSlotRecvPosted(WRB_SLOT_SM *s, uint32_t len)
{
	s->RxPosted = len;
	s->Inflight |= WRB_K_RECV;
}

/* ---- send ring ---------------------------------------------------------------------------------------------------------------- */

uint32_t WrbSlotTxRoom(const WRB_SLOT_SM *s)
{
	return s->TxSize - s->TxLen;
}

uint32_t WrbSlotTxCopyIn(WRB_SLOT_SM *s, uint8_t *ring, const wr_iov *iov, uint32_t n_iov)
{
	uint32_t total = 0u;
	uint32_t i;
	uint32_t tail;

	if (s->State != WRB_SS_UP || s->TxSize == 0u) {
		return 0u;
	}
	tail = (uint32_t)(((uint64_t)s->TxHead + s->TxLen) % s->TxSize);
	for (i = 0u; i < n_iov; i++) {
		const uint8_t *src = iov[i].base;
		size_t left = iov[i].len;

		if (src == NULL) {
			continue;
		}
		while (left > 0u && WrbSlotTxRoom(s) > 0u) {
			uint32_t chunk = min_u32(WrbSlotTxRoom(s), s->TxSize - tail);

			if ((size_t)chunk > left) {
				chunk = (uint32_t)left;
			}
			WR_MEMCPY(ring + tail, src, chunk);
			src += chunk;
			left -= chunk;
			tail = (tail + chunk) % s->TxSize;
			s->TxLen += chunk;
			total += chunk;
		}
	}
	return total;
}

int WrbSlotWantSend(const WRB_SLOT_SM *s, uint32_t *off, uint32_t *len)
{
	if (s->State != WRB_SS_UP || (s->Inflight & WRB_K_SEND) != 0u || s->TxLen == 0u) {
		return 0;
	}
	*off = s->TxHead;
	*len = min_u32(s->TxLen, s->TxSize - s->TxHead);
	return 1;
}

void WrbSlotSendPosted(WRB_SLOT_SM *s, uint32_t len)
{
	s->TxPosted = len;
	s->Inflight |= WRB_K_SEND;
}
