/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_wsk_slot_test.c - host test of the pure part of the WSK shim (wrb_wsk_slot.c): errno mapping, address policy, the slot state
 * machine and the send ring. No Windows header, no driver, no network. Build and run: tests/run_wsk_slot_test.sh.
 *
 * What a host test cannot show (the IRPs, the completion routines, the real WSK) is shown by the WinPE smoke test, design 14.2.
 */
#include <stdio.h>
#include <string.h>

#include "wrb_wsk_slot.h"

static unsigned g_checks;
static unsigned g_failed;

#define CHECK(cond)                                                                                                    \
	do {                                                                                                           \
		g_checks++;                                                                                            \
		if (!(cond)) {                                                                                         \
			g_failed++;                                                                                    \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                         \
		}                                                                                                      \
	} while (0)

/* deterministic xorshift, no libc rand */
static uint32_t g_rng = 0x1234567u;
static uint32_t rnd(void)
{
	g_rng ^= g_rng << 13;
	g_rng ^= g_rng >> 17;
	g_rng ^= g_rng << 5;
	return g_rng;
}

static wr_addr v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port)
{
	wr_addr x;

	memset(&x, 0, sizeof(x));
	x.family = WR_AF_IPV4;
	x.ip[0] = a;
	x.ip[1] = b;
	x.ip[2] = c;
	x.ip[3] = d;
	x.port = port;
	return x;
}

static wr_addr v6(const uint8_t ip[16], uint16_t port)
{
	wr_addr x;

	memset(&x, 0, sizeof(x));
	x.family = WR_AF_IPV6;
	memcpy(x.ip, ip, 16);
	x.port = port;
	return x;
}

static void test_errno(void)
{
	CHECK(WrbSlotErrno(0) == WRB_ERR_NONE);
	CHECK(WrbSlotErrno(0x00000103) == WRB_ERR_NONE); /* STATUS_PENDING-class success values are not failures */
	CHECK(WrbSlotErrno(WRB_NTS_TIMEOUT) == WRB_ERR_ETIMEDOUT);
	CHECK(WrbSlotErrno(WRB_NTS_IO_TIMEOUT) == WRB_ERR_ETIMEDOUT);
	CHECK(WrbSlotErrno(WRB_NTS_CANCELLED) == WRB_ERR_ECANCELED);
	CHECK(WrbSlotErrno(WRB_NTS_CONNECTION_REFUSED) == WRB_ERR_ECONNREFUSED);
	CHECK(WrbSlotErrno(WRB_NTS_CONNECTION_RESET) == WRB_ERR_ECONNRESET);
	CHECK(WrbSlotErrno(WRB_NTS_CONNECTION_DISCONNECTED) == WRB_ERR_ECONNRESET);
	CHECK(WrbSlotErrno(WRB_NTS_REMOTE_DISCONNECT) == WRB_ERR_ECONNRESET);
	CHECK(WrbSlotErrno(WRB_NTS_FILE_FORCED_CLOSED) == WRB_ERR_ECONNRESET);
	CHECK(WrbSlotErrno(WRB_NTS_CONNECTION_ABORTED) == WRB_ERR_ECONNABORTED);
	CHECK(WrbSlotErrno(WRB_NTS_LOCAL_DISCONNECT) == WRB_ERR_ECONNABORTED);
	CHECK(WrbSlotErrno(WRB_NTS_NETWORK_UNREACHABLE) == WRB_ERR_ENETUNREACH);
	CHECK(WrbSlotErrno(WRB_NTS_HOST_UNREACHABLE) == WRB_ERR_ENETUNREACH);
	CHECK(WrbSlotErrno(WRB_NTS_DEVICE_NOT_READY) == WRB_ERR_ENETDOWN);
	CHECK(WrbSlotErrno(WRB_NTS_INSUFFICIENT_RESOURCES) == WRB_ERR_ENOMEM);
	CHECK(WrbSlotErrno((int32_t)0xC0000001) == WRB_ERR_EIO); /* STATUS_UNSUCCESSFUL: unknown failure, never 0 */
	CHECK(WrbSlotErrno((int32_t)0x80000005) == WRB_ERR_EIO); /* a warning-class value is still not success */
	CHECK(WrbSlotErrno((int32_t)0xFFFFFFFF) == WRB_ERR_EIO);
}

static void test_addr(void)
{
	static const uint8_t lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
	static const uint8_t any6[16] = {0};
	static const uint8_t mc6[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
	static const uint8_t gu6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
	static const uint8_t ll6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
	static const uint8_t m4ok[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 77, 0, 10};
	static const uint8_t m4lo[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1};
	static const uint8_t m4bc[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 255, 255, 255, 255};
	static const uint8_t m4mc[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 224, 0, 0, 1};
	static const uint8_t compat[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1};
	static const uint8_t compat2[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1};
	wr_addr allow[2];
	wr_addr a;

	/* ordinary and private addresses are reachable */
	a = v4(10, 77, 0, 10, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_OK);
	a = v4(192, 168, 1, 1, 6789);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_OK);
	a = v4(169, 254, 1, 1, 6789);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_OK); /* link-local stays reachable on purpose */
	a = v4(240, 0, 0, 1, 6789);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_OK);
	/* refusals */
	a = v4(0, 0, 0, 0, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_UNSPEC);
	a = v4(0, 1, 2, 3, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_UNSPEC);
	a = v4(224, 0, 0, 1, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_MULTICAST);
	a = v4(239, 255, 255, 255, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_MULTICAST);
	a = v4(255, 255, 255, 255, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_BROADCAST);
	a = v4(127, 0, 0, 1, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_LOOPBACK);
	a = v4(127, 200, 3, 4, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_LOOPBACK);
	a = v4(10, 0, 0, 1, 0);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_BAD); /* port 0 */
	a = v4(10, 0, 0, 1, 80);
	a.family = 0;
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_BAD);
	a.family = 5;
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_BAD);
	CHECK(WrbSlotAddrCheck(NULL, NULL, 0) == WRB_ADDR_BAD);

	/* IPv6 */
	a = v6(lo6, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_LOOPBACK);
	a = v6(any6, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_UNSPEC);
	a = v6(mc6, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_MULTICAST);
	a = v6(gu6, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_OK);
	a = v6(ll6, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_OK);
	/* IPv4-mapped IPv6 cannot be used to slip past the IPv4 rules */
	a = v6(m4ok, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_OK);
	a = v6(m4lo, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_LOOPBACK);
	a = v6(m4bc, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_BROADCAST);
	a = v6(m4mc, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_MULTICAST);
	a = v6(compat, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_UNSPEC);
	a = v6(compat2, 3300);
	CHECK(WrbSlotAddrCheck(&a, NULL, 0) == WRB_ADDR_UNSPEC);

	/* the loopback exception: only the exact configured address (family, ip, port), nonce ignored; nothing else is excused */
	allow[0] = v4(127, 0, 0, 1, 3300);
	allow[1] = v6(lo6, 6789);
	a = v4(127, 0, 0, 1, 3300);
	a.nonce = 99;
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_OK);
	a = v4(127, 0, 0, 1, 3301);
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_LOOPBACK);
	a = v4(127, 0, 0, 2, 3300);
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_LOOPBACK);
	a = v6(lo6, 6789);
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_OK);
	a = v6(lo6, 3300);
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_LOOPBACK); /* the v4 entry does not excuse the v6 address */
	a = v6(m4lo, 3300);
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_LOOPBACK); /* the mapped form is not the configured literal */
	a = v4(0, 0, 0, 0, 3300);
	allow[0] = a;
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_UNSPEC); /* an allow entry never excuses anything but loopback */
	a = v4(224, 0, 0, 1, 3300);
	allow[0] = a;
	CHECK(WrbSlotAddrCheck(&a, allow, 2) == WRB_ADDR_MULTICAST);

	CHECK(WrbSlotAddrErrno(WRB_ADDR_OK) == WRB_ERR_NONE);
	CHECK(WrbSlotAddrErrno(WRB_ADDR_BAD) == WRB_ERR_EINVAL);
	CHECK(WrbSlotAddrErrno(WRB_ADDR_LOOPBACK) == WRB_ERR_EACCES);
	CHECK(WrbSlotAddrErrno(WRB_ADDR_MULTICAST) == WRB_ERR_EACCES);
}

#define RX 4096u
#define TX 4096u
#define ID1 0x00010003u
#define ID2 0x00020003u

static void test_connect_report(void)
{
	WRB_SLOT_SM s;

	/* a clean life: connect ok, orderly close from the core */
	WrbSlotInit(&s, RX, TX);
	CHECK(s.State == WRB_SS_FREE);
	CHECK(WrbSlotBegin(&s, ID1, 1000, 5000) == 1);
	CHECK(s.State == WRB_SS_CONNECTING);
	CHECK(s.DeadlineMs == 6000);
	CHECK(WrbSlotWake(&s) == 6000);
	CHECK(WrbSlotBegin(&s, ID2, 1000, 5000) == 0); /* busy */
	CHECK(s.Id == ID1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	CHECK(WrbSlotBegin(&s, ID2, 1000, 5000) == 0);
	CHECK(WrbSlotConnectDone(&s, 0, 1100) == WRB_CR_UP);
	CHECK(s.State == WRB_SS_UP && s.HaveSocket && s.Inflight == 0);
	CHECK(WrbSlotWake(&s) == WR_DEADLINE_NONE);
	CHECK(WrbSlotDeadline(&s, 999999) == WRB_DL_NONE); /* UP has no deadline */
	CHECK(WrbSlotBeginClose(&s, 0, 2000) == 1);
	CHECK(s.State == WRB_SS_CLOSING && s.Err == 0 && s.ErrSet);
	CHECK(WrbSlotBeginClose(&s, WRB_ERR_ECONNRESET, 2001) == 0); /* the first reason stays */
	CHECK(s.Err == 0);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);
	WrbSlotPosted(&s, WRB_K_CLOSE);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	CHECK(WrbSlotWake(&s) == 2000 + WRB_SLOT_CLOSE_DEADLINE_MS);
	WrbSlotCloseDone(&s);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT);
	WrbSlotReported(&s);
	CHECK(s.State == WRB_SS_FREE && s.Id == WR_CONN_NONE && s.RxSize == RX && s.TxSize == TX);
	CHECK(WrbSlotBegin(&s, ID2, 3000, 0) == 1); /* the slot is reusable at once; timeout 0 gets the default */
	CHECK(s.DeadlineMs == 3000 + WRB_SLOT_CONNECT_DEFAULT_MS);

	/* a connect that fails (refused): no socket, report with the errno, nothing to close */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, WRB_NTS_CONNECTION_REFUSED, 10) == WRB_CR_FAILED);
	CHECK(s.State == WRB_SS_CLOSING && !s.HaveSocket);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT);
	CHECK(s.Err == WRB_ERR_ECONNREFUSED);
	WrbSlotReported(&s);

	/* a policy refusal before anything was posted (the "synchronous failure"): report at once */
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	CHECK(WrbSlotBeginClose(&s, WRB_ERR_EACCES, 0) == 1);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT && s.Err == WRB_ERR_EACCES);
	WrbSlotReported(&s);
	CHECK(s.State == WRB_SS_FREE);
}

static void test_connect_deadline(void)
{
	WRB_SLOT_SM s;

	/* deadline: cancel the connect, the completion says CANCELLED, the report says ETIMEDOUT (the first reason wins) */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 100, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotDeadline(&s, 1099) == WRB_DL_NONE);
	CHECK(WrbSlotDeadline(&s, 1100) == WRB_DL_CONNECT_TIMEOUT);
	CHECK(s.State == WRB_SS_CLOSING && s.Err == WRB_ERR_ETIMEDOUT);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_CANCEL_CONNECT);
	WrbSlotCancelPosted(&s);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	CHECK(WrbSlotConnectDone(&s, WRB_NTS_CANCELLED, 1105) == WRB_CR_FAILED);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT);
	CHECK(s.Err == WRB_ERR_ETIMEDOUT);
	WrbSlotReported(&s);

	/* the connect won the race against the cancel: the socket exists and is closed, still ETIMEDOUT */
	CHECK(WrbSlotBegin(&s, ID1, 100, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotDeadline(&s, 1100) == WRB_DL_CONNECT_TIMEOUT);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_CANCEL_CONNECT);
	WrbSlotCancelPosted(&s);
	CHECK(WrbSlotConnectDone(&s, 0, 1101) == WRB_CR_CLOSE_SOCKET);
	CHECK(s.State == WRB_SS_CLOSING && s.HaveSocket);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);
	WrbSlotPosted(&s, WRB_K_CLOSE);
	WrbSlotCloseDone(&s);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT);
	CHECK(s.Err == WRB_ERR_ETIMEDOUT);
	WrbSlotReported(&s);

	/* the core asks to CLOSE while the connect is still pending: cancel, then the completion decides */
	CHECK(WrbSlotBegin(&s, ID1, 100, 10000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotBeginClose(&s, 0, 200) == 1);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_CANCEL_CONNECT);
	WrbSlotCancelPosted(&s);
	CHECK(WrbSlotConnectDone(&s, WRB_NTS_CANCELLED, 201) == WRB_CR_FAILED);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT && s.Err == 0);
	WrbSlotReported(&s);

	/* a close that never finishes: quarantine, and never a report */
	CHECK(WrbSlotBegin(&s, ID1, 100, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotDeadline(&s, 1100) == WRB_DL_CONNECT_TIMEOUT);
	WrbSlotCancelPosted(&s);
	CHECK(WrbSlotDeadline(&s, 1100 + WRB_SLOT_CLOSE_DEADLINE_MS - 1) == WRB_DL_NONE);
	CHECK(WrbSlotDeadline(&s, 1100 + WRB_SLOT_CLOSE_DEADLINE_MS) == WRB_DL_CLOSE_STUCK);
	CHECK(s.State == WRB_SS_QUARANTINED);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	CHECK(WrbSlotWake(&s) == WR_DEADLINE_NONE);
	CHECK(WrbSlotBegin(&s, ID2, 9999999, 10) == 0); /* never reused */
	CHECK(WrbSlotBeginClose(&s, 0, 0) == 0);
	CHECK(WrbSlotConnectDone(&s, 0, 0) == WRB_CR_FAILED); /* a late completion is consumed without effect */
	CHECK(s.State == WRB_SS_QUARANTINED);

	/* a quiet slot past its close deadline is reported, not quarantined: the pump reports before it looks at deadlines, but even if it
	 * did not, "quiet" is not "stuck" */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 10) == 1);
	CHECK(WrbSlotBeginClose(&s, WRB_ERR_EACCES, 0) == 1);
	CHECK(WrbSlotDeadline(&s, 1000000) == WRB_DL_NONE);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT);
}

static void test_rx(void)
{
	WRB_SLOT_SM s;
	uint32_t len = 0;

	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	CHECK(WrbSlotWantRecv(&s, &len) == 0); /* not UP yet */
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	CHECK(WrbSlotWantRecv(&s, &len) == 1 && len == RX);
	WrbSlotRecvPosted(&s, len);
	CHECK(WrbSlotWantRecv(&s, &len) == 0); /* one receive at a time */
	CHECK(s.Inflight == WRB_K_RECV);

	/* 100 bytes arrive; the core takes 60, then 40 */
	CHECK(WrbSlotRecvDone(&s, 0, 100, 5) == WRB_RR_DATA);
	CHECK(WrbSlotRxPending(&s) == 100);
	CHECK(WrbSlotWantRecv(&s, &len) == 0); /* staged bytes: the next receive waits (backpressure) */
	WrbSlotRxTaken(&s, 60);
	CHECK(WrbSlotRxPending(&s) == 40 && s.RxOff == 60);
	CHECK(WrbSlotWantRecv(&s, &len) == 0);
	WrbSlotRxTaken(&s, 40);
	CHECK(WrbSlotRxPending(&s) == 0 && s.RxHave == 0 && s.RxOff == 0);
	CHECK(WrbSlotWantRecv(&s, &len) == 1);
	WrbSlotRxTaken(&s, 7); /* taking more than there is cannot underflow */
	CHECK(WrbSlotRxPending(&s) == 0);

	/* a provider that reports more bytes than were posted: a fault, nothing accepted, the slot closes with EIO */
	WrbSlotRecvPosted(&s, len);
	CHECK(WrbSlotRecvDone(&s, 0, (uint64_t)RX + 1, 6) == WRB_RR_FAULT);
	CHECK(s.Fault && s.State == WRB_SS_CLOSING && s.Err == WRB_ERR_EIO && WrbSlotRxPending(&s) == 0);

	/* a huge 64-bit count must not truncate into a small valid-looking one */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	WrbSlotRecvPosted(&s, RX);
	CHECK(WrbSlotRecvDone(&s, 0, 0x100000010ull, 6) == WRB_RR_FAULT);
	CHECK(s.State == WRB_SS_CLOSING && WrbSlotRxPending(&s) == 0);
	WrbSlotInit(&s, RX, TX);

	/* graceful EOF */
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	WrbSlotRecvPosted(&s, RX);
	CHECK(WrbSlotRecvDone(&s, 0, 0, 7) == WRB_RR_EOF);
	CHECK(s.State == WRB_SS_CLOSING && s.Err == 0 && s.ErrSet);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);

	/* an error */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	WrbSlotRecvPosted(&s, RX);
	CHECK(WrbSlotRecvDone(&s, WRB_NTS_CONNECTION_RESET, 0, 7) == WRB_RR_ERROR);
	CHECK(s.Err == WRB_ERR_ECONNRESET);
	/* the receive IRP the close cancels: dropped */
	WrbSlotRecvPosted(&s, RX);
	CHECK(WrbSlotRecvDone(&s, WRB_NTS_CANCELLED, 0, 8) == WRB_RR_IGNORED);
	CHECK(s.Err == WRB_ERR_ECONNRESET);
}

static void fill(uint8_t *p, uint32_t n, uint32_t seed)
{
	uint32_t i;

	for (i = 0; i < n; i++) {
		p[i] = (uint8_t)(seed + i * 7u + (i >> 8));
	}
}

static void test_tx(void)
{
	WRB_SLOT_SM s;
	static uint8_t ring[TX];
	static uint8_t a[3000], b[3000];
	wr_iov iov[2];
	uint32_t off = 0, len = 0, got;

	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	fill(a, sizeof(a), 1);
	fill(b, sizeof(b), 101);
	iov[0].base = a;
	iov[0].len = 10;
	CHECK(WrbSlotTxCopyIn(&s, ring, iov, 1) == 0); /* not UP: nothing is accepted */
	CHECK(s.TxLen == 0);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	CHECK(WrbSlotWantSend(&s, &off, &len) == 0);
	CHECK(WrbSlotTxRoom(&s) == TX);

	iov[0].base = a;
	iov[0].len = 3000;
	iov[1].base = b;
	iov[1].len = 3000;
	got = WrbSlotTxCopyIn(&s, ring, iov, 2);
	CHECK(got == TX); /* room bound */
	CHECK(s.TxLen == TX && WrbSlotTxRoom(&s) == 0);
	CHECK(memcmp(ring, a, 3000) == 0 && memcmp(ring + 3000, b, TX - 3000) == 0);
	CHECK(WrbSlotWantSend(&s, &off, &len) == 1 && off == 0 && len == TX);
	WrbSlotSendPosted(&s, len);
	CHECK(WrbSlotWantSend(&s, &off, &len) == 0); /* one send at a time */
	CHECK(WrbSlotTxCopyIn(&s, ring, iov, 2) == 0); /* full */

	/* a short completion: 1000 bytes went, the rest stays */
	CHECK(WrbSlotSendDone(&s, 0, 1000, 5) == WRB_SR_OK);
	CHECK(s.TxHead == 1000 && s.TxLen == TX - 1000 && s.Inflight == 0);
	CHECK(WrbSlotTxRoom(&s) == 1000);
	/* refill behind the unsent bytes: wraps to the start of the ring */
	iov[0].base = b;
	iov[0].len = 600;
	got = WrbSlotTxCopyIn(&s, ring, iov, 1);
	CHECK(got == 600 && s.TxLen == TX - 400);
	CHECK(memcmp(ring, b, 600) == 0);
	CHECK(WrbSlotWantSend(&s, &off, &len) == 1 && off == 1000 && len == TX - 1000); /* the contiguous run up to the end of the ring */
	WrbSlotSendPosted(&s, len);
	CHECK(WrbSlotSendDone(&s, 0, len, 6) == WRB_SR_OK);
	CHECK(s.TxHead == 0 && s.TxLen == 600);
	CHECK(WrbSlotWantSend(&s, &off, &len) == 1 && off == 0 && len == 600);
	WrbSlotSendPosted(&s, len);
	/* provider faults: more than posted */
	CHECK(WrbSlotSendDone(&s, 0, 601, 7) == WRB_SR_FAULT);
	CHECK(s.State == WRB_SS_CLOSING && s.Err == WRB_ERR_EIO && s.Fault);

	/* success with zero bytes is a fault, not progress */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	iov[0].base = a;
	iov[0].len = 100;
	CHECK(WrbSlotTxCopyIn(&s, ring, iov, 1) == 100);
	CHECK(WrbSlotWantSend(&s, &off, &len) == 1);
	WrbSlotSendPosted(&s, len);
	CHECK(WrbSlotSendDone(&s, 0, 0, 7) == WRB_SR_FAULT);
	CHECK(s.State == WRB_SS_CLOSING);

	/* an error completion, then the cancelled leftovers are ignored */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	CHECK(WrbSlotTxCopyIn(&s, ring, iov, 1) == 100);
	WrbSlotSendPosted(&s, 100);
	CHECK(WrbSlotSendDone(&s, WRB_NTS_CONNECTION_ABORTED, 0, 7) == WRB_SR_ERROR);
	CHECK(s.Err == WRB_ERR_ECONNABORTED);
	WrbSlotSendPosted(&s, 100);
	CHECK(WrbSlotSendDone(&s, WRB_NTS_CANCELLED, 0, 8) == WRB_SR_IGNORED);

	/* NULL gather entries and empty ones are skipped */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);
	iov[0].base = NULL;
	iov[0].len = 50;
	iov[1].base = a;
	iov[1].len = 0;
	CHECK(WrbSlotTxCopyIn(&s, ring, iov, 2) == 0);
}

/* The byte at stream position `pos` of the model. */
static uint8_t pat(uint32_t pos)
{
	return (uint8_t)(pos * 31u + 5u);
}

/* A long random sequence against a byte-stream model: what goes into the ring comes out of WantSend / SendDone in order, whole, once. */
static void test_tx_stream(void)
{
	WRB_SLOT_SM s;
	static uint8_t ring[TX];
	static uint8_t buf[3100];
	uint32_t produced = 0; /* bytes accepted into the ring so far */
	uint32_t delivered = 0; /* bytes completed by SendDone so far */
	uint32_t round;

	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(&s, 0, 1) == WRB_CR_UP);

	for (round = 0; round < 20000; round++) {
		uint32_t op = rnd() % 3u;

		if (op == 0u) { /* the core offers up to two pieces: the stream from `produced` on; the ring takes what fits */
			wr_iov iov[2];
			uint32_t n = 1u + rnd() % 2u, i, k = 0, got, o = 0;

			for (i = 0; i < n; i++) {
				iov[i].len = 1u + rnd() % 1500u;
				k += (uint32_t)iov[i].len;
			}
			for (i = 0; i < k; i++) {
				buf[i] = pat(produced + i);
			}
			for (i = 0; i < n; i++) {
				iov[i].base = buf + o;
				o += (uint32_t)iov[i].len;
			}
			got = WrbSlotTxCopyIn(&s, ring, iov, n);
			CHECK(got <= k && got <= TX);
			produced += got;
		} else if (op == 1u) { /* post a send if possible: the run must be contiguous and exactly the bytes at the head */
			uint32_t off = 0, len = 0;

			if (WrbSlotWantSend(&s, &off, &len)) {
				uint32_t i;

				CHECK(off == s.TxHead && len > 0 && len <= s.TxLen && len <= TX - off);
				for (i = 0; i < len; i++) {
					CHECK(ring[off + i] == pat(delivered + i));
				}
				WrbSlotSendPosted(&s, len);
			}
		} else if ((s.Inflight & WRB_K_SEND) != 0u) { /* complete the send in flight with a random short count */
			uint32_t n = 1u + rnd() % s.TxPosted;

			CHECK(WrbSlotSendDone(&s, 0, n, 9) == WRB_SR_OK);
			delivered += n;
		}
		CHECK(s.TxLen <= TX);
		CHECK(s.TxLen == produced - delivered);
	}
	CHECK(produced > 100000);
}

/* The polite close of a detach (design 5.6): our disconnect, a drain until the peer's end, then the close; and every way it can stop early. */
static void connected(WRB_SLOT_SM *s, uint64_t now)
{
	WrbSlotInit(s, RX, TX);
	CHECK(WrbSlotBegin(s, ID1, now, 1000) == 1);
	WrbSlotPosted(s, WRB_K_CONNECT);
	CHECK(WrbSlotConnectDone(s, 0, now) == WRB_CR_UP);
	WrbSlotRecvPosted(s, RX); /* a receive is always pending on an UP socket */
}

static void test_polite(void)
{
	WRB_SLOT_SM s;

	/* the whole goodbye: the pending receive is drained, FIN out, the peer's end seen, then the close */
	connected(&s, 100);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 200, WRB_SLOT_POLITE_MS) == 1);
	CHECK(s.State == WRB_SS_CLOSING && s.Polite && s.ErrSet && s.Err == 0);
	CHECK(s.PoliteUntilMs == 200 + WRB_SLOT_POLITE_MS);
	CHECK(s.DeadlineMs == 200 + WRB_SLOT_POLITE_MS + WRB_SLOT_CLOSE_DEADLINE_MS);
	CHECK(WrbSlotWake(&s) == 200 + WRB_SLOT_POLITE_MS);        /* the earlier of the two */
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_DISCONNECT);       /* no send in flight: the FIN goes first */
	WrbSlotPosted(&s, WRB_K_DISC);
	CHECK(s.DiscPosted && (s.Inflight & WRB_K_DISC) != 0u);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);                  /* the old receive is still in flight: wait */
	CHECK(WrbSlotRecvDone(&s, 0, 100, 210) == WRB_RR_IGNORED); /* data that arrived meanwhile is thrown away */
	CHECK(!s.PeerEof && s.RxHave == 0u);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_DRAIN);
	WrbSlotRecvPosted(&s, s.RxSize);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	WrbSlotDiscDone(&s, 0);
	CHECK(s.DiscDone && s.Polite);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);                  /* our end is done, the peer's is not */
	CHECK(WrbSlotRecvDone(&s, 0, 0, 220) == WRB_RR_IGNORED);   /* zero bytes: the peer's FIN */
	CHECK(s.PeerEof);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);
	WrbSlotPosted(&s, WRB_K_CLOSE);
	WrbSlotCloseDone(&s);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT && s.Err == 0);
	WrbSlotReported(&s);
	CHECK(s.State == WRB_SS_FREE && !s.Polite && !s.DiscPosted && !s.DiscDone && !s.PeerEof && s.PoliteUntilMs == WR_DEADLINE_NONE);

	/* a send in flight holds the FIN back until it is over (our bytes go out first) */
	connected(&s, 0);
	WrbSlotPosted(&s, WRB_K_SEND);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 10, 500) == 1);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	CHECK(WrbSlotSendDone(&s, 0, 1, 20) == WRB_SR_IGNORED);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_DISCONNECT);

	/* the peer ends first: our FIN still goes out, then the close */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 10, 500) == 1);
	CHECK(WrbSlotRecvDone(&s, 0, 0, 11) == WRB_RR_IGNORED && s.PeerEof);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_DISCONNECT);
	WrbSlotPosted(&s, WRB_K_DISC);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	WrbSlotDiscDone(&s, 0);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);

	/* a failed disconnect ends the politeness: close at once */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 10, 500) == 1);
	WrbSlotPosted(&s, WRB_K_DISC);
	WrbSlotDiscDone(&s, WRB_NTS_CONNECTION_RESET);
	CHECK(!s.Polite && WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);

	/* a receive that fails while draining is the end of the connection too */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 10, 500) == 1);
	WrbSlotPosted(&s, WRB_K_DISC);
	WrbSlotDiscDone(&s, 0);
	CHECK(WrbSlotRecvDone(&s, WRB_NTS_CONNECTION_RESET, 0, 12) == WRB_RR_IGNORED && s.PeerEof);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);

	/* a peer that never answers: the polite phase is bounded, then the close goes out and cancels what is pending; the hard deadline is later */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 1000, 300) == 1);
	WrbSlotPosted(&s, WRB_K_DISC);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE);
	CHECK(WrbSlotDeadline(&s, 1299) == WRB_DL_NONE);
	CHECK(WrbSlotDeadline(&s, 1300) == WRB_DL_POLITE_OVER && !s.Polite);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_CANCEL_DISC);         /* the disconnect is still pending: it is cancelled before the close goes out */
	CHECK(WrbSlotWake(&s) == 1000 + 300 + WRB_SLOT_CLOSE_DEADLINE_MS);
	WrbSlotCancelDiscPosted(&s);
	CHECK(s.DiscCancelPosted && (s.Inflight & WRB_K_DISC) != 0u); /* cancelled, not completed: still in flight until its completion is consumed */
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);          /* the cancel is asked once */
	WrbSlotPosted(&s, WRB_K_CLOSE);
	CHECK(!s.Polite && s.PoliteUntilMs == WR_DEADLINE_NONE); /* no stale politeness once the close is out */
	CHECK(WrbSlotDeadline(&s, 1300 + 1) == WRB_DL_NONE);     /* ... and no second POLITE_OVER while the close is in flight */
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_NONE); /* the disconnect and the receive IRPs are still to be consumed: not quiet */
	WrbSlotCloseDone(&s);
	WrbSlotDiscDone(&s, WRB_NTS_CANCELLED);
	CHECK(WrbSlotRecvDone(&s, WRB_NTS_CANCELLED, 0, 1301) == WRB_RR_IGNORED);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_REPORT);
	WrbSlotReported(&s);

	/* the polite phase ends with only the receive pending (the disconnect already completed): nothing to cancel, the close goes out at once */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 10, 100) == 1);
	WrbSlotPosted(&s, WRB_K_DISC);
	WrbSlotDiscDone(&s, 0);
	CHECK(WrbSlotDeadline(&s, 110) == WRB_DL_POLITE_OVER);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);
	/* the disconnect and the peer's end both seen: Polite and its deadline are cleared when the close is posted, so the wake-up is the close deadline */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 10, 100) == 1);
	WrbSlotPosted(&s, WRB_K_DISC);
	WrbSlotDiscDone(&s, 0);
	CHECK(WrbSlotRecvDone(&s, 0, 0, 20) == WRB_RR_IGNORED && s.PeerEof);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);
	WrbSlotPosted(&s, WRB_K_CLOSE);
	CHECK(!s.Polite && s.PoliteUntilMs == WR_DEADLINE_NONE);
	CHECK(WrbSlotWake(&s) == 10 + 100 + WRB_SLOT_CLOSE_DEADLINE_MS);
	CHECK(WrbSlotDeadline(&s, 10 + 100) == WRB_DL_NONE);
	CHECK(s.DiscCancelPosted == 0u);

	/* the hard deadline still quarantines a close that never completes, polite or not */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 0, 100) == 1);
	CHECK(WrbSlotDeadline(&s, 100) == WRB_DL_POLITE_OVER);
	WrbSlotPosted(&s, WRB_K_CLOSE);
	CHECK(WrbSlotDeadline(&s, 100 + WRB_SLOT_CLOSE_DEADLINE_MS - 1) == WRB_DL_NONE);
	CHECK(WrbSlotDeadline(&s, 100 + WRB_SLOT_CLOSE_DEADLINE_MS) == WRB_DL_CLOSE_STUCK && s.State == WRB_SS_QUARANTINED);

	/* a slot that is not connected is not greeted: CONNECTING gets the cancel of the ordinary close; FREE and CLOSING change nothing */
	WrbSlotInit(&s, RX, TX);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 0, 500) == 0); /* FREE */
	CHECK(WrbSlotBegin(&s, ID1, 0, 1000) == 1);
	WrbSlotPosted(&s, WRB_K_CONNECT);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 5, 500) == 1 && !s.Polite);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_CANCEL_CONNECT);
	CHECK(s.DeadlineMs == 5 + WRB_SLOT_CLOSE_DEADLINE_MS);
	connected(&s, 0);
	CHECK(WrbSlotBeginClose(&s, WRB_ERR_ECONNRESET, 5) == 1);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 6, 500) == 0 && !s.Polite && s.Err == WRB_ERR_ECONNRESET); /* already closing: the first reason and the immediate close stay */
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);
	/* a zero wait is an ordinary close */
	connected(&s, 0);
	CHECK(WrbSlotBeginClosePolite(&s, 0, 6, 0) == 1 && !s.Polite);
	CHECK(WrbSlotNextCmd(&s) == WRB_SC_POST_CLOSE);
}

/* Random events against the machine: invariants must hold in every reachable state. */
static void check_invariants(const WRB_SLOT_SM *s)
{
	CHECK(s->State <= WRB_SS_QUARANTINED);
	CHECK((s->Inflight & ~WRB_K_ALL) == 0u);
	if (s->State == WRB_SS_FREE) {
		CHECK(s->Inflight == 0u && !s->HaveSocket && s->Id == WR_CONN_NONE);
	}
	if (s->State == WRB_SS_UP) {
		CHECK(s->HaveSocket);
		CHECK((s->Inflight & (WRB_K_CONNECT | WRB_K_CLOSE)) == 0u);
	}
	if (s->State == WRB_SS_CLOSING && WrbSlotNextCmd(s) == WRB_SC_REPORT) {
		CHECK(s->Inflight == 0u && !s->HaveSocket); /* the report is only ever owed on a quiet slot */
	}
	CHECK(s->RxHave >= s->RxOff && s->RxHave <= s->RxSize);
	CHECK(s->TxLen <= s->TxSize && s->TxHead < s->TxSize);
	if (s->Polite) { /* a polite close exists only on a closing slot, and the close waits for our goodbye and the peer's, unless it ran out of time */
		CHECK(s->State == WRB_SS_CLOSING);
		if (s->HaveSocket && !s->ClosePosted) {
			CHECK((WrbSlotNextCmd(s) == WRB_SC_POST_CLOSE) == (s->DiscDone && s->PeerEof));
		}
	}
	if (s->State != WRB_SS_CLOSING) {
		CHECK(!s->Polite);
	}
	if ((s->Inflight & WRB_K_DISC) != 0u) {
		CHECK(s->DiscPosted && !s->DiscDone);
	}
	if (s->DiscCancelPosted) {
		CHECK(s->DiscPosted);
	}
	if (s->ClosePosted && s->DiscPosted && (s->Inflight & WRB_K_DISC) != 0u && !(s->DiscDone && s->PeerEof)) {
		CHECK(s->DiscCancelPosted); /* the close never goes out over a pending disconnect that was not cancelled, unless the goodbye was complete (then it is not pending) */
	}
}

static void test_random_machine(void)
{
	WRB_SLOT_SM s;
	uint32_t i, reported = 0, begun = 0, polite = 0, polite_closed = 0, cancelled_disc = 0;
	uint64_t now = 0;
	static uint8_t ring[TX];
	wr_iov iov;
	static uint8_t blob[500];

	WrbSlotInit(&s, RX, TX);
	fill(blob, sizeof(blob), 9);
	for (i = 0; i < 200000; i++) {
		uint32_t op = rnd() % 17u;
		uint32_t len, off;

		now += rnd() % 50u;
		switch (op) {
		case 0:
			if (WrbSlotBegin(&s, 0x10000u + (i & 0xffu) + 1u, now, rnd() % 400u)) {
				begun++;
				if (rnd() % 8u != 0u) {
					WrbSlotPosted(&s, WRB_K_CONNECT);
				} else {
					(void)WrbSlotBeginClose(&s, WRB_ERR_EACCES, now);
				}
			}
			break;
		case 1:
			if ((s.Inflight & WRB_K_CONNECT) != 0u) {
				(void)WrbSlotConnectDone(&s, rnd() % 2u ? 0 : WRB_NTS_CONNECTION_REFUSED, now);
			}
			break;
		case 2:
			if (WrbSlotWantRecv(&s, &len)) {
				WrbSlotRecvPosted(&s, len);
			}
			break;
		case 3:
			if ((s.Inflight & WRB_K_RECV) != 0u) {
				uint32_t r = rnd() % 4u;
				uint64_t n = r == 0u ? 0u : (r == 3u ? (uint64_t)RX + 1u : 1u + rnd() % RX);

				(void)WrbSlotRecvDone(&s, r == 1u ? WRB_NTS_CANCELLED : 0, n, now);
			}
			break;
		case 4:
			if (WrbSlotWantSend(&s, &off, &len)) {
				WrbSlotSendPosted(&s, len);
			}
			break;
		case 5:
			if ((s.Inflight & WRB_K_SEND) != 0u) {
				int32_t st = rnd() % 5u ? 0 : WRB_NTS_CONNECTION_RESET; /* sequenced: argument evaluation order differs between compilers */
				uint64_t n = rnd() % (s.TxPosted + 2u);

				(void)WrbSlotSendDone(&s, st, n, now);
			}
			break;
		case 6:
			iov.base = blob;
			iov.len = 1u + rnd() % sizeof(blob);
			(void)WrbSlotTxCopyIn(&s, ring, &iov, 1);
			break;
		case 7:
			WrbSlotRxTaken(&s, rnd() % 600u);
			break;
		case 8:
			(void)WrbSlotBeginClose(&s, (int32_t)(rnd() % 3u), now);
			break;
		case 9:
			(void)WrbSlotDeadline(&s, now);
			break;
		case 10:
			switch (WrbSlotNextCmd(&s)) {
			case WRB_SC_CANCEL_CONNECT:
				WrbSlotCancelPosted(&s);
				break;
			case WRB_SC_CANCEL_DISC:
				CHECK(!s.Polite && (s.Inflight & WRB_K_DISC) != 0u && !s.DiscCancelPosted && !s.ClosePosted);
				WrbSlotCancelDiscPosted(&s);
				cancelled_disc++;
				break;
			case WRB_SC_POST_CLOSE:
				if (s.DiscDone && s.PeerEof) {
					polite_closed++; /* the whole goodbye was seen before this close */
				}
				WrbSlotPosted(&s, WRB_K_CLOSE);
				CHECK(!s.Polite && s.PoliteUntilMs == WR_DEADLINE_NONE); /* the close is out: no stale politeness */
				break;
			case WRB_SC_POST_DISCONNECT:
				CHECK(s.Polite && !s.DiscPosted && (s.Inflight & WRB_K_SEND) == 0u);
				WrbSlotPosted(&s, WRB_K_DISC);
				break;
			case WRB_SC_POST_DRAIN:
				CHECK(s.Polite && s.DiscPosted && !s.PeerEof && (s.Inflight & WRB_K_RECV) == 0u);
				WrbSlotRecvPosted(&s, s.RxSize);
				break;
			case WRB_SC_REPORT:
				CHECK(s.Inflight == 0u && !s.HaveSocket);
				WrbSlotReported(&s);
				reported++;
				break;
			default:
				break;
			}
			break;
		case 11:
			if ((s.Inflight & WRB_K_CLOSE) != 0u) {
				WrbSlotCloseDone(&s);
			}
			break;
		case 12:
			if (WrbSlotBeginClosePolite(&s, 0, now, 1u + rnd() % 200u) && s.Polite) {
				polite++;
			}
			break;
		case 13:
			if ((s.Inflight & WRB_K_DISC) != 0u) {
				WrbSlotDiscDone(&s, rnd() % 4u ? 0 : WRB_NTS_CONNECTION_RESET);
			}
			break;
		case 14:
			if ((s.Inflight & WRB_K_RECV) != 0u && s.State == WRB_SS_CLOSING && s.Polite) { /* data, the peer's end, or a failure while draining */
				uint32_t r = rnd() % 3u;

				(void)WrbSlotRecvDone(&s, r == 2u ? WRB_NTS_CONNECTION_RESET : 0, r == 0u ? 1u + rnd() % RX : 0u, now);
			}
			break;
		default:
			/* the environment completes a leftover IRP of a closing slot (cancelled by the close) */
			if (s.State == WRB_SS_CLOSING) {
				if ((s.Inflight & WRB_K_DISC) != 0u) {
					WrbSlotDiscDone(&s, WRB_NTS_CANCELLED);
				}
				if ((s.Inflight & WRB_K_RECV) != 0u) {
					(void)WrbSlotRecvDone(&s, WRB_NTS_CANCELLED, 0, now);
				}
				if ((s.Inflight & WRB_K_SEND) != 0u) {
					(void)WrbSlotSendDone(&s, WRB_NTS_CANCELLED, 0, now);
				}
			}
			break;
		}
		check_invariants(&s);
		if (s.State == WRB_SS_QUARANTINED) { /* terminal: start over like a new driver load */
			WrbSlotInit(&s, RX, TX);
		}
	}
	CHECK(begun > 1000 && reported > 500);
	CHECK(polite > 100 && polite_closed > 8); /* the walk reaches the polite close, and its whole goodbye, many times */
	CHECK(cancelled_disc > 2);                /* ... and a polite phase that ran out with the disconnect still pending (rare in the walk, 4 of 180: the directed test is the proof) */
}


/* The bound local address and its fallback (Phase 4 part C, design 29.5; the grace of Phase 5 part A, design 30.2): bound failures count only from
 * WRB_BIND_GRACE_MS after the adapter's start; three of them in a row after that give the address up, once and for good. */
static void test_bind_policy(void)
{
	WRB_BIND_POLICY p;
	unsigned i;
	const uint64_t t0 = 7000u;                              /* the adapter's start on the engine's clock (any non-zero reading) */
	const uint64_t late = t0 + (uint64_t)WRB_BIND_GRACE_MS; /* the first reading at which a failure counts */

	CHECK(WRB_BIND_GRACE_MS == 45000u && WRB_BIND_FALLBACK_FAILS == 3u); /* owner decision of 2026-12-16 */

	/* no table address: nothing is bound, nothing is ever "given up" (at any age) */
	WrbBindInit(&p, 0, t0);
	CHECK(!WrbBindUse(&p));
	for (i = 0; i < 10; i++) {
		CHECK(WrbBindNoteConnect(&p, 0, 0, late + i) == 0);
		CHECK(WrbBindNoteConnect(&p, 1, 0, late + i) == 0); /* a bound completion that cannot happen without an address: still not a fallback */
	}
	CHECK(!WrbBindUse(&p) && !p.FellBack);

	/* the table's address: bound until the third failure in a row after the grace, which is reported exactly once */
	WrbBindInit(&p, 1, t0);
	CHECK(WrbBindUse(&p));
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0 && WrbBindUse(&p));
	CHECK(WrbBindNoteConnect(&p, 1, 0, late + 900) == 0 && WrbBindUse(&p));
	CHECK(WrbBindNoteConnect(&p, 1, 0, late + 1800) == 1);
	CHECK(!WrbBindUse(&p) && p.FellBack);
	for (i = 0; i < 20; i++) {
		CHECK(WrbBindNoteConnect(&p, 1, 0, late + 2000 + i) == 0); /* bound connects that were in flight: nothing more to say */
		CHECK(WrbBindNoteConnect(&p, 0, 0, late + 2000 + i) == 0);
		CHECK(WrbBindNoteConnect(&p, 1, 1, late + 2000 + i) == 0);
		CHECK(!WrbBindUse(&p) && p.FellBack);                    /* for good: a success does not bring the binding back */
	}

	/* the grace: failures younger than it are not counted, however many (the interface has no address for about 30 s of every boot) */
	WrbBindInit(&p, 1, t0);
	for (i = 0; i < 100; i++) {
		CHECK(WrbBindNoteConnect(&p, 1, 0, t0 + (uint64_t)i * 450u) == 0); /* 0 to 44.55 s: 100 failures */
	}
	CHECK(WrbBindUse(&p) && !p.FellBack && p.Fails == 0u);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late - 1u) == 0 && p.Fails == 0u);   /* one millisecond short */
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0 && p.Fails == 1u);       /* the first one that counts */
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0 && p.Fails == 2u);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 1 && !WrbBindUse(&p));

	/* the same boot as the logs of part C: failures every 0.9 s from 3 s, the interface answers at 37 s (a success), and nothing is ever given up */
	WrbBindInit(&p, 1, 3000u);
	for (i = 0; i < 40; i++) {
		CHECK(WrbBindNoteConnect(&p, 1, 0, 3000u + (uint64_t)i * 900u) == 0);
	}
	CHECK(WrbBindNoteConnect(&p, 1, 1, 37000u) == 0 && WrbBindUse(&p) && !p.FellBack && p.Fails == 0u);
	for (i = 0; i < 1000; i++) {
		CHECK(WrbBindNoteConnect(&p, 1, 1, 38000u + (uint64_t)i * 1000u) == 0); /* later successes: still bound */
	}
	CHECK(WrbBindUse(&p) && !p.FellBack);

	/* ... and the boot whose image has another address: the failures never stop, the fallback comes with the third one after the grace (about 48 s here) */
	WrbBindInit(&p, 1, 3000u);
	{
		uint64_t t;
		int fired = 0;
		uint64_t fired_at = 0;

		for (t = 3000u; t < 120000u && !fired; t += 900u) {
			if (WrbBindNoteConnect(&p, 1, 0, t) == 1) {
				fired = 1;
				fired_at = t;
			}
		}
		CHECK(fired && fired_at >= 3000u + WRB_BIND_GRACE_MS && fired_at <= 3000u + WRB_BIND_GRACE_MS + 3u * 900u);
		CHECK(!WrbBindUse(&p) && p.FellBack);
	}

	/* a clock that reads before the start (it cannot, but the arithmetic must not wrap into a huge age) counts as age 0 */
	WrbBindInit(&p, 1, t0);
	for (i = 0; i < 10; i++) {
		CHECK(WrbBindNoteConnect(&p, 1, 0, t0 - 1u - i) == 0);
	}
	CHECK(WrbBindNoteConnect(&p, 1, 0, 0u) == 0 && WrbBindUse(&p) && p.Fails == 0u);

	/* a start at a large clock reading (a machine that has been up for weeks): the grace is still 45 s */
	WrbBindInit(&p, 1, UINT64_MAX - 100000u);
	CHECK(WrbBindNoteConnect(&p, 1, 0, UINT64_MAX - 100000u + 44999u) == 0 && p.Fails == 0u);
	CHECK(WrbBindNoteConnect(&p, 1, 0, UINT64_MAX - 100000u + 45000u) == 0 && p.Fails == 1u);

	/* a success in between starts the count again: two, a success, two more is not a fallback */
	WrbBindInit(&p, 1, t0);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0);
	CHECK(WrbBindNoteConnect(&p, 1, 1, late) == 0 && p.Fails == 0u);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0 && WrbBindUse(&p));
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 1 && !WrbBindUse(&p));

	/* a connect made without the address (wildcard) neither counts nor resets */
	WrbBindInit(&p, 1, t0);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0);
	CHECK(WrbBindNoteConnect(&p, 0, 1, late) == 0 && p.Fails == 1u);
	CHECK(WrbBindNoteConnect(&p, 0, 0, late) == 0 && p.Fails == 1u);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0);
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 1);

	/* what a completion says: success is OK; only the stack's refusal of the local address is a failure that counts; every other failure is ignored */
	CHECK(WrbBindClassify(0) == WRB_BC_OK);
	CHECK(WrbBindClassify(WRB_NTS_INVALID_ADDRESS_COMPONENT) == WRB_BC_FAIL);
	CHECK(WrbBindIsAddressStatus(WRB_NTS_INVALID_ADDRESS_COMPONENT) && WRB_NTS_INVALID_ADDRESS_COMPONENT == (int32_t)0xC0000207);
	CHECK(WrbBindClassify(WRB_NTS_CONNECTION_REFUSED) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_TIMEOUT) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_IO_TIMEOUT) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_NETWORK_UNREACHABLE) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_HOST_UNREACHABLE) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_CANCELLED) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_CONNECTION_RESET) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_CONNECTION_ABORTED) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify(WRB_NTS_INSUFFICIENT_RESOURCES) == WRB_BC_IGNORE);
	CHECK(WrbBindClassify((int32_t)0xC0000141) == WRB_BC_IGNORE); /* STATUS_INVALID_ADDRESS: a bad address handle */
	CHECK(WrbBindClassify((int32_t)0xC0000208) == WRB_BC_IGNORE); /* STATUS_INVALID_ADDRESS_WILDCARD */
	CHECK(WrbBindClassify((int32_t)0xC000020A) == WRB_BC_IGNORE); /* STATUS_ADDRESS_ALREADY_EXISTS */
	CHECK(WrbBindClassify((int32_t)0xC000020B) == WRB_BC_IGNORE); /* STATUS_ADDRESS_CLOSED */
	CHECK(WrbBindClassify((int32_t)0xC0000239) == WRB_BC_IGNORE); /* STATUS_ADDRESS_NOT_ASSOCIATED */
	{
		/* the two boots of owner decision 2 of 2026-12-16, as the shim drives the policy (classify, then note only what is not ignored):
		 * (a) a monitor that is dead for ever: refusals, time-outs and unreachables from 3 s on never give the address up; (b) the image's address is wrong:
		 * the stack refuses the local address every time, and the fallback fires with the third failure after the grace. */
		static const int32_t dead[] = { WRB_NTS_CONNECTION_REFUSED, WRB_NTS_TIMEOUT, WRB_NTS_HOST_UNREACHABLE, WRB_NTS_NETWORK_UNREACHABLE, WRB_NTS_IO_TIMEOUT };
		uint64_t t;
		int fired = 0, n = 0;
		uint64_t fired_at = 0;

		WrbBindInit(&p, 1, 3000u);
		for (t = 3000u; t < 3600000u; t += 700u, n++) {         /* an hour of a dead monitor */
			WRB_BIND_CLASS c = WrbBindClassify(dead[n % 5]);
			if (c != WRB_BC_IGNORE && WrbBindNoteConnect(&p, 1, c == WRB_BC_OK, t) == 1) {
				fired = 1;
			}
		}
		CHECK(!fired && WrbBindUse(&p) && !p.FellBack && p.Fails == 0u);
		/* (b) the image's address is wrong: the stack refuses the local address every time */
		WrbBindInit(&p, 1, 3000u);
		fired = 0;
		for (t = 3000u; t < 120000u && !fired; t += 900u) {
			WRB_BIND_CLASS c = WrbBindClassify(WRB_NTS_INVALID_ADDRESS_COMPONENT);
			if (c != WRB_BC_IGNORE && WrbBindNoteConnect(&p, 1, c == WRB_BC_OK, t) == 1) {
				fired = 1;
				fired_at = t;
			}
		}
		CHECK(fired && fired_at >= 3000u + WRB_BIND_GRACE_MS && fired_at <= 3000u + WRB_BIND_GRACE_MS + 3u * 900u && !WrbBindUse(&p));
		/* a refusal between two address failures neither counts nor resets: two, a refusal, one more is the third */
		WrbBindInit(&p, 1, t0);
		CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 0 && WrbBindNoteConnect(&p, 1, 0, late) == 0);
		CHECK(WrbBindClassify(WRB_NTS_CONNECTION_REFUSED) == WRB_BC_IGNORE && p.Fails == 2u);
		CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 1);
	}

	/* the counter saturates instead of wrapping (it cannot get there, but the arithmetic must not depend on it) */
	WrbBindInit(&p, 1, t0);
	p.Fails = UINT32_MAX;
	CHECK(WrbBindNoteConnect(&p, 1, 0, late) == 1 && p.Fails == UINT32_MAX);
}

int main(void)
{
	test_errno();
	test_addr();
	test_connect_report();
	test_connect_deadline();
	test_rx();
	test_tx();
	test_tx_stream();
	test_polite();
	test_bind_policy();
	test_random_machine();
	printf("wrb_wsk_slot_test: %u checks, %u failed\n", g_checks, g_failed);
	return g_failed == 0u ? 0 : 1;
}
