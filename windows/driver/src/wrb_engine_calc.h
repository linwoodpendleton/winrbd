/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_engine_calc.h - the engine's pure arithmetic: what a request's lifetime is, and what an image's header may turn into as a disk.
 *
 * No kernel call, no state: the two functions only compute, so the host tests (harness/test/test_win_engine_calc.c) can run every edge of
 * them on Linux against the kernel-type shim. wrb_engine_loop.c is the only driver file that includes this header.
 */
#ifndef WRB_ENGINE_CALC_H
#define WRB_ENGINE_CALC_H

#include "wrb_engine.h"

#include "winrbd/wr_image.h"

/* The SRB's own timeout minus this is the most a request may live (design 3.5): Storport's timer must never fire first. */
#define WRB_ENG_SRB_TIMEOUT_MARGIN_MS 5000u

/*
 * How long a request may live from the moment StartIo saw it: IoTimeoutMs, clamped to the SRB's own TimeOutValue minus a margin when that is
 * smaller (an SRB that carries a shorter timeout would otherwise time out in Storport first and turn a slow cluster into a LUN reset: design 3.5).
 * SrbSec is the SRB's TimeOutValue in seconds (0 = unknown: no clamp). A timeout so short that the margin would eat it (up to margin plus one
 * second) gets half of it, at least 500 ms. Never 0 for a non-zero IoTimeoutMs, and never more than IoTimeoutMs.
 */
FORCEINLINE ULONG WrbEngCalcTotalMs(_In_ ULONG IoTimeoutMs, _In_ ULONG SrbSec)
{
	ULONGLONG Own;
	ULONGLONG Clamp;

	if (SrbSec == 0) {
		return IoTimeoutMs;
	}
	Own = (ULONGLONG)SrbSec * 1000ull;
	if (Own > (ULONGLONG)WRB_ENG_SRB_TIMEOUT_MARGIN_MS + 1000ull) {
		Clamp = Own - WRB_ENG_SRB_TIMEOUT_MARGIN_MS;
	} else {
		Clamp = Own / 2ull;
		if (Clamp < 500ull) {
			Clamp = 500ull;
		}
	}
	return (Clamp < (ULONGLONG)IoTimeoutMs) ? (ULONG)Clamp : IoTimeoutMs;
}

/* After the adapter's own shutdown function (the second SRB_FUNCTION_SHUTDOWN: design 31.2) the NIC may be quiesced by NDIS at any moment, and a request that is queued
 * from then on can wait for an answer that will never come: it would hold the shutdown for the whole IoTimeoutMs (45 s). Such a request lives at most this long. */
#define WRB_ENG_SHUTDOWN_IO_MS 5000u

/* The lifetime of a request that StartIo saw at QueuedMs, given its ordinary lifetime `Total`, and ShutdownAtMs, the clock reading at which the adapter's shutdown
 * function was seen (0 = not seen): the ordinary one for a request that was queued before it, at most WRB_ENG_SHUTDOWN_IO_MS for one queued at or after it. Never 0 for a non-zero Total. */
FORCEINLINE ULONG WrbEngCalcShutdownTotalMs(_In_ ULONG Total, _In_ ULONGLONG QueuedMs, _In_ ULONGLONG ShutdownAtMs)
{
	if (ShutdownAtMs == 0ull || QueuedMs < ShutdownAtMs) {
		return Total;
	}
	return (Total < WRB_ENG_SHUTDOWN_IO_MS) ? Total : WRB_ENG_SHUTDOWN_IO_MS;
}

/*
 * The flush barrier of design 7.4: a SYNCHRONIZE CACHE, flush or shutdown completes when every write ACCEPTED before it (the order StartIo saw them in) has
 * completed. The core's FLUSH waits for the writes submitted before it, so the engine must not submit a FLUSH while an earlier request of the same drain is
 * still held back (it waits for a bounce slot: back-pressure): the FLUSH would then reach the core first and the barrier would not cover that write.
 * Every other kind may overtake a held request (a request of another size class, a discard); only the barrier is ordered. TRUE = hold it behind them.
 */
FORCEINLINE BOOLEAN WrbEngFlushMustWait(_In_ ULONG Kind, _In_ BOOLEAN EarlierHeld)
{
	return (BOOLEAN)(Kind == (ULONG)WRB_IOK_FLUSH && EarlierHeld);
}

/*
 * The state of that rule for ONE drain of the engine's queue (WrbEngDrain in wrb_engine_loop.c): the older backlog is walked first, then the new
 * arrivals, each in arrival order, and every request that stays behind sets Held for everything after it. The loop does exactly three things with it
 * and nothing else: WrbEngOrderInit once per drain, WrbEngOrderMustWait at the one gate of WrbEngHandleIo, WrbEngOrderKept after every request that was kept
 * (for any reason: back-pressure, a busy core, a blocked or paused engine, the per-pass cap, a FLUSH that waits itself). Written as plain functions of
 * plain values so that the host test can drive an arrival sequence through the same calls; the test also pins the three call sites in the loop's text
 * (harness/test/test_win_engine_calc.c), so removing or moving one fails there.
 */
typedef struct WRB_ENG_ORDER {
	BOOLEAN Held; /* an earlier request of this drain stays in the backlog */
} WRB_ENG_ORDER;

FORCEINLINE VOID WrbEngOrderInit(_Out_ WRB_ENG_ORDER *O)
{
	O->Held = FALSE;
}

FORCEINLINE BOOLEAN WrbEngOrderMustWait(_In_ const WRB_ENG_ORDER *O, _In_ ULONG Kind)
{
	return WrbEngFlushMustWait(Kind, O->Held);
}

FORCEINLINE VOID WrbEngOrderKept(_Inout_ WRB_ENG_ORDER *O)
{
	O->Held = TRUE;
}

/*
 * Everything the cluster told us about the image goes through here before it can become a SCSI answer (design 5.5, 7.3): the size must be at
 * least one block and a whole number of blocks (rounding down would cut the backup GPT off a disk that was partitioned with 512-byte
 * sectors, and a zero-block disk makes READ CAPACITY wrap), the object size a power of two. The transfer limit is clipped to what the
 * bounce slots and the core can actually carry, so the disk never promises a request the engine would have to refuse.
 *
 * Fills the numeric members of *D (SizeBytes, BlockSize, BlockCount, ObjectSize, MaxTransfer, ReadOnly, UnmapSupported, PoolId) and zeroes
 * the rest; the caller adds the names. On a refusal *D is not touched. WR_E_INVAL: a block size that is not 512 or 4096.
 */
_Success_(return == WR_OK) FORCEINLINE wr_status WrbEngCalcGeometry(_In_ ULONG BlockSize, _In_ ULONG CfgMaxTransfer, _In_ ULONG PoolMaxTransfer, _In_ const wr_image_info *I,
					  _Out_ WRB_DISK_INFO *D)
{
	ULONGLONG Max;

	if (BlockSize != 512u && BlockSize != 4096u) {
		return WR_E_INVAL;
	}
	if (I->size_bytes == 0 || (I->size_bytes % BlockSize) != 0) {
		return WR_E_RANGE;
	}
	if (I->object_size == 0 || (I->object_size & (I->object_size - 1u)) != 0) {
		return WR_E_RBD_ORDER;
	}
	Max = CfgMaxTransfer;
	if (Max > PoolMaxTransfer) {
		Max = PoolMaxTransfer;
	}
	if (I->max_io_bytes != 0 && Max > I->max_io_bytes) {
		Max = I->max_io_bytes;
	}
	Max -= Max % BlockSize;
	if (Max == 0) {
		return WR_E_RANGE;
	}

	RtlZeroMemory(D, sizeof(*D));
	D->SizeBytes = I->size_bytes;
	D->BlockSize = BlockSize;
	D->BlockCount = I->size_bytes / BlockSize;
	D->ObjectSize = I->object_size;
	D->MaxTransfer = (ULONG)Max;
	D->ReadOnly = I->writable ? FALSE : TRUE;
	D->UnmapSupported = TRUE; /* WR_IO_DISCARD and WR_IO_WRITE_ZEROES exist in the core (7.1) */
	D->PoolId = I->pool_id;
	return WR_OK;
}

#endif /* WRB_ENGINE_CALC_H */
