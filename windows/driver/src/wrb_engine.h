/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_engine.h - the engine: the one thread that owns the core client.
 *
 * The core is single-owner (wr_client.h: not thread-safe, not re-entrant, no lock inside). The engine thread is that owner.
 * It runs at PASSIVE_LEVEL and is the only code that calls wr_*; HwStartIo, HwResetBus and the WSK completion routines only
 * hand it work (an interlocked list, flags, a wake event). One pass of its loop, which section 6 of the design specifies:
 *
 *   wait(wake event, next deadline) -> take the new requests off the submit list (copy write data into the bounce buffers,
 *   wr_image_submit) -> handle abort / reset requests (wr_image_cancel) -> wr_client_run -> WrbWskAction for every action ->
 *   WrbWskPump -> pull events (open / failed / stall) -> wr_client_next_done: complete the SRBs -> loop.
 *
 * Files: wrb_engine.c (create, start, destroy, the calls other code makes, the published disk information) and wrb_engine_loop.c
 * (the thread and its loop); wrb_engine_int.h is the private structure they share.
 *
 * Who may call what, and from where (the IRQL is the contract; nothing here blocks at DISPATCH_LEVEL or above):
 *   WrbEngineCreate / Start / Destroy / WaitAttached   PASSIVE_LEVEL (HwFindAdapter, HwFreeAdapterResources)
 *   WrbEngineQueueIo, WrbEngineAbort, WrbEngineOrphanAll, WrbEngineState, WrbEngineDiskInfo   <= DISPATCH_LEVEL
 *   WrbEnginePool (declared in wrb_scsi.h, defined in wrb_engine.c)   <= DISPATCH_LEVEL
 *   WrbEngineSetPaused, WrbEngineSetPortReady   any level up to DIRQL: interlocked stores only (one; SetPaused(FALSE) two)
 */
#ifndef WRB_ENGINE_H
#define WRB_ENGINE_H

#include "wrb_common.h"
#include "wrb_config.h"
#include "wrb_io.h"
#include "wrb_profile.h"

typedef struct WRB_ENGINE WRB_ENGINE;

/* What the SCSI layer may ask about the attached disk once the image is open (all values final, copied out of wr_image_info). */
typedef struct WRB_DISK_INFO {
	ULONGLONG SizeBytes;
	ULONG BlockSize;         /* logical block size presented */
	ULONGLONG BlockCount;
	ULONG ObjectSize;        /* RBD object size: reported as the optimal transfer granularity */
	ULONG MaxTransfer;
	BOOLEAN ReadOnly;
	BOOLEAN UnmapSupported;
	CHAR ImageId[64];
	CHAR Pool[WRB_NAME_MAX];
	CHAR Image[WRB_NAME_MAX];
	LONGLONG PoolId;
	UCHAR Fsid[16];
	BOOLEAN FsidKnown;
} WRB_DISK_INFO;

typedef enum WRB_ENGINE_STATE {
	WRB_ES_NEW = 0,
	WRB_ES_STARTING,     /* thread running, waiting for WSK / connecting / opening the image */
	WRB_ES_READY,        /* image open: SCSI commands are served */
	WRB_ES_STALLED,      /* image open, but operations are unanswered (core stall event): requests are held, not failed */
	WRB_ES_FAILED,       /* open failed or fatal: every command fails with a clear sense; the reason is in LastStatus */
	WRB_ES_STOPPING
} WRB_ENGINE_STATE;

/*
 * Create: allocate and wire every region of the profile (core arena and bulk, bounce, I/O contexts, WSK shim) and create the core
 * client with the cluster spec (the key is copied into the core's arena there). PASSIVE_LEVEL. HwExtension is the adapter's
 * HwDeviceExtension: every StorPortNotification the engine makes needs it (design 3.3 P1); the engine makes none before HwInitialize
 * has called WrbEngineSetPortReady.
 *
 * The caller wipes and frees *Cfg as soon as this returns (WrbHwFindAdapter does), and the engine thread runs after that, so Create
 * must copy EVERY field it will still need (pool, image, image id, data pool, timeouts, block size, read-only, fsid, the monitor
 * addresses) into the engine's own non-paged storage before it returns; it keeps no pointer into *Cfg. The cephx key is the one thing it
 * does not keep: the core copies it into its arena in wr_client_create, and nothing else holds it. Create also calls WrbConfigWipe(Cfg)
 * itself, on every path that returns (the key is not needed after wr_client_create, and not at all after a failure).
 */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbEngineCreate(_In_ PVOID HwExtension, _Inout_ WRB_CONFIG *Cfg,
	_Outptr_result_maybenull_ WRB_ENGINE **Out);
/* Start the thread (PsCreateSystemThread). The adapter is "found" before the image is open: opening takes network time. */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbEngineStart(_In_ WRB_ENGINE *Eng);
/*
 * Stop: refuse new work (WrbEngineQueueIo returns FALSE from now on), complete every SRB still QUEUED or SUBMITTED with a failure
 * status (nothing may be left outstanding to storport), abandon the image, close the sockets, join the thread, free everything.
 * PASSIVE_LEVEL. If a WSK close does not finish (wrb_wsk.h), the memory a pending IRP may still touch is not freed and the driver
 * pins itself in memory (WrbDriverPin, design 5.3 / 3.6).
 */
_IRQL_requires_(PASSIVE_LEVEL) VOID WrbEngineDestroy(_In_ WRB_ENGINE *Eng);

/*
 * The bounded attach wait of design 3.2 (boot disk, Phase 4): wait at most WRB_CONFIG.AttachWaitMs for the image to be open or to have
 * failed. 0 means do not wait. PASSIVE_LEVEL. TRUE = the state is READY when it returns. The engine thread, not the caller, does the work.
 */
_IRQL_requires_(PASSIVE_LEVEL) BOOLEAN WrbEngineWaitAttached(_In_ WRB_ENGINE *Eng);

WRB_ENGINE_STATE WrbEngineState(_In_ const WRB_ENGINE *Eng);
/*
 * Returns TRUE and the disk info once the image has been open (state READY or STALLED, and still after a later FAILED: the last values
 * stay, the SCSI layer then answers NOT READY). FALSE = the LUN has never existed. Called from HwStartIo (<= DISPATCH_LEVEL) on any
 * processor: the engine publishes the snapshot and the copy reads it under one spin lock (the writer is a PASSIVE_LEVEL thread, so a
 * lockless sequence counter would let a DISPATCH_LEVEL reader spin on the processor its own writer is preempted on).
 */
_IRQL_requires_max_(DISPATCH_LEVEL) BOOLEAN WrbEngineDiskInfo(_In_ const WRB_ENGINE *Eng, _Out_ WRB_DISK_INFO *Info);

/* The core status and the NTSTATUS of the first failure (both 0 while the engine is healthy). For the status dump; never a configuration value. */
VOID WrbEngineLastStatus(_In_ const WRB_ENGINE *Eng, _Out_opt_ wr_status *WrStatus, _Out_opt_ NTSTATUS *NtStatus);
/* PORT_CONFIGURATION_INFORMATION.MaximumTransferLength: what the configuration allows (HwFindAdapter runs again after a PnP stop, 3.6). */
ULONG WrbEngineConfiguredMaxTransfer(_In_ const WRB_ENGINE *Eng);

/*
 * Called from HwStartIo (<= DISPATCH_LEVEL), HwResetBus (DISPATCH_LEVEL, StartIo lock held): no blocking, no allocation.
 * FALSE = not accepted (the engine is not STARTING / READY / STALLED, or has failed before the image was ever open): the caller releases
 * the context and fails the SRB itself. TRUE = the context belongs to the engine now: the caller must not touch it or the SRB again.
 */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK BOOLEAN WrbEngineQueueIo(_In_ WRB_ENGINE *Eng, _In_ WRB_IO *Io);
/*
 * SRB_FUNCTION_ABORT_COMMAND: abort ONE request. TargetSrb is only compared with the SRB pointers of the contexts, never dereferenced
 * (it may be completing). TRUE = found and orphaned (its SRB is completed here with SRB_STATUS_ABORTED); FALSE = not ours any more
 * (the caller completes the abort SRB with SRB_STATUS_ABORT_FAILED). It never touches any other request.
 */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK BOOLEAN WrbEngineAbort(_In_ WRB_ENGINE *Eng, _In_ PVOID TargetSrb);
/*
 * Complete every SRB that is QUEUED or SUBMITTED (state -> ORPHAN) with the given SRB status and wake the engine to cancel the
 * core requests. Used by HwResetBus and the reset SRB functions. Completes SRBs synchronously, as HW_RESET_BUS requires.
 */
_IRQL_requires_max_(DISPATCH_LEVEL) VOID WrbEngineOrphanAll(_In_ WRB_ENGINE *Eng, _In_ UCHAR SrbStatus);

/*
 * ScsiStopAdapter / ScsiRestartAdapter run at DIRQL with the InterruptLock held: nothing but an interlocked store is possible there
 * (design 3.6). The engine notices the flag at its next pass (it never sleeps longer than 50 ms while the flag is set), admits no new
 * request while paused (they wait in its list, each bounded by IoTimeoutMs) and resumes on the restart (which also takes back the shutdown mark of
 * WrbEngineNoteShutdown: a second interlocked store).
 */
VOID WrbEngineSetPaused(_In_ WRB_ENGINE *Eng, _In_ BOOLEAN Paused);
/* The adapter's own shutdown function was seen (the second SRB_FUNCTION_SHUTDOWN, design 31.2): requests queued from now on live at most WRB_ENG_SHUTDOWN_IO_MS. At most DISPATCH_LEVEL;
 * one interlocked store and one log line, the first time only. */
VOID WrbEngineNoteShutdown(_In_ WRB_ENGINE *Eng);
/* HwInitialize (DIRQL) has run: Storport is ready to take notifications for this adapter. Also one interlocked store (design 3.3 P1). */
VOID WrbEngineSetPortReady(_In_ WRB_ENGINE *Eng, _In_ BOOLEAN Ready);

#endif /* WRB_ENGINE_H */
