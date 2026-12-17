/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_engine_int.h - the engine's private structure, shared by wrb_engine.c and wrb_engine_loop.c and by nothing else.
 *
 * Who touches what (the whole concurrency story of the engine is this table):
 *
 *   engine thread only     Client, Image (the core: every wr_* call), Wsk (every shim call), the Backlog list, Ev / Act / ImgInfo / NewInfo
 *                          (scratch: kept here so the thread's stack stays small), Trouble*, LastEpoch, the counters of the loop
 *   interlocked / events   State, Accepting, QueueBusy, Paused, PortReady, StopReq; Wake, Stop, AttachDone
 *   InfoLock               Info, InfoValid
 *   after the thread ended Destroy: the thread is joined first, then the caller becomes the owner of everything above
 *   immutable after Create everything else (copies of the configuration, Prof, the regions' addresses, IoPool, Host)
 */
#ifndef WRB_ENGINE_INT_H
#define WRB_ENGINE_INT_H

#include "wrb_engine.h"
#include "wrb_hostops.h"
#include "wrb_log.h"
#include "wrb_scsi.h"
#include "wrb_sense.h"
#include "wrb_wsk.h"

#include "winrbd/wr_image.h"

/* Loop tuning. These are limits of one pass, so that a busy pass cannot starve the wake-up of an abort (design 6.1). */
#define WRB_ENG_MAX_RUNS 32u         /* wr_client_run rounds per pass while the core or the shim report more work */
#define WRB_ENG_ADMIT_PER_PASS 64u   /* requests admitted (copied and submitted) per pass */
#define WRB_ENG_DONE_PER_PASS 128u   /* finished requests pulled per pass */
#define WRB_ENG_MAX_WAIT_MS 1000u    /* the longest the thread sleeps with nothing due: a safety net, not a poll */
#define WRB_ENG_PAUSED_POLL_MS 50u   /* while paused the flag is polled at least this often (design 3.6) */
#define WRB_ENG_WSK_SLICE_MS 250u    /* one WskCaptureProviderNPI wait of the startup retry loop */
#define WRB_ENG_QUEUE_DRAIN_MS 2000u /* Destroy waits at most this long (wall time, not a count of sleeps) for a HwStartIo that is inside WrbEngineQueueIo */

struct WRB_ENGINE {
	PVOID HwExt;                 /* the adapter's HwDeviceExtension (StorPortNotification needs it) */
	WRB_PROFILE Prof;

	/* A copy of what the engine needs from the configuration: no pointer into WRB_CONFIG survives Create (wrb_engine.h). No key. */
	CHAR PoolName[WRB_NAME_MAX];
	CHAR DataPool[WRB_NAME_MAX];
	CHAR ImageName[WRB_NAME_MAX];
	CHAR ImageId[64];
	BOOLEAN WantWrite;
	BOOLEAN FsidKnown;
	UCHAR Fsid[16];
	ULONG BlockSize;
	ULONG MaxTransfer;           /* as configured: what Storport was told; the published value is also clipped to the bounce slot */
	ULONG OpenTimeoutMs;
	ULONG IoTimeoutMs;
	ULONG AttachWaitMs;
	BOOLEAN HaveLocalIpv4;       /* the loader's NIC address (IPv4) from the handoff table: connects are bound to it (design 28.4) */
	UCHAR LocalIpv4[4];
	ULONG AllowCount;
	wr_addr Allow[WRB_SLOT_ALLOW_MAX];   /* the configured monitors: the one loopback exception of the shim's address policy (5.5) */

	wr_host_ops Host;            /* the core copies the table; kept for the lifetime anyway */
	WRB_RANDOM Rand;             /* the random-byte reserve the host table draws from (wrb_hostops.h): filled by its own thread, so that CNG never runs on the engine thread */
	PVOID ArenaMem;
	SIZE_T ArenaBytes;
	PVOID BulkMem;
	SIZE_T BulkBytes;
	wr_client *Client;
	wr_image *Image;             /* NULL before the open and after a failed open */
	WRB_IO_POOL *IoPool;
	WRB_WSK *Wsk;

	/* signalling */
	KEVENT Wake;                 /* SynchronizationEvent: HwStartIo, abort, reset and every WSK completion */
	KEVENT Stop;                 /* NotificationEvent: Destroy */
	KEVENT AttachDone;           /* NotificationEvent: set when the state first becomes READY or FAILED */
	KEVENT ThreadExited;         /* NotificationEvent: the thread's last act before PsTerminateSystemThread (only the fallback join of Start waits on it) */
	volatile LONG State;         /* WRB_ENGINE_STATE */
	volatile LONG Accepting;     /* WrbEngineQueueIo takes work */
	volatile LONG QueueBusy;     /* callers inside WrbEngineQueueIo: Destroy waits for it to reach 0 */
	volatile LONG Paused;        /* ScsiStopAdapter .. ScsiRestartAdapter */
	volatile LONG64 ShutdownAtMs; /* the clock reading (ms) at which the adapter's shutdown function was seen, 0 = not seen (design 31.2) */
	volatile LONG PortReady;     /* HwInitialize has run (3.3 P1) */
	PKTHREAD ThreadObj;          /* referenced thread object (joined in Destroy); NULL if not started */

	/* the published disk information */
	KSPIN_LOCK InfoLock;
	BOOLEAN InfoValid;
	WRB_DISK_INFO Info;

	/* first failure; written by the thread, read by the status dump */
	volatile LONG LastWrStatus;
	volatile LONG LastNtStatus;

	/* the engine thread's own state */
	WRB_IO *BacklogHead;         /* requests it took off the submit list and could not admit yet (oldest first), linked through Link.Next */
	WRB_IO *BacklogTail;
	ULONGLONG BacklogDeadlineMs; /* earliest IoTimeoutMs expiry among them (monotonic ms), WR_DEADLINE_NONE if none */
	ULONGLONG NextDeadlineMs;    /* the core's and the shim's earliest deadline of the last run */
	ULONGLONG NextStatsMs;       /* lab builds: when the driver's counters are printed next (WrbEngLabStats) */
	LONG LastEpoch;              /* WrbIoOrphanEpoch at the last cancel scan */
	wr_status TroubleStatus;     /* the last cluster-trouble event while no image was open: what an open that timed out should say */
	BOOLEAN ImageDirty;          /* WR_EV_IMAGE arrived: look at the image */
	ULONG Admitted;              /* requests the last drain handed to the core */
	ULONG SpinGuard;             /* consecutive passes that wanted to run again at once without any visible progress */
	wr_event Ev;
	wr_action Act;
	wr_image_info ImgInfo;
	WRB_DISK_INFO NewInfo;
};

/* State transition with one log line per change. A STOPPING engine never leaves STOPPING. Any thread. */
VOID WrbEngSetState(_Inout_ WRB_ENGINE *Eng, _In_ WRB_ENGINE_STATE New, _In_ wr_status Why);
/* First failure wins: records the statuses, FAILED, one log line. Engine thread. */
VOID WrbEngFail(_Inout_ WRB_ENGINE *Eng, _In_ wr_status St, _In_ NTSTATUS Nt);
/* Publish the disk information (takes InfoLock). */
VOID WrbEngPublishInfo(_Inout_ WRB_ENGINE *Eng, _In_ const WRB_DISK_INFO *Info);
/* StorPortNotification(BusChangeDetected) if Storport is ready for it (3.3 P1): the one place the engine tells Storport a LUN appeared. */
VOID WrbEngNotifyBusChange(_In_ WRB_ENGINE *Eng);

/* The thread (wrb_engine_loop.c). */
KSTART_ROUTINE WrbEngineThread;

#endif /* WRB_ENGINE_INT_H */
