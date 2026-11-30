/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_hostops.c - wr_host_ops for the Windows kernel (see wrb_hostops.h).
 */
#include "wrb_hostops.h"
#include "wrb_log.h"

#include <bcrypt.h>

#include "winrbd/wr_err.h"

/* The core calls random() only from wr_client_create and wr_client_run, which the engine thread makes at PASSIVE_LEVEL. */
static wr_status WrbRandom(void *Ctx, uint8_t *Out, size_t N)
{
	NTSTATUS Status;

	UNREFERENCED_PARAMETER(Ctx);
	if (N > MAXULONG) {
		return WR_E_HOST_RANDOM;
	}
	Status = BCryptGenRandom(NULL, Out, (ULONG)N, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
	return NT_SUCCESS(Status) ? WR_OK : WR_E_HOST_RANDOM;
}

/* A log record is a static message and four numbers; the core never puts a key, a ticket or payload in one (a canary test in the
 * harness checks that). The driver adds nothing to it. */
static void WrbCoreLog(void *Ctx, const wr_log_rec *Rec)
{
	ULONG Level;

	UNREFERENCED_PARAMETER(Ctx);
	switch (Rec->level) {
	case WR_LOG_ERR:
		Level = DPFLTR_ERROR_LEVEL;
		break;
	case WR_LOG_WARN:
		Level = DPFLTR_WARNING_LEVEL;
		break;
	default:
		Level = DPFLTR_INFO_LEVEL;
		break;
	}
	DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, Level, "winrbd core: %s mod=%u conn=%u st=%d a=%llx %llx %llx %llx\n", Rec->msg,
		   (ULONG)Rec->module, Rec->conn, Rec->status, Rec->a0, Rec->a1, Rec->a2, Rec->a3);
}

_Use_decl_annotations_ VOID WrbHostOpsInit(wr_host_ops *Ops)
{
	RtlZeroMemory(Ops, sizeof(*Ops));
	Ops->size = sizeof(*Ops);
	Ops->random = WrbRandom;
	Ops->log = WrbCoreLog;
	Ops->prim = NULL;
}
