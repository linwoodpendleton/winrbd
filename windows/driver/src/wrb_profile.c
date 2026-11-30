/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_profile.c - the Windows kernel profile (see wrb_profile.h).
 *
 * The numbers here are first estimates, set by design section 4.3 and to be measured in part B (memory on a small VM, throughput
 * against the bounce and staging sizes). They are constants of this file on purpose: the user-visible knobs are in WRB_CONFIG,
 * and "default = original behaviour, special needs = an explicit switch" is the rule for the rest.
 */
#include "wrb_profile.h"

#include "winrbd/wr_err.h"

#define WRB_BOUNCE_SMALL_BYTES (64u * 1024u)
#define WRB_BOUNCE_SMALL_COUNT 128u
#define WRB_BOUNCE_LARGE_COUNT 8u
#define WRB_STAGE_RX_BYTES (128u * 1024u)
#define WRB_STAGE_TX_BYTES (128u * 1024u)
#define WRB_IO_CONTEXT_BYTES 320u /* upper bound used for the budget; the static assert in wrb_io.h holds the real size under it */

_Use_decl_annotations_ wr_status WrbProfileBuild(const WRB_CONFIG *Cfg, WRB_PROFILE *Out)
{
	wr_status st;
	SIZE_T total;
	SIZE_T part;

	RtlZeroMemory(Out, sizeof(*Out));

	st = WrbConfigValidate(Cfg);
	if (st != WR_OK) {
		return st;
	}

	/* The core: kernel profile, then the OSD map module, then the OSD client and image layer, then the connection modes. */
	wr_config_profile_kernel(&Out->Core);
	wr_config_enable_maps(&Out->Core, WR_MAPS_KERNEL);
	wr_config_enable_osd(&Out->Core, WR_MAPS_KERNEL);
	wr_config_enable_secure(&Out->Core, WR_MAPS_KERNEL, Cfg->MsgrMode);

	st = wr_client_mem_required(&Out->Core, &Out->CoreMem);
	if (st != WR_OK) {
		return st;
	}

	Out->BounceSmallBytes = WRB_BOUNCE_SMALL_BYTES;
	Out->BounceSmallCount = WRB_BOUNCE_SMALL_COUNT;
	Out->BounceLargeBytes = Cfg->MaxTransfer;
	Out->BounceLargeCount = WRB_BOUNCE_LARGE_COUNT;
	Out->ConnSlots = Out->Core.max_conns;
	Out->StageRxBytes = WRB_STAGE_RX_BYTES;
	Out->StageTxBytes = WRB_STAGE_TX_BYTES;
	Out->MaxNumberOfIO = WRB_MAX_IO_PER_ADAPTER;
	Out->MaxIOsPerLun = WRB_MAX_IO_PER_LUN;
	Out->IoContexts = Out->MaxNumberOfIO + Out->Core.max_reqs;

	/* Sum with overflow checks (all of it is bounded by the constants above, but the check costs nothing). */
	total = Out->CoreMem.arena;
	if (!NT_SUCCESS(RtlSIZETAdd(total, Out->CoreMem.bulk, &total))) {
		return WR_E_OVERFLOW;
	}
	if (!NT_SUCCESS(RtlSIZETMult(Out->BounceSmallBytes, Out->BounceSmallCount, &part)) ||
	    !NT_SUCCESS(RtlSIZETAdd(total, part, &total))) {
		return WR_E_OVERFLOW;
	}
	if (!NT_SUCCESS(RtlSIZETMult(Out->BounceLargeBytes, Out->BounceLargeCount, &part)) ||
	    !NT_SUCCESS(RtlSIZETAdd(total, part, &total))) {
		return WR_E_OVERFLOW;
	}
	if (!NT_SUCCESS(RtlSIZETMult((SIZE_T)Out->StageRxBytes + Out->StageTxBytes, Out->ConnSlots, &part)) ||
	    !NT_SUCCESS(RtlSIZETAdd(total, part, &total))) {
		return WR_E_OVERFLOW;
	}
	if (!NT_SUCCESS(RtlSIZETMult(WRB_IO_CONTEXT_BYTES, Out->IoContexts, &part)) ||
	    !NT_SUCCESS(RtlSIZETAdd(total, part, &total))) {
		return WR_E_OVERFLOW;
	}
	Out->NonPagedTotal = total;
	return WR_OK;
}
