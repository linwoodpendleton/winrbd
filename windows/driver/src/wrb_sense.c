/* SPDX-License-Identifier: LGPL-2.1-only */
/*
 * Copyright (c) 2019 SUSE LLC
 *
 * Licensed under LGPL-2.1 (see LICENSE)
 *
 * winrbd: derived from SetSrbStatus() of WNBD 0.7.0 (third_party/wnbd/driver/util.c); see wrb_sense.h for the changes.
 */
#include "wrb_sense.h"
#include "wrb_srb_helper.h"

_Use_decl_annotations_ VOID WrbSetSense(PVOID Srb, UCHAR ScsiStatus, UCHAR SenseKey, UCHAR Asc, UCHAR Ascq, BOOLEAN InfoValid, ULONG Information)
{
	UCHAR SrbStatus = SRB_STATUS_ERROR;
	PSENSE_DATA Sense = (PSENSE_DATA)SrbGetSenseInfoBuffer(Srb);
	UCHAR SenseLength = SrbGetSenseInfoBufferLength(Srb);

	SrbSetScsiStatus(Srb, ScsiStatus);

	if (Sense != NULL && sizeof(SENSE_DATA) <= SenseLength && !(SrbGetSrbFlags(Srb) & SRB_FLAGS_DISABLE_AUTOSENSE)) {
		RtlZeroMemory(Sense, SenseLength);
		Sense->ErrorCode = SCSI_SENSE_ERRORCODE_FIXED_CURRENT;
		Sense->SenseKey = SenseKey;
		Sense->AdditionalSenseCode = Asc;
		Sense->AdditionalSenseCodeQualifier = Ascq;
		Sense->AdditionalSenseLength = sizeof(SENSE_DATA) - RTL_SIZEOF_THROUGH_FIELD(SENSE_DATA, AdditionalSenseLength);
		if (InfoValid) {
			Sense->Valid = 1;
			Sense->Information[0] = (UCHAR)(Information >> 24);
			Sense->Information[1] = (UCHAR)(Information >> 16);
			Sense->Information[2] = (UCHAR)(Information >> 8);
			Sense->Information[3] = (UCHAR)Information;
		}
		/* Do not override a non-zero SCSI status the caller chose. */
		if (ScsiStatus == SCSISTAT_GOOD) {
			SrbSetScsiStatus(Srb, SCSISTAT_CHECK_CONDITION);
		}
		SrbStatus |= SRB_STATUS_AUTOSENSE_VALID;
	}

	SrbSetSrbStatus(Srb, SrbStatus);
}
