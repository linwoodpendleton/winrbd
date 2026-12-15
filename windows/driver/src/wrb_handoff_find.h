/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_handoff_find.h - find the "rBFT" handoff table the boot loader left in the firmware's ACPI tables, and turn it into a WRB_CONFIG.
 *
 * The seam is WrbConfigFromHandoff() (wrb_config.h), which is pure and host-tested; this file is the kernel half that gets the bytes:
 * AuxKlibEnumerateSystemFirmwareTables / AuxKlibGetSystemFirmwareTable with the provider 'ACPI' (aux_klib.h; PASSIVE_LEVEL; AuxKlibInitialize first),
 * the table id being the four signature bytes "rBFT" as a little-endian ULONG. UEFI only: the BIOS form (the table in low memory, no XSDT entry)
 * is not read by this driver (design 28.3).
 */
#ifndef WRB_HANDOFF_FIND_H
#define WRB_HANDOFF_FIND_H

#include "wrb_config.h"

/*
 * Read the table and fill *Cfg from it (WrbConfigDefaults first). PASSIVE_LEVEL, non-paged allocations only, nothing kept: the private copy of
 * the table is wiped (the key is in it) before this returns. Returns
 *   STATUS_SUCCESS            *Cfg is filled; it still goes through WrbConfigLoadOverlay() and WrbConfigValidate()
 *   STATUS_NOT_FOUND          the firmware has no rBFT table (Why says which: no ACPI tables at all, or none with that signature); *Cfg is untouched defaults
 *   STATUS_INVALID_PARAMETER  a table is there and was refused (a decoder status is in *CoreStatus); *Cfg is wiped
 *   another status            the firmware-table call itself failed
 * *Why is a static literal. Nothing from the table is logged except counts and flags.
 */
WR_MUST_CHECK NTSTATUS WrbHandoffLoad(_Out_ WRB_CONFIG *Cfg, _Out_ int *CoreStatus, _Outptr_result_maybenull_ const char **Why);

#endif /* WRB_HANDOFF_FIND_H */
