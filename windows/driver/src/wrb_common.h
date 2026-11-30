/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_common.h - the system headers every driver file starts from, and the pool tags.
 *
 * Only driver files include this. The portable core (core/) never sees a Windows header.
 */
#ifndef WRB_COMMON_H
#define WRB_COMMON_H

#include <ntddk.h>
#include <storport.h>
#include <srbhelper.h>
#include <ntddscsi.h>
#include <ntintsafe.h>
#include <ntstrsafe.h>

/*
 * No code of this driver is pageable: there is no PAGED_CODE() and no alloc_text(PAGE, ...). A storage driver may sit in the paging
 * path of its own disk (the system disk of Phase 4), and a page-out of the code that serves the page-in is a deadlock. Where a
 * function must run at PASSIVE_LEVEL, this says so (a checked-build assertion; Code Analysis and Driver Verifier check the rest).
 */
#define WRB_ASSERT_PASSIVE() NT_ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL)

/* Pool tags (shown reversed by the debugger: 'WrbA' is "AbrW"). One per kind of allocation, so a leak is attributable. */
#define WRB_TAG_ARENA   'AbrW' /* the core's arena region */
#define WRB_TAG_BULK    'BbrW' /* the core's bulk region */
#define WRB_TAG_BOUNCE  'CbrW' /* bounce buffers between SRB data and the core */
#define WRB_TAG_STAGE   'SbrW' /* per-connection WSK staging buffers */
#define WRB_TAG_IO      'IbrW' /* the I/O context pool */
#define WRB_TAG_MISC    'MbrW' /* small one-time allocations */

#endif /* WRB_COMMON_H */
