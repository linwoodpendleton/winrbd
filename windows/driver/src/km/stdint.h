/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * stdint.h - the C99 fixed-width types for the kernel build of the portable core.
 *
 * The MSVC <stdint.h> includes <vcruntime.h>, which redefines macros of the WDK's own km/crt/crtdefs.h (C4005 and worse, an error
 * under /WX): the user-mode C runtime headers and the kernel's do not mix. This file shadows it (src/km comes first in the include
 * path of the driver project only). It defines exactly what core/ uses - the fixed-width types and their limits - from the
 * compiler's own types, the same job ipxe/src/rbd_core_cfg.h does for iPXE. size_t, ptrdiff_t and uintptr_t come from the WDK's
 * crt headers. x64 only (LLP64: long is 32 bits). The limit macros are guarded: the WDK's ntintsafe.h defines the same ones, and a
 * driver file includes it before the core's headers.
 */
#ifndef WRB_KM_STDINT_H
#define WRB_KM_STDINT_H

#include <stddef.h>

typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long long int64_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;

#ifndef _INTPTR_T_DEFINED
typedef long long intptr_t;
#define _INTPTR_T_DEFINED
#endif
#ifndef _UINTPTR_T_DEFINED
typedef unsigned long long uintptr_t;
#define _UINTPTR_T_DEFINED
#endif

#ifndef INT8_MIN
#define INT8_MIN (-127 - 1)
#endif
#ifndef INT16_MIN
#define INT16_MIN (-32767 - 1)
#endif
#ifndef INT32_MIN
#define INT32_MIN (-2147483647 - 1)
#endif
#ifndef INT64_MIN
#define INT64_MIN (-9223372036854775807LL - 1)
#endif
#ifndef INT8_MAX
#define INT8_MAX 127
#endif
#ifndef INT16_MAX
#define INT16_MAX 32767
#endif
#ifndef INT32_MAX
#define INT32_MAX 2147483647
#endif
#ifndef INT64_MAX
#define INT64_MAX 9223372036854775807LL
#endif
#ifndef UINT8_MAX
#define UINT8_MAX 0xff
#endif
#ifndef UINT16_MAX
#define UINT16_MAX 0xffff
#endif
#ifndef UINT32_MAX
#define UINT32_MAX 0xffffffffu
#endif
#ifndef UINT64_MAX
#define UINT64_MAX 0xffffffffffffffffULL
#endif

#ifndef SIZE_MAX
#define SIZE_MAX UINT64_MAX
#endif

#endif /* WRB_KM_STDINT_H */
