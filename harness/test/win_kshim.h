/* SPDX-License-Identifier: MIT */
/*
 * win_kshim.h - a small stand-in for the Windows kernel headers, so the PURE files of the driver (windows/driver/src/wrb_*.c)
 * compile and run on Linux inside the harness (module "host-tests", docs/design/windows-driver.md 14.1).
 *
 * What it is: the types, constants, inline helpers and structures that the pure driver files use from <ntddk.h>, <storport.h>,
 * <srbhelper.h>, <ntddscsi.h>, <ntintsafe.h> and <ntstrsafe.h>. CMake generates one stub header of each of those names into the
 * build tree; every stub is `#include "win_kshim.h"`, so the driver sources are compiled UNCHANGED (their own #include lines are
 * what pulls this file in). Nothing here is a copy of a Microsoft header: the names and field layouts are the documented ones
 * (the SCSI structures follow SPC-4 / SBC-3, which the WDK structures follow too), the code is written for this file.
 *
 * What it is not: a Windows emulator. It models exactly the semantics the pure files depend on (safe-integer helpers that fail on
 * overflow, a secure zero that the compiler cannot drop, the SRB accessors of both SRB flavours, SENSE_DATA with the real byte
 * layout) and leaves everything else out, so that a driver file that starts using a kernel API this file does not model fails to
 * COMPILE here (a missing name), not to silently run against an invented behaviour. Part B and the WinPE smoke test are what run
 * the real kernel; this file only lets the pure logic be tested on every commit.
 *
 * Test hooks: win_kshim_state_get() returns the one instance of the shim's state (the current IRQL, pool-allocation counters and a
 * failure injector, the number of spin locks held, the SRBs completed, the debugger text). It is a weak object, so every translation
 * unit of a test binary (the driver library and the test) sees the same one without a separate source file.
 *
 * What the shim stops a test on (each is a thing Driver Verifier or Code Analysis would flag in the real driver): a pool request that is not
 * non-paged (the driver is boot-start: nothing may be pageable), a pool call above DISPATCH_LEVEL, a free with another tag than the
 * allocation's or of a block the allocator never made, a spin lock taken twice, released when not held, or taken above DISPATCH_LEVEL. What it
 * counts for the test to assert: StorPortNotification(RequestComplete) per SRB (win_kshim_take_completions: exactly once, never twice),
 * notifications made with a spin lock held, allocations after attach (alloc_calls), and every DbgPrintEx (win_kshim_watch: strings that must
 * never be printed; it does not depend on the size of the text buffer).
 *
 * x64 little-endian LP64 only (the bit-field layout of SENSE_DATA and of the CDB structures assumes it, like the driver does).
 */
#ifndef WIN_KSHIM_H
#define WIN_KSHIM_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- annotations (SAL): all of them vanish ------------------------------------------------------------------ */

#define _In_
#define _In_opt_
#define _In_z_
#define _In_opt_z_
#define _In_reads_(n)
#define _In_reads_bytes_(n)
#define _In_reads_opt_(n)
#define _Out_
#define _Out_opt_
#define _Out_writes_(n)
#define _Out_writes_bytes_(n)
#define _Out_writes_z_(n)
#define _Out_writes_bytes_opt_(n)
#define _Out_writes_opt_(n)
#define _Inout_
#define _Inout_opt_
#define _Inout_updates_(n)
#define _Inout_updates_bytes_(n)
#define _Outptr_
#define _Outptr_opt_
#define _Outptr_result_maybenull_
#define _Outptr_result_bytebuffer_(n)
#define _Ret_maybenull_
#define _Ret_z_
#define _Ret_opt_
#define _Must_inspect_result_
#define _Check_return_
#define _Success_(x)
#define _Use_decl_annotations_
#define _IRQL_requires_(x)
#define _IRQL_requires_max_(x)
#define _IRQL_requires_min_(x)
#define _IRQL_requires_same_
#define _IRQL_raises_(x)
#define _IRQL_saves_
#define _IRQL_restores_
#define _IRQL_always_function_min_(x)
#define _IRQL_always_function_max_(x)
#define _Requires_lock_held_(x)
#define _Requires_lock_not_held_(x)
#define _Acquires_lock_(x)
#define _Releases_lock_(x)
#define _Field_size_(n)
#define _Field_size_bytes_(n)
#define _Field_size_bytes_full_(n)
#define _Field_range_(a, b)
#define _Struct_size_bytes_(n)
#define _When_(c, a)
#define _Analysis_assume_(x) ((void)0)
#define _Interlocked_operand_
#define _Pre_satisfies_(x)
#define _Post_satisfies_(x)
#define _Guarded_by_(x)
#define __drv_allocatesMem(x)
#define __drv_freesMem(x)
#define __analysis_assume(x) ((void)0)
#define _Function_class_(x)
#define _Dispatch_type_(x)
#define __drv_aliasesMem

#define WIN_KSHIM_EXT __extension__

/* ---- basic types ------------------------------------------------------------------------------------------- */

typedef void VOID;
typedef void *PVOID;
typedef const void *PCVOID;
typedef char CHAR;
typedef char *PCHAR;
typedef const char *PCSTR;
typedef unsigned char UCHAR;
typedef unsigned char *PUCHAR;
typedef unsigned char BOOLEAN;
typedef BOOLEAN *PBOOLEAN;
typedef uint8_t UINT8;
typedef uint16_t USHORT;
typedef uint16_t UINT16;
typedef uint16_t WCHAR;
typedef int32_t LONG;
typedef uint32_t ULONG;
typedef ULONG *PULONG;
typedef int32_t INT32;
typedef uint32_t UINT32;
typedef uint32_t *PUINT32;
typedef int64_t LONGLONG;
typedef int64_t LONG64;
typedef uint64_t ULONGLONG;
typedef ULONGLONG *PULONGLONG;
typedef int64_t INT64;
typedef uint64_t UINT64;
typedef uint64_t *PUINT64;
typedef uintptr_t ULONG_PTR;
typedef size_t SIZE_T;
typedef int32_t NTSTATUS;
typedef UCHAR KIRQL;
typedef ULONG_PTR KSPIN_LOCK;
typedef KSPIN_LOCK *PKSPIN_LOCK;
typedef unsigned int UINT;
typedef WCHAR *PWSTR;
typedef const WCHAR *PCWSTR;

typedef struct _UNICODE_STRING {
	USHORT Length;        /* bytes, without a terminator */
	USHORT MaximumLength; /* bytes */
	PWSTR Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;

#define DBG 1 /* a checked build: the driver's debug-only cross-checks run in the tests */
#define TRUE 1
#define FALSE 0
#define ANYSIZE_ARRAY 1
#define FORCEINLINE static inline
#define DECLSPEC_ALIGN(n) __attribute__((aligned(n)))
#define POINTER_ALIGN
#define SRB_ALIGN
#define MEMORY_ALLOCATION_ALIGNMENT 16
#define UNREFERENCED_PARAMETER(p) ((void)(p))
#define ARRAYSIZE(a) (sizeof(a) / sizeof((a)[0]))
#define RTL_NUMBER_OF(a) ARRAYSIZE(a)
#define MAXULONG 0xffffffffu
#define MAXUSHORT 0xffffu
#define MAXUCHAR 0xffu
#define SIZE_T_MAX ((SIZE_T)-1)
#define RTL_SIZEOF_THROUGH_FIELD(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))
#define CONTAINING_RECORD(address, type, field) ((type *)((PUCHAR)(address) - offsetof(type, field)))

/* File-scope compile-time assertion, C99 (the name is made unique by the line). */
#define WIN_KSHIM_CAT2(a, b) a##b
#define WIN_KSHIM_CAT(a, b) WIN_KSHIM_CAT2(a, b)
#define C_ASSERT(e) typedef char WIN_KSHIM_CAT(win_kshim_c_assert_, __LINE__)[(e) ? 1 : -1]

/* ---- NTSTATUS ---------------------------------------------------------------------------------------------- */

#define STATUS_SUCCESS ((NTSTATUS)0x00000000)
#define STATUS_PENDING ((NTSTATUS)0x00000103)
#define STATUS_DATATYPE_MISALIGNMENT ((NTSTATUS)0x80000002)
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001)
#define STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define STATUS_NO_MEMORY ((NTSTATUS)0xC0000017)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009A)
#define STATUS_INTEGER_OVERFLOW ((NTSTATUS)0xC0000095)
#define STATUS_DATA_ERROR ((NTSTATUS)0xC000003E)
#define STATUS_INVALID_BUFFER_SIZE ((NTSTATUS)0xC0000206)
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)

/* ---- memory helpers ---------------------------------------------------------------------------------------- */

#define RtlZeroMemory(d, n) memset((d), 0, (n))
#define RtlCopyMemory(d, s, n) memcpy((d), (s), (n))
#define RtlMoveMemory(d, s, n) memmove((d), (s), (n))
#define RtlFillMemory(d, n, f) memset((d), (int)(f), (n))

/* The secure zero: stores through a volatile pointer, so no optimiser may drop them (the real one is documented the same way). */
static inline PVOID RtlSecureZeroMemory(PVOID Ptr, SIZE_T Cnt)
{
	volatile UCHAR *p = (volatile UCHAR *)Ptr;
	SIZE_T i;

	for (i = 0; i < Cnt; i++)
		p[i] = 0;
	return Ptr;
}

/* ---- ntintsafe.h: results are written only on success (the real helpers set the result to the type's maximum on failure) ---- */

static inline NTSTATUS RtlSIZETAdd(SIZE_T a, SIZE_T b, SIZE_T *r)
{
	if (a > SIZE_T_MAX - b) {
		*r = SIZE_T_MAX;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = a + b;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlSIZETMult(SIZE_T a, SIZE_T b, SIZE_T *r)
{
	if (a != 0 && b > SIZE_T_MAX / a) {
		*r = SIZE_T_MAX;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = a * b;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlULongAdd(ULONG a, ULONG b, ULONG *r)
{
	if (a > 0xffffffffu - b) {
		*r = 0xffffffffu;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = a + b;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlULongMult(ULONG a, ULONG b, ULONG *r)
{
	uint64_t p = (uint64_t)a * b;

	if (p > 0xffffffffu) {
		*r = 0xffffffffu;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = (ULONG)p;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlULongLongAdd(ULONGLONG a, ULONGLONG b, ULONGLONG *r)
{
	if (a > UINT64_MAX - b) {
		*r = UINT64_MAX;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = a + b;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlULongLongMult(ULONGLONG a, ULONGLONG b, ULONGLONG *r)
{
	if (a != 0 && b > UINT64_MAX / a) {
		*r = UINT64_MAX;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = a * b;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlULongLongToULong(ULONGLONG a, ULONG *r)
{
	if (a > 0xffffffffu) {
		*r = 0xffffffffu;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = (ULONG)a;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlSIZETToULong(SIZE_T a, ULONG *r)
{
	return RtlULongLongToULong((ULONGLONG)a, r);
}
static inline NTSTATUS RtlULongToUShort(ULONG a, USHORT *r)
{
	if (a > 0xffffu) {
		*r = 0xffffu;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = (USHORT)a;
	return STATUS_SUCCESS;
}
static inline NTSTATUS RtlULongToUChar(ULONG a, UCHAR *r)
{
	if (a > 0xffu) {
		*r = 0xffu;
		return STATUS_INTEGER_OVERFLOW;
	}
	*r = (UCHAR)a;
	return STATUS_SUCCESS;
}

/* ---- the state the tests can see and steer ------------------------------------------------------------------ */

#define PASSIVE_LEVEL 0
#define APC_LEVEL 1
#define DISPATCH_LEVEL 2

#define POOL_FLAG_NON_PAGED 0x0000000000000040ULL
#define POOL_FLAG_PAGED 0x0000000000000100ULL
#define POOL_FLAG_UNINITIALIZED 0x0000000000000002ULL

#define WIN_KSHIM_COMPLETED_MAX 256
#define WIN_KSHIM_WATCH_MAX 8
#define WIN_KSHIM_WATCH_LEN 64

typedef struct win_kshim_state {
	KIRQL irql;                  /* what KeGetCurrentIrql() answers (PASSIVE_LEVEL until a test raises it) */
	unsigned long spin_held;     /* spin locks held right now */
	unsigned long allocs;        /* successful ExAllocatePool2 calls */
	unsigned long frees;         /* ExFreePoolWithTag calls with a non-NULL pointer */
	unsigned long alloc_calls;   /* every ExAllocatePool2 call, failed ones included */
	unsigned long fail_after;    /* 0 = never; n = the ExAllocatePool2 call whose number in alloc_calls is n fails (alloc_calls counts from the last
				      * win_kshim_reset, NOT from the moment this field is set: use win_kshim_fail_alloc_in() to say "the n-th call from now") */
	SIZE_T bytes_live;           /* bytes allocated and not yet freed */
	ULONGLONG interrupt_time;    /* what KeQueryInterruptTime() answers (100 ns units); the test moves it */
	unsigned long completions;   /* StorPortNotification(RequestComplete) calls */
	unsigned long completions_with_lock; /* ... of which with a spin lock held (the design forbids it: must stay 0) */
	PVOID completed[WIN_KSHIM_COMPLETED_MAX]; /* the SRBs completed, in order (the first WIN_KSHIM_COMPLETED_MAX); win_kshim_take_completions() clears entries */
	unsigned long completed_overflow; /* completions beyond the array: a test that counts per SRB must see 0 */
	unsigned long dbg_prints;    /* DbgPrintEx calls */
	char dbg_last[1024];         /* the text of the last one */
	char dbg_all[8192];          /* everything printed since the last reset */
	unsigned long dbg_dropped;   /* prints that did not fit dbg_all (a test that greps dbg_all must see 0, or use the watch list, which never misses) */
	unsigned watch_n;            /* the watch list: strings that must never appear in anything the driver prints (a key in hex, a user name, ...) */
	char watch[WIN_KSHIM_WATCH_MAX][WIN_KSHIM_WATCH_LEN];
	unsigned long watch_hits;    /* prints that contained a watched string: must stay 0 */
	unsigned mem_n;              /* the memory watch list: byte patterns (a key, the data of a write) that must not be in a block when it is freed */
	size_t mem_len[WIN_KSHIM_WATCH_MAX];
	unsigned char mem[WIN_KSHIM_WATCH_MAX][WIN_KSHIM_WATCH_LEN];
	unsigned long free_secret_hits; /* blocks freed while still holding a watched pattern (the driver forgot to wipe it): must stay 0 */
} win_kshim_state;

/* One instance for the whole test binary: a weak definition in every translation unit, which the linker merges into one object (the driver
 * library and the test both see the same counters). */
extern win_kshim_state win_kshim_obj;
__attribute__((weak)) win_kshim_state win_kshim_obj;

static inline win_kshim_state *win_kshim_state_get(void)
{
	return &win_kshim_obj;
}

static inline void win_kshim_reset(void)
{
	memset(win_kshim_state_get(), 0, sizeof(win_kshim_state));
}

/* The n-th ExAllocatePool2 call from now on fails (n >= 1). */
static inline void win_kshim_fail_alloc_in(unsigned long n)
{
	win_kshim_state *st = win_kshim_state_get();

	st->fail_after = st->alloc_calls + n;
}

/* Everything DbgPrintEx prints from now on is searched for this string (at most WIN_KSHIM_WATCH_MAX of them, WIN_KSHIM_WATCH_LEN - 1 bytes each):
 * a hit is counted in watch_hits whatever the size of dbg_all, so a secret printed after the text buffer filled up is not missed. */
static inline void win_kshim_watch(const char *needle)
{
	win_kshim_state *st = win_kshim_state_get();

	if (st->watch_n < WIN_KSHIM_WATCH_MAX && needle != NULL && needle[0] != '\0' && strlen(needle) < WIN_KSHIM_WATCH_LEN)
		strcpy(st->watch[st->watch_n++], needle);
	else
		abort(); /* a test that cannot watch what it asked to watch must not pass */
}

/* Every block ExFreePoolWithTag frees from now on is searched for this byte pattern first (design 9: "nothing secret survives in memory the driver
 * frees"). A hit is counted in free_secret_hits. The pattern must be distinctive (at least 8 bytes) or it would match by chance. */
static inline void win_kshim_watch_mem(const void *bytes, size_t n)
{
	win_kshim_state *st = win_kshim_state_get();

	if (st->mem_n < WIN_KSHIM_WATCH_MAX && bytes != NULL && n >= 8 && n <= WIN_KSHIM_WATCH_LEN) {
		memcpy(st->mem[st->mem_n], bytes, n);
		st->mem_len[st->mem_n++] = n;
	} else {
		abort();
	}
}

/* How many times StorPortNotification(RequestComplete) was called for this SRB since the last call here; the entries are cleared, so an SRB
 * address that the allocator hands out again is a new SRB (a test frees an SRB and calls this first). */
static inline unsigned long win_kshim_take_completions(const void *srb)
{
	win_kshim_state *st = win_kshim_state_get();
	unsigned long n = 0;
	size_t i, lim = st->completions < WIN_KSHIM_COMPLETED_MAX ? st->completions : WIN_KSHIM_COMPLETED_MAX;

	for (i = 0; i < lim; i++)
		if (srb != NULL && st->completed[i] == srb) {
			st->completed[i] = NULL;
			n++;
		}
	return n;
}

/* An assertion that fails stops the test binary at once (NT_ASSERT breaks into the debugger on a checked build). */
static inline void win_kshim_assert_fail(const char *expr, const char *file, int line)
{
	fprintf(stderr, "kshim: assertion failed: %s (%s:%d)\n", expr, file, line);
	abort();
}
#define NT_ASSERT(x) ((x) ? (void)0 : win_kshim_assert_fail(#x, __FILE__, __LINE__))
#define NT_ASSERTMSG(m, x) NT_ASSERT(x)
#define ASSERT(x) NT_ASSERT(x)
#define NT_VERIFY(x) ((x) ? (void)0 : win_kshim_assert_fail(#x, __FILE__, __LINE__))
#define DBG_UNREFERENCED_LOCAL_VARIABLE(v) ((void)(v))

static inline KIRQL KeGetCurrentIrql(void)
{
	return win_kshim_state_get()->irql;
}

/* Pool: a header in front of every block records its size and tag, so a free can balance the books and check what Driver Verifier's pool tracking
 * checks (a block that this allocator never made, a free with another tag than the allocation's). Zeroed unless UNINITIALIZED (then it is
 * filled with 0xCD, so a read of bytes nobody wrote shows up). The driver is a boot-start storage driver (design D12): nothing it allocates may be
 * pageable, so a request without POOL_FLAG_NON_PAGED, or with POOL_FLAG_PAGED, stops the test at once. */
#define WIN_KSHIM_BLK_MAGIC 0x5742534bu
typedef struct win_kshim_blk {
	SIZE_T size;
	ULONG tag;
	ULONG magic;
} win_kshim_blk;
C_ASSERT(sizeof(win_kshim_blk) == 16);

static inline PVOID ExAllocatePool2(ULONGLONG Flags, SIZE_T Bytes, ULONG Tag)
{
	win_kshim_state *s = win_kshim_state_get();
	win_kshim_blk *b;

	NT_ASSERT((Flags & POOL_FLAG_NON_PAGED) != 0 && (Flags & POOL_FLAG_PAGED) == 0);
	NT_ASSERT(s->irql <= DISPATCH_LEVEL);
	s->alloc_calls++;
	if (s->fail_after != 0 && s->alloc_calls == s->fail_after)
		return NULL;
	b = (win_kshim_blk *)malloc(sizeof(*b) + (Bytes != 0 ? Bytes : 1));
	if (b == NULL)
		return NULL;
	b->size = Bytes;
	b->tag = Tag;
	b->magic = WIN_KSHIM_BLK_MAGIC;
	memset(b + 1, (Flags & POOL_FLAG_UNINITIALIZED) == 0 ? 0x00 : 0xCD, Bytes);
	s->allocs++;
	s->bytes_live += Bytes;
	return b + 1;
}

static inline VOID ExFreePoolWithTag(PVOID P, ULONG Tag)
{
	win_kshim_state *s = win_kshim_state_get();
	win_kshim_blk *b;

	if (P == NULL)
		return;
	NT_ASSERT(s->irql <= DISPATCH_LEVEL);
	b = (win_kshim_blk *)P - 1;
	NT_ASSERT(b->magic == WIN_KSHIM_BLK_MAGIC); /* a pointer ExAllocatePool2 never returned, or a second free */
	NT_ASSERT(b->tag == Tag);                   /* Driver Verifier: freed with another tag than it was allocated with */
	if (s->mem_n != 0) {
		unsigned w;

		for (w = 0; w < s->mem_n; w++) {
			const unsigned char *base = (const unsigned char *)P;
			size_t i;

			for (i = 0; i + s->mem_len[w] <= b->size; i++)
				if (base[i] == s->mem[w][0] && memcmp(base + i, s->mem[w], s->mem_len[w]) == 0) {
					s->free_secret_hits++;
					break;
				}
		}
	}
	s->frees++;
	s->bytes_live -= b->size;
	b->magic = 0;
	free(b);
}

/* Spin locks: single-threaded model with the checks that matter (never taken twice, released only when held). */
static inline VOID KeInitializeSpinLock(PKSPIN_LOCK L)
{
	*L = 0;
}
static inline VOID KeAcquireSpinLockAtDpcLevel(PKSPIN_LOCK L)
{
	NT_ASSERT(KeGetCurrentIrql() >= DISPATCH_LEVEL);
	NT_ASSERT(*L == 0);
	*L = 1;
	win_kshim_state_get()->spin_held++;
}
static inline VOID KeReleaseSpinLockFromDpcLevel(PKSPIN_LOCK L)
{
	NT_ASSERT(KeGetCurrentIrql() >= DISPATCH_LEVEL);
	NT_ASSERT(*L == 1);
	*L = 0;
	win_kshim_state_get()->spin_held--;
}

/* The IRQL-raising flavour: the lock is taken at DISPATCH_LEVEL and the old level comes back with the release. */
static inline VOID KeAcquireSpinLock(PKSPIN_LOCK L, KIRQL *OldIrql)
{
	win_kshim_state *st = win_kshim_state_get();

	*OldIrql = st->irql;
	NT_ASSERT(st->irql <= DISPATCH_LEVEL);
	st->irql = DISPATCH_LEVEL;
	NT_ASSERT(*L == 0);
	*L = 1;
	st->spin_held++;
}
static inline VOID KeReleaseSpinLock(PKSPIN_LOCK L, KIRQL NewIrql)
{
	win_kshim_state *st = win_kshim_state_get();

	NT_ASSERT(*L == 1);
	NT_ASSERT(st->irql == DISPATCH_LEVEL);
	*L = 0;
	st->spin_held--;
	st->irql = NewIrql;
}

static inline ULONGLONG KeQueryInterruptTime(void)
{
	return win_kshim_state_get()->interrupt_time;
}

/* DbgPrintEx: the text is kept (the tests look for secrets in it); the component and level are accepted and ignored. On Windows a "long" is
 * 32 bits, so the driver writes %lu / %ld / %lx for a ULONG / LONG: the shim reads those as 32-bit (it drops the "l" of a single-l integer
 * conversion; "ll" and everything else stay), the same numbers the Windows build prints. There is no format attribute on purpose: the
 * driver's format strings are written for the other data model. */
#define DPFLTR_SCSIMINIPORT_ID 0x3e
#define DPFLTR_ERROR_LEVEL 0
#define DPFLTR_WARNING_LEVEL 1
#define DPFLTR_TRACE_LEVEL 2
#define DPFLTR_INFO_LEVEL 3
static inline ULONG DbgPrintEx(ULONG Component, ULONG Level, const char *Format, ...)
{
	win_kshim_state *st = win_kshim_state_get();
	char fmt[256];
	size_t o = 0, i;
	va_list ap;
	size_t used;
	unsigned w;

	(void)Component;
	(void)Level;
	for (i = 0; Format[i] != '\0' && o + 2 < sizeof(fmt); i++) {
		if (Format[i] == 'l' && i > 0 && Format[i - 1] != 'l' && Format[i + 1] != 'l' && Format[i + 1] != '\0' &&
		    strchr("diouxX", Format[i + 1]) != NULL)
			continue;
		fmt[o++] = Format[i];
	}
	fmt[o] = '\0';
	va_start(ap, Format);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral" /* the format was rewritten above from the driver's own literal */
	vsnprintf(st->dbg_last, sizeof(st->dbg_last), fmt, ap);
#pragma GCC diagnostic pop
	va_end(ap);
	st->dbg_prints++;
	for (w = 0; w < st->watch_n; w++)
		if (strstr(st->dbg_last, st->watch[w]) != NULL || strstr(fmt, st->watch[w]) != NULL)
			st->watch_hits++;
	used = strlen(st->dbg_all);
	if (used + strlen(st->dbg_last) + 1 < sizeof(st->dbg_all))
		strcat(st->dbg_all, st->dbg_last);
	else
		st->dbg_dropped++;
	return 0;
}

/* StorPortNotification(RequestComplete, ext, srb): recorded; completing with a spin lock held is counted (the design: never). */
typedef enum _SCSI_NOTIFICATION_TYPE { RequestComplete = 0, NextRequest = 1, NextLuRequest = 2, ResetDetected = 3 } SCSI_NOTIFICATION_TYPE;
static inline VOID StorPortNotification(SCSI_NOTIFICATION_TYPE Type, PVOID HwDeviceExtension, ...)
{
	win_kshim_state *st = win_kshim_state_get();
	va_list ap;

	(void)HwDeviceExtension;
	if (Type != RequestComplete)
		return;
	va_start(ap, HwDeviceExtension);
	if (st->completions < WIN_KSHIM_COMPLETED_MAX)
		st->completed[st->completions] = va_arg(ap, PVOID);
	else
		st->completed_overflow++;
	va_end(ap);
	st->completions++;
	if (st->spin_held != 0)
		st->completions_with_lock++;
}

static inline LONG64 InterlockedIncrement64(volatile LONG64 *p)
{
	return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST);
}
static inline LONG64 InterlockedDecrement64(volatile LONG64 *p)
{
	return __atomic_sub_fetch(p, 1, __ATOMIC_SEQ_CST);
}
static inline LONG64 InterlockedAdd64(volatile LONG64 *p, LONG64 v)
{
	return __atomic_add_fetch(p, v, __ATOMIC_SEQ_CST);
}

/* ---- SLIST (the free list and the submit list of the I/O pool) ---------------------------------------------- */

typedef struct DECLSPEC_ALIGN(16) _SLIST_ENTRY {
	struct _SLIST_ENTRY *Next;
} SLIST_ENTRY, *PSLIST_ENTRY;

typedef struct DECLSPEC_ALIGN(16) _SLIST_HEADER {
	volatile char Busy;
	PSLIST_ENTRY Head;
	USHORT Depth;
} SLIST_HEADER, *PSLIST_HEADER;

/* x64: the header and every entry of an SLIST must be 16-byte aligned (the real routines fault or bugcheck on others). */
#define WIN_KSHIM_SLIST_ALIGNED(p) (((ULONG_PTR)(p) & (MEMORY_ALLOCATION_ALIGNMENT - 1)) == 0)

static inline VOID InitializeSListHead(PSLIST_HEADER H)
{
	NT_ASSERT(WIN_KSHIM_SLIST_ALIGNED(H));
	H->Busy = 0;
	H->Head = NULL;
	H->Depth = 0;
}
#define ExInitializeSListHead InitializeSListHead
static inline PSLIST_ENTRY InterlockedPushEntrySList(PSLIST_HEADER H, PSLIST_ENTRY E)
{
	PSLIST_ENTRY old;

	NT_ASSERT(WIN_KSHIM_SLIST_ALIGNED(H) && WIN_KSHIM_SLIST_ALIGNED(E));
	while (__atomic_test_and_set(&H->Busy, __ATOMIC_ACQUIRE))
		;
	old = H->Head;
	E->Next = old;
	H->Head = E;
	H->Depth++;
	__atomic_clear(&H->Busy, __ATOMIC_RELEASE);
	return old;
}
static inline PSLIST_ENTRY InterlockedPopEntrySList(PSLIST_HEADER H)
{
	PSLIST_ENTRY e;

	while (__atomic_test_and_set(&H->Busy, __ATOMIC_ACQUIRE))
		;
	e = H->Head;
	if (e != NULL) {
		H->Head = e->Next;
		H->Depth--;
	}
	__atomic_clear(&H->Busy, __ATOMIC_RELEASE);
	return e;
}
static inline PSLIST_ENTRY InterlockedFlushSList(PSLIST_HEADER H)
{
	PSLIST_ENTRY e;

	while (__atomic_test_and_set(&H->Busy, __ATOMIC_ACQUIRE))
		;
	e = H->Head;
	H->Head = NULL;
	H->Depth = 0;
	__atomic_clear(&H->Busy, __ATOMIC_RELEASE);
	return e;
}
static inline USHORT ExQueryDepthSList(PSLIST_HEADER H)
{
	return H->Depth;
}

/* ---- Interlocked ------------------------------------------------------------------------------------------- */

static inline LONG InterlockedIncrement(volatile LONG *p)
{
	return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST);
}
static inline LONG InterlockedDecrement(volatile LONG *p)
{
	return __atomic_sub_fetch(p, 1, __ATOMIC_SEQ_CST);
}
static inline LONG InterlockedExchange(volatile LONG *p, LONG v)
{
	return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST);
}
static inline LONG InterlockedCompareExchange(volatile LONG *p, LONG exchange, LONG comparand)
{
	LONG c = comparand;

	(void)__atomic_compare_exchange_n(p, &c, exchange, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
	return c;
}

/* ---- SCSI constants (SPC-4 / SBC-3 values) ------------------------------------------------------------------ */

#define SCSISTAT_GOOD 0x00
#define SCSISTAT_CHECK_CONDITION 0x02
#define SCSISTAT_BUSY 0x08
#define SCSISTAT_TASK_ABORTED 0x40

#define SCSI_SENSE_NO_SENSE 0x00
#define SCSI_SENSE_RECOVERED_ERROR 0x01
#define SCSI_SENSE_NOT_READY 0x02
#define SCSI_SENSE_MEDIUM_ERROR 0x03
#define SCSI_SENSE_HARDWARE_ERROR 0x04
#define SCSI_SENSE_ILLEGAL_REQUEST 0x05
#define SCSI_SENSE_UNIT_ATTENTION 0x06
#define SCSI_SENSE_DATA_PROTECT 0x07
#define SCSI_SENSE_ABORTED_COMMAND 0x0B

#define SCSI_SENSE_ERRORCODE_FIXED_CURRENT 0x70
#define SCSI_SENSE_ERRORCODE_FIXED_DEFERRED 0x71

#define SCSI_ADSENSE_NO_SENSE 0x00
#define SCSI_ADSENSE_LUN_NOT_READY 0x04
#define SCSI_ADSENSE_NO_SEEK_COMPLETE 0x02
#define SCSI_ADSENSE_LUN_COMMUNICATION 0x08
#define SCSI_ADSENSE_WRITE_ERROR 0x0C
#define SCSI_ADSENSE_UNRECOVERED_ERROR 0x11
#define SCSI_ADSENSE_ILLEGAL_COMMAND 0x20
#define SCSI_ADSENSE_ILLEGAL_BLOCK 0x21
#define SCSI_ADSENSE_INVALID_CDB 0x24
#define SCSI_ADSENSE_INVALID_LUN 0x25
#define SCSI_ADSENSE_INVALID_FIELD_PARAMETER_LIST 0x26
#define SCSI_ADSENSE_WRITE_PROTECT 0x27
#define SCSI_ADSENSE_INTERNAL_TARGET_FAILURE 0x44

#define SCSI_SENSEQ_CAUSE_NOT_REPORTABLE 0x00
#define SCSI_SENSEQ_BECOMING_READY 0x01
#define SCSI_SENSEQ_INIT_COMMAND_REQUIRED 0x02
#define SCSI_SENSEQ_MANUAL_INTERVENTION_REQUIRED 0x03

#define SCSIOP_TEST_UNIT_READY 0x00
#define SCSIOP_READ6 0x08
#define SCSIOP_WRITE6 0x0A
#define SCSIOP_INQUIRY 0x12
#define SCSIOP_MODE_SENSE 0x1A
#define SCSIOP_START_STOP_UNIT 0x1B
#define SCSIOP_MEDIUM_REMOVAL 0x1E
#define SCSIOP_READ_CAPACITY 0x25
#define SCSIOP_READ 0x28
#define SCSIOP_WRITE 0x2A
#define SCSIOP_VERIFY 0x2F
#define SCSIOP_SYNCHRONIZE_CACHE 0x35
#define SCSIOP_UNMAP 0x42
#define SCSIOP_MODE_SENSE10 0x5A
#define SCSIOP_READ16 0x88
#define SCSIOP_WRITE16 0x8A
#define SCSIOP_WRITE_SAME16 0x93
#define SCSIOP_SYNCHRONIZE_CACHE16 0x91
#define SCSIOP_READ_CAPACITY16 0x9E
#define SCSIOP_REPORT_LUNS 0xA0
#define SCSIOP_READ12 0xA8
#define SCSIOP_WRITE12 0xAA

#define MODE_SENSE_CURRENT_VALUES 0x00
#define MODE_SENSE_CHANGEABLE_VALUES 0x01
#define MODE_SENSE_DEFAULT_VAULES 0x02
#define MODE_SENSE_SAVED_VALUES 0x03
#define MODE_SENSE_RETURN_ALL 0x3f
#define MODE_PAGE_CACHING 0x08

/* ---- SENSE_DATA: the 18-byte fixed format, byte for byte as SPC-4 says ---------------------------------------- */

WIN_KSHIM_EXT typedef struct _SENSE_DATA {
	UCHAR ErrorCode : 7;
	UCHAR Valid : 1;
	UCHAR SegmentNumber;
	UCHAR SenseKey : 4;
	UCHAR Reserved : 1;
	UCHAR IncorrectLength : 1;
	UCHAR EndOfMedia : 1;
	UCHAR FileMark : 1;
	UCHAR Information[4];
	UCHAR AdditionalSenseLength;
	UCHAR CommandSpecificInformation[4];
	UCHAR AdditionalSenseCode;
	UCHAR AdditionalSenseCodeQualifier;
	UCHAR FieldReplaceableUnitCode;
	UCHAR SenseKeySpecific[3];
} SENSE_DATA, *PSENSE_DATA;
C_ASSERT(sizeof(SENSE_DATA) == 18);

/* ---- the CDB: the members the driver reads, at the offsets SBC-3 / SPC-4 give them ------------------------------ */

WIN_KSHIM_EXT typedef union _CDB {
	UCHAR AsByte[16];
	struct _CDB6READWRITE {
		UCHAR OperationCode;
		UCHAR LogicalBlockMsb1 : 5;
		UCHAR LogicalUnitNumber : 3;
		UCHAR LogicalBlockMsb0;
		UCHAR LogicalBlockLsb;
		UCHAR TransferBlocks;
		UCHAR Control;
	} CDB6READWRITE;
	struct _CDB10 {
		UCHAR OperationCode;
		UCHAR RelativeAddress : 1;
		UCHAR Reserved1 : 2;
		UCHAR ForceUnitAccess : 1;
		UCHAR DisablePageOut : 1;
		UCHAR LogicalUnitNumber : 3;
		UCHAR LogicalBlockByte0;
		UCHAR LogicalBlockByte1;
		UCHAR LogicalBlockByte2;
		UCHAR LogicalBlockByte3;
		UCHAR Reserved2;
		UCHAR TransferBlocksMsb;
		UCHAR TransferBlocksLsb;
		UCHAR Control;
	} CDB10;
	struct _CDB12 {
		UCHAR OperationCode;
		UCHAR RelativeAddress : 1;
		UCHAR Reserved1 : 2;
		UCHAR ForceUnitAccess : 1;
		UCHAR DisablePageOut : 1;
		UCHAR LogicalUnitNumber : 3;
		UCHAR LogicalBlock[4];
		UCHAR TransferLength[4];
		UCHAR Reserved2;
		UCHAR Control;
	} CDB12;
	struct _CDB16 {
		UCHAR OperationCode;
		UCHAR Reserved1 : 3;
		UCHAR ForceUnitAccess : 1;
		UCHAR DisablePageOut : 1;
		UCHAR Protection : 3;
		UCHAR LogicalBlock[8];
		UCHAR TransferLength[4];
		UCHAR Reserved2;
		UCHAR Control;
	} CDB16;
	struct _MODE_SENSE {
		UCHAR OperationCode;
		UCHAR Reserved1 : 3;
		UCHAR Dbd : 1;
		UCHAR Reserved2 : 4;
		UCHAR PageCode : 6;
		UCHAR Pc : 2;
		UCHAR SubPageCode;
		UCHAR AllocationLength;
		UCHAR Control;
	} MODE_SENSE;
	struct _MODE_SENSE10 {
		UCHAR OperationCode;
		UCHAR Reserved1 : 3;
		UCHAR Dbd : 1;
		UCHAR LongLBAAccepted : 1;
		UCHAR Reserved2 : 3;
		UCHAR PageCode : 6;
		UCHAR Pc : 2;
		UCHAR SubPageCode;
		UCHAR Reserved3[3];
		UCHAR AllocationLength[2];
		UCHAR Control;
	} MODE_SENSE10;
} CDB, *PCDB;
C_ASSERT(sizeof(CDB) == 16);
C_ASSERT(offsetof(CDB, CDB10.LogicalBlockByte0) == 2);
C_ASSERT(offsetof(CDB, CDB10.TransferBlocksMsb) == 7);
C_ASSERT(offsetof(CDB, CDB12.TransferLength) == 6);
C_ASSERT(offsetof(CDB, CDB16.LogicalBlock) == 2);
C_ASSERT(offsetof(CDB, CDB16.TransferLength) == 10);

/* ---- SRBs: the legacy SCSI_REQUEST_BLOCK and the extended STORAGE_REQUEST_BLOCK ------------------------------------ */

#define SRB_FUNCTION_EXECUTE_SCSI 0x00
#define SRB_FUNCTION_FLUSH 0x08
#define SRB_FUNCTION_SHUTDOWN 0x07
#define SRB_FUNCTION_ABORT_COMMAND 0x10
#define SRB_FUNCTION_RESET_BUS 0x12
#define SRB_FUNCTION_RESET_DEVICE 0x13
#define SRB_FUNCTION_RESET_LOGICAL_UNIT 0x20
#define SRB_FUNCTION_STORAGE_REQUEST_BLOCK 0x28

#define SRB_STATUS_PENDING 0x00
#define SRB_STATUS_SUCCESS 0x01
#define SRB_STATUS_ABORTED 0x02
#define SRB_STATUS_ABORT_FAILED 0x03
#define SRB_STATUS_ERROR 0x04
#define SRB_STATUS_BUSY 0x05
#define SRB_STATUS_INVALID_REQUEST 0x06
#define SRB_STATUS_NO_DEVICE 0x08
#define SRB_STATUS_TIMEOUT 0x09
#define SRB_STATUS_BUS_RESET 0x0E
#define SRB_STATUS_DATA_OVERRUN 0x12
#define SRB_STATUS_INVALID_LUN 0x20
#define SRB_STATUS_INSUFFICIENT_RESOURCES 0x26
#define SRB_STATUS_INTERNAL_ERROR 0x30
#define SRB_STATUS_AUTOSENSE_VALID 0x80
#define SRB_STATUS(Status) ((UCHAR)((Status) & ~(0x80 | 0x40)))
#define SRB_FLAGS_DISABLE_AUTOSENSE 0x00000020
#define SRB_FLAGS_DATA_IN 0x00000040
#define SRB_FLAGS_DATA_OUT 0x00000080

#define SRB_SIGNATURE 0x53524258
#define STORAGE_REQUEST_BLOCK_VERSION_1 0x1

typedef struct _SCSI_REQUEST_BLOCK {
	USHORT Length;
	UCHAR Function;
	UCHAR SrbStatus;
	UCHAR ScsiStatus;
	UCHAR PathId;
	UCHAR TargetId;
	UCHAR Lun;
	UCHAR QueueTag;
	UCHAR QueueAction;
	UCHAR CdbLength;
	UCHAR SenseInfoBufferLength;
	ULONG SrbFlags;
	ULONG DataTransferLength;
	ULONG TimeOutValue;
	PVOID DataBuffer;
	PVOID SenseInfoBuffer;
	struct _SCSI_REQUEST_BLOCK *NextSrb;
	PVOID OriginalRequest;
	PVOID SrbExtension;
	ULONG InternalStatus;
	ULONG Reserved;
	UCHAR Cdb[16];
} SCSI_REQUEST_BLOCK, *PSCSI_REQUEST_BLOCK;

typedef enum _SRBEXDATATYPE {
	SrbExDataTypeUnknown = 0,
	SrbExDataTypeBidirectional,
	SrbExDataTypeScsiCdb16 = 0x40,
	SrbExDataTypeScsiCdb32,
	SrbExDataTypeScsiCdbVar
} SRBEXDATATYPE;

typedef struct _SRBEX_DATA {
	SRBEXDATATYPE Type;
	ULONG Length;
	UCHAR Data[ANYSIZE_ARRAY];
} SRBEX_DATA, *PSRBEX_DATA;

typedef struct _SRBEX_DATA_SCSI_CDB16 {
	SRBEXDATATYPE Type;
	ULONG Length;
	UCHAR ScsiStatus;
	UCHAR SenseInfoBufferLength;
	UCHAR CdbLength;
	UCHAR Reserved;
	ULONG Reserved1;
	PVOID SenseInfoBuffer;
	UCHAR Cdb[16];
} SRBEX_DATA_SCSI_CDB16, *PSRBEX_DATA_SCSI_CDB16;

#define SRBEX_DATA_SCSI_CDB16_LENGTH ((20 * sizeof(UCHAR)) + sizeof(ULONG) + sizeof(PVOID))

typedef struct _STORAGE_REQUEST_BLOCK {
	USHORT Length;
	UCHAR Function;
	UCHAR SrbStatus;
	ULONG ReservedUlong1;
	ULONG Signature;
	ULONG Version;
	ULONG SrbLength;
	ULONG SrbFunction;
	ULONG SrbFlags;
	ULONG ReservedUlong2;
	ULONG RequestTag;
	USHORT RequestPriority;
	USHORT RequestAttribute;
	ULONG TimeOutValue;
	ULONG SystemStatus;
	ULONG ZeroGuard1;
	ULONG AddressOffset;
	ULONG NumSrbExData;
	ULONG DataTransferLength;
	PVOID DataBuffer;
	PVOID ZeroGuard2;
	PVOID OriginalRequest;
	PVOID ClassContext;
	PVOID PortContext;
	PVOID MiniportContext;
	struct _STORAGE_REQUEST_BLOCK *NextSrb;
	ULONG SrbExDataOffset[ANYSIZE_ARRAY];
} STORAGE_REQUEST_BLOCK, *PSTORAGE_REQUEST_BLOCK;

/* The accessors (the semantics of srbhelper.h for the two SRB flavours; only the ones the pure files use). An extended SRB's
 * SCSI data is found through its SrbExDataOffset[] table, as the real helpers do; a bad offset is skipped. */
static inline PSRBEX_DATA_SCSI_CDB16 win_kshim_srbex_cdb16(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;
	ULONG i;

	if (s->Function != SRB_FUNCTION_STORAGE_REQUEST_BLOCK || s->SrbFunction != SRB_FUNCTION_EXECUTE_SCSI)
		return NULL;
	for (i = 0; i < s->NumSrbExData; i++) {
		PSRBEX_DATA d;

		if (s->SrbExDataOffset[i] < sizeof(STORAGE_REQUEST_BLOCK) || s->SrbExDataOffset[i] >= s->SrbLength)
			continue;
		d = (PSRBEX_DATA)((PUCHAR)s + s->SrbExDataOffset[i]);
		if (d->Type == SrbExDataTypeScsiCdb16 &&
		    s->SrbExDataOffset[i] + sizeof(SRBEX_DATA_SCSI_CDB16) <= s->SrbLength)
			return (PSRBEX_DATA_SCSI_CDB16)d;
	}
	return NULL;
}

static inline PCDB SrbGetCdb(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	if (s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK) {
		PSRBEX_DATA_SCSI_CDB16 d = win_kshim_srbex_cdb16(Srb);

		return d != NULL && d->CdbLength > 0 ? (PCDB)d->Cdb : NULL;
	}
	return (PCDB)((PSCSI_REQUEST_BLOCK)Srb)->Cdb;
}
static inline UCHAR SrbGetCdbLength(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	if (s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK) {
		PSRBEX_DATA_SCSI_CDB16 d = win_kshim_srbex_cdb16(Srb);

		return d != NULL ? d->CdbLength : 0;
	}
	return ((PSCSI_REQUEST_BLOCK)Srb)->CdbLength;
}
static inline PVOID SrbGetSenseInfoBuffer(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	if (s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK) {
		PSRBEX_DATA_SCSI_CDB16 d = win_kshim_srbex_cdb16(Srb);

		return d != NULL ? d->SenseInfoBuffer : NULL;
	}
	return ((PSCSI_REQUEST_BLOCK)Srb)->SenseInfoBuffer;
}
static inline UCHAR SrbGetSenseInfoBufferLength(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	if (s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK) {
		PSRBEX_DATA_SCSI_CDB16 d = win_kshim_srbex_cdb16(Srb);

		return d != NULL ? d->SenseInfoBufferLength : 0;
	}
	return ((PSCSI_REQUEST_BLOCK)Srb)->SenseInfoBufferLength;
}
static inline UCHAR SrbGetScsiStatus(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	if (s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK) {
		PSRBEX_DATA_SCSI_CDB16 d = win_kshim_srbex_cdb16(Srb);

		return d != NULL ? d->ScsiStatus : 0;
	}
	return ((PSCSI_REQUEST_BLOCK)Srb)->ScsiStatus;
}
static inline VOID SrbSetScsiStatus(PVOID Srb, UCHAR ScsiStatus)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	if (s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK) {
		PSRBEX_DATA_SCSI_CDB16 d = win_kshim_srbex_cdb16(Srb);

		if (d != NULL)
			d->ScsiStatus = ScsiStatus;
	} else {
		((PSCSI_REQUEST_BLOCK)Srb)->ScsiStatus = ScsiStatus;
	}
}
static inline ULONG SrbGetSrbFlags(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	return s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK ? s->SrbFlags : ((PSCSI_REQUEST_BLOCK)Srb)->SrbFlags;
}
static inline UCHAR SrbGetSrbStatus(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	return s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK ? s->SrbStatus : ((PSCSI_REQUEST_BLOCK)Srb)->SrbStatus;
}
/* As the real helper: an AUTOSENSE_VALID bit that is already set stays set. */
static inline VOID SrbSetSrbStatus(PVOID Srb, UCHAR Status)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;
	UCHAR *st = s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK ? &s->SrbStatus : &((PSCSI_REQUEST_BLOCK)Srb)->SrbStatus;

	if ((*st & SRB_STATUS_AUTOSENSE_VALID) != 0)
		*st = (UCHAR)(Status | SRB_STATUS_AUTOSENSE_VALID);
	else
		*st = Status;
}
static inline PVOID SrbGetMiniportContext(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	return s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK ? s->MiniportContext : ((PSCSI_REQUEST_BLOCK)Srb)->SrbExtension;
}
static inline ULONG SrbGetSrbFunction(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	return s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK ? s->SrbFunction : (ULONG)s->Function;
}
static inline PVOID SrbGetDataBuffer(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	return s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK ? s->DataBuffer : ((PSCSI_REQUEST_BLOCK)Srb)->DataBuffer;
}
static inline ULONG SrbGetDataTransferLength(PVOID Srb)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	return s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK ? s->DataTransferLength :
									   ((PSCSI_REQUEST_BLOCK)Srb)->DataTransferLength;
}
static inline VOID SrbSetDataTransferLength(PVOID Srb, ULONG Len)
{
	PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)Srb;

	if (s->Function == SRB_FUNCTION_STORAGE_REQUEST_BLOCK)
		s->DataTransferLength = Len;
	else
		((PSCSI_REQUEST_BLOCK)Srb)->DataTransferLength = Len;
}

#endif /* WIN_KSHIM_H */
