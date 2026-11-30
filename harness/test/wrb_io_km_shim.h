/* SPDX-License-Identifier: MIT */
/*
 * wrb_io_km_shim.h - the slice of the Windows kernel that wrb_bounce.c and wrb_io.c use, for a Linux host test.
 *
 * The two driver files are included into the test (test_winrbd_io_pool.c) as they are: wrb_common.h is skipped (the test defines its
 * include guard first), and this header stands in for the system headers it pulls in plus the few definitions of its own that the two
 * files need (pool tags, WRB_ASSERT_PASSIVE; keep them equal to wrb_common.h). Everything is `static inline` so that the test is one
 * translation unit and -Wmissing-prototypes / -Wunused-function stay quiet.
 *
 * What the shim does that the test relies on:
 *   - the allocator records every block (size, live count), can be made to fail the n-th allocation, and checks at free time whether
 *     the block was all zeroes (RtlSecureZeroMemory before ExFreePoolWithTag, the secrets rule);
 *   - spin locks are real (an atomic flag; a thread that already holds one and takes it again is a test failure) and count per thread
 *     how many are held, so the test's SRB callbacks can assert "Fill under the lock, Notify without any";
 *   - SLIST lists are mutex-free but serialised by a per-list flag (the kernel's lock-free list is a compare-exchange on 16 bytes; the
 *     semantics the driver uses are push / pop / flush / depth only);
 *   - KeQueryInterruptTime is a counter the test sets.
 */
#ifndef WRB_IO_KM_SHIM_H
#define WRB_IO_KM_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- basic types and SAL ---------------------------------------------------------------------------------------- */
#define VOID void
typedef unsigned char UCHAR;
typedef unsigned char BOOLEAN;
typedef unsigned short USHORT;
typedef unsigned int ULONG;
typedef int LONG;
typedef long long LONG64;
typedef unsigned long long ULONGLONG;
typedef char CHAR;
typedef UCHAR *PUCHAR;
typedef void *PVOID;
typedef size_t SIZE_T;
typedef uintptr_t ULONG_PTR;
typedef int NTSTATUS;
typedef UCHAR KIRQL;
typedef unsigned int POOL_FLAGS;

#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif
#define MAXULONG 0xffffffffu

#define _In_
#define _In_opt_
#define _Out_
#define _Inout_
#define _Outptr_
#define _Outptr_result_maybenull_
#define _Ret_maybenull_
#define _Use_decl_annotations_
#define _IRQL_requires_(x)
#define _IRQL_requires_max_(x)
#define PASSIVE_LEVEL 0
#define DISPATCH_LEVEL 2

#define DECLSPEC_ALIGN(n) __attribute__((aligned(n)))
#define MEMORY_ALLOCATION_ALIGNMENT 16
#define FORCEINLINE static inline
#define WRB_SHIM_CAT2(a, b) a##b
#define WRB_SHIM_CAT(a, b) WRB_SHIM_CAT2(a, b)
#define C_ASSERT(e) typedef char WRB_SHIM_CAT(wrb_shim_ca_, __COUNTER__)[(e) ? 1 : -1]
#define CONTAINING_RECORD(addr, type, field) ((type *)((char *)(addr)-offsetof(type, field)))
#define UNREFERENCED_PARAMETER(p) ((void)(p))
#define NT_ASSERT(x) ((void)0) /* the driver asserts only real invariants; the test exercises the refusals, which must not assert */

/* ---- status codes ------------------------------------------------------------------------------------------------ */
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009A)
#define STATUS_DATATYPE_MISALIGNMENT ((NTSTATUS)0x80000002)
#define STATUS_INTEGER_OVERFLOW ((NTSTATUS)0xC0000095)
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)

/* ---- SRB status values the driver names (the real numbers of srb.h) ---------------------------------------------- */
#define SRB_STATUS_SUCCESS 0x01
#define SRB_STATUS_ABORTED 0x02
#define SRB_STATUS_ERROR 0x04
#define SRB_STATUS_BUSY 0x05
#define SRB_STATUS_TIMEOUT 0x09
#define SRB_STATUS_BUS_RESET 0x0E
#define SCSISTAT_GOOD 0x00
#define SCSISTAT_CHECK_CONDITION 0x02

/* ---- what wrb_common.h defines itself (keep equal) --------------------------------------------------------------- */
#define WRB_ASSERT_PASSIVE() ((void)0)
#define WRB_TAG_BOUNCE 0x43627257ul /* 'CbrW' as a number: a multi-character constant is a warning */
#define WRB_TAG_IO 0x49627257ul     /* 'IbrW' */

/* ---- the log: counted, never printed (the format strings use %lu for a 32-bit ULONG, which is not the host's long) ---- */
#define DPFLTR_SCSIMINIPORT_ID 0
#define DPFLTR_ERROR_LEVEL 0
#define DPFLTR_WARNING_LEVEL 1
#define DPFLTR_INFO_LEVEL 3
static unsigned long g_shim_logs;
static inline int wrb_shim_dbg(const char *fmt, ...)
{
	(void)fmt;
	g_shim_logs++;
	return 0;
}
#define DbgPrintEx(comp, level, ...) wrb_shim_dbg(__VA_ARGS__)

/* ---- memory ------------------------------------------------------------------------------------------------------ */
#define POOL_FLAG_NON_PAGED 0x40u
#define RtlZeroMemory(d, n) memset((d), 0, (n))
#define RtlCopyMemory(d, s, n) memcpy((d), (s), (n))

static inline void RtlSecureZeroMemory(void *p, size_t n)
{
	volatile unsigned char *v = (volatile unsigned char *)p;

	while (n-- != 0u)
		*v++ = 0;
}

static inline NTSTATUS RtlSIZETMult(size_t a, size_t b, size_t *r)
{
	return __builtin_mul_overflow(a, b, r) ? STATUS_INTEGER_OVERFLOW : STATUS_SUCCESS;
}
static inline NTSTATUS RtlSIZETAdd(size_t a, size_t b, size_t *r)
{
	return __builtin_add_overflow(a, b, r) ? STATUS_INTEGER_OVERFLOW : STATUS_SUCCESS;
}

/* A block is preceded by a 64-byte header {size, tag, the malloc pointer}; the block itself is 64-byte aligned and zeroed (ExAllocatePool2
 * zeroes). malloc + manual alignment instead of aligned_alloc, which strict C99 does not declare. */
typedef struct WrbShimBlock {
	size_t Size;
	unsigned long Tag;
	unsigned long Magic;
	void *Raw;
} WrbShimBlock;

static long g_shim_live_blocks;
static size_t g_shim_live_bytes;
static unsigned long g_shim_allocs;      /* every successful ExAllocatePool2 */
static unsigned long g_shim_frees;
static unsigned long g_shim_free_nonzero; /* frees of a block that still held non-zero bytes */
static unsigned long g_shim_fail_at;      /* 0 = never; n = the n-th call (counting from 1, since the last reset) fails */
static unsigned long g_shim_calls;
#define WRB_SHIM_MAGIC 0x57524253ul

static inline void *ExAllocatePool2(POOL_FLAGS flags, size_t bytes, unsigned long tag)
{
	unsigned char *raw;
	unsigned char *user;
	size_t total = ((bytes + 63u) & ~(size_t)63u) + 128u;

	(void)flags;
	g_shim_calls++;
	if (g_shim_fail_at != 0u && g_shim_calls == g_shim_fail_at) {
		return NULL;
	}
	raw = (unsigned char *)malloc(total);
	if (raw == NULL) {
		return NULL;
	}
	memset(raw, 0, total);
	user = (unsigned char *)(((uintptr_t)raw + 64u + 63u) & ~(uintptr_t)63u);
	((WrbShimBlock *)(user - 64))->Size = bytes;
	((WrbShimBlock *)(user - 64))->Tag = tag;
	((WrbShimBlock *)(user - 64))->Magic = WRB_SHIM_MAGIC;
	((WrbShimBlock *)(user - 64))->Raw = raw;
	g_shim_live_blocks++;
	g_shim_live_bytes += bytes;
	g_shim_allocs++;
	return user;
}

static inline void ExFreePoolWithTag(void *p, unsigned long tag)
{
	WrbShimBlock *b = (WrbShimBlock *)((unsigned char *)p - 64);
	void *raw = b->Raw;
	size_t i;

	if (b->Magic != WRB_SHIM_MAGIC || b->Tag != tag) {
		abort(); /* a free of something that is not ours, or with the wrong tag */
	}
	for (i = 0; i < b->Size; i++) {
		if (((unsigned char *)p)[i] != 0u) {
			g_shim_free_nonzero++;
			break;
		}
	}
	g_shim_live_blocks--;
	g_shim_live_bytes -= b->Size;
	g_shim_frees++;
	b->Magic = 0;
	free(raw);
}

/* ---- interlocked operations -------------------------------------------------------------------------------------- */
#define InterlockedIncrement(p) (__atomic_add_fetch((p), 1, __ATOMIC_SEQ_CST))
#define InterlockedDecrement(p) (__atomic_sub_fetch((p), 1, __ATOMIC_SEQ_CST))
#define InterlockedIncrement64(p) (__atomic_add_fetch((p), 1, __ATOMIC_SEQ_CST))
#define InterlockedExchange(p, v) (__atomic_exchange_n((p), (v), __ATOMIC_SEQ_CST))
static inline LONG InterlockedCompareExchange(volatile LONG *p, LONG exchange, LONG comparand)
{
	LONG expected = comparand;

	(void)__atomic_compare_exchange_n(p, &expected, exchange, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
	return expected;
}

/* ---- SLIST ------------------------------------------------------------------------------------------------------- */
typedef struct DECLSPEC_ALIGN(16) _SLIST_ENTRY {
	struct _SLIST_ENTRY *Next;
} SLIST_ENTRY, *PSLIST_ENTRY;

typedef struct DECLSPEC_ALIGN(16) _SLIST_HEADER {
	volatile int Busy;
	PSLIST_ENTRY First;
	unsigned int Depth;
} SLIST_HEADER, *PSLIST_HEADER;

static inline void wrb_shim_sl_lock(SLIST_HEADER *h)
{
	while (__atomic_exchange_n(&h->Busy, 1, __ATOMIC_ACQUIRE) != 0) {
	}
}
static inline void wrb_shim_sl_unlock(SLIST_HEADER *h)
{
	__atomic_store_n(&h->Busy, 0, __ATOMIC_RELEASE);
}
static inline void ExInitializeSListHead(PSLIST_HEADER h)
{
	h->Busy = 0;
	h->First = NULL;
	h->Depth = 0;
}
static inline PSLIST_ENTRY InterlockedPushEntrySList(PSLIST_HEADER h, PSLIST_ENTRY e)
{
	PSLIST_ENTRY old;

	wrb_shim_sl_lock(h);
	old = h->First;
	e->Next = old;
	h->First = e;
	h->Depth++;
	wrb_shim_sl_unlock(h);
	return old;
}
static inline PSLIST_ENTRY InterlockedPopEntrySList(PSLIST_HEADER h)
{
	PSLIST_ENTRY e;

	wrb_shim_sl_lock(h);
	e = h->First;
	if (e != NULL) {
		h->First = e->Next;
		h->Depth--;
	}
	wrb_shim_sl_unlock(h);
	return e;
}
static inline PSLIST_ENTRY InterlockedFlushSList(PSLIST_HEADER h)
{
	PSLIST_ENTRY e;

	wrb_shim_sl_lock(h);
	e = h->First;
	h->First = NULL;
	h->Depth = 0;
	wrb_shim_sl_unlock(h);
	return e;
}
static inline unsigned short ExQueryDepthSList(PSLIST_HEADER h)
{
	return (unsigned short)h->Depth;
}

/* ---- spin locks -------------------------------------------------------------------------------------------------- */
typedef struct KSPIN_LOCK_SHIM {
	volatile int Held;
} KSPIN_LOCK;
static __thread int g_shim_locks_held; /* spin locks the calling thread holds right now */

static inline void KeInitializeSpinLock(KSPIN_LOCK *l)
{
	l->Held = 0;
}
static inline void KeAcquireSpinLock(KSPIN_LOCK *l, KIRQL *old)
{
	*old = 0;
	while (__atomic_exchange_n(&l->Held, 1, __ATOMIC_ACQUIRE) != 0) {
	}
	g_shim_locks_held++;
}
static inline void KeReleaseSpinLock(KSPIN_LOCK *l, KIRQL old)
{
	(void)old;
	g_shim_locks_held--;
	__atomic_store_n(&l->Held, 0, __ATOMIC_RELEASE);
}

/* ---- the clock --------------------------------------------------------------------------------------------------- */
static ULONGLONG g_shim_now;
static inline ULONGLONG KeQueryInterruptTime(void)
{
	return g_shim_now;
}

#endif /* WRB_IO_KM_SHIM_H */
