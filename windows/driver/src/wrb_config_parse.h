/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_config_parse.h - the pure half of the registry configuration loader: what a value read from the registry may contain.
 *
 * wrb_config_reg.c talks to the kernel (RtlQueryRegistryValues, one non-paged scratch block) and hands every value it read to
 * the functions declared here. They call no kernel API, allocate nothing, keep no state and include no Windows header, so the
 * harness builds them on Linux (harness/test/test_wrbcfg_parse.c) and tests every refusal. The registry layout and the limits
 * are docs/design/windows-driver.md section 8.2; the table WrbCpField() is the one place that names the values.
 *
 * Text arrives as UTF-16 code units (uint16_t, the same width as WCHAR) and leaves as ASCII: a character that is not printable
 * ASCII is an error, never a replacement and never a truncation. Every refusal is a pointer to a static reason that names the
 * value and what is wrong with it, never what the value contained: the reason may be logged, the value may not.
 *
 * Return convention of every function here: NULL = accepted; otherwise the static reason.
 */
#ifndef WRB_CONFIG_PARSE_H
#define WRB_CONFIG_PARSE_H

#include <stddef.h>

#include "winrbd/wr_config.h"
#include "winrbd/wr_key.h"

typedef enum WRB_CP_ID {
	WRB_CPF_ENABLE = 0,
	WRB_CPF_MONITORS,
	WRB_CPF_USER,
	WRB_CPF_POOL,
	WRB_CPF_IMAGE,
	WRB_CPF_IMAGE_ID,
	WRB_CPF_DATA_POOL,
	WRB_CPF_READ_ONLY,
	WRB_CPF_MSGR_MODE,
	WRB_CPF_BLOCK_SIZE,
	WRB_CPF_MAX_TRANSFER,
	WRB_CPF_OPEN_TIMEOUT,
	WRB_CPF_IO_TIMEOUT,
	WRB_CPF_KEY, /* Parameters\Secret, value "Key" */
	WRB_CPF_ATTACH_WAIT,
	WRB_CPF_COUNT
} WRB_CP_ID;

#define WRB_CPK_TEXT 1u  /* REG_SZ */
#define WRB_CPK_DWORD 2u /* REG_DWORD */

typedef struct WRB_CP_FIELD {
	const char *Name;      /* the registry value name (ASCII) */
	unsigned Kind;         /* WRB_CPK_TEXT or WRB_CPK_DWORD */
	size_t MaxChars;       /* text: the longest value accepted, in characters, without the terminator (0 for a DWORD) */
	const char *WhyMissing; /* a required value that is not set */
	const char *WhyType;    /* present, but not a REG_SZ / REG_DWORD */
	const char *WhyLong;    /* text longer than MaxChars (or than the destination) */
	const char *WhyChars;   /* a character the value may not contain */
	const char *WhyBad;     /* a well-formed value outside its range, or a syntax the value does not have */
} WRB_CP_FIELD;

/* The field table; NULL for an id out of range. */
const WRB_CP_FIELD *WrbCpField(WRB_CP_ID Id);

/*
 * The most characters any text value may have, without the terminator: the loader's wide buffer holds this many plus the
 * terminator and one more (so a value that is exactly one too long is refused by this file, with its own reason, and not by the
 * kernel as a buffer overflow).
 */
#define WRB_CP_TEXT_MAX_CHARS 1023u

/* ---- limits that WRB_CONFIG's validator also knows (wrb_config_reg.c asserts at compile time that they agree) ---- */
#define WRB_CP_MIN_MAX_TRANSFER (64u * 1024u)
#define WRB_CP_ABS_MAX_TRANSFER (4u * 1024u * 1024u)
#define WRB_CP_MAX_ATTACH_WAIT_MS 120000u

/*
 * A REG_DWORD is read straight into a ULONG that the loader presets with this value. RtlQueryRegistryValues leaves the slot alone
 * for a value that is not there (absent: the default stays), and for a value shorter than four bytes it overwrites only the low
 * bytes, so the preset's top byte survives: WrbCpDword() refuses everything whose top byte is 0xFF as a malformed value, which is
 * how a truncated or oversized REG_DWORD can never become a plausible number. -4 as a LONG is also what the routine reads as
 * "this buffer is four bytes" when the stored data is longer than four bytes: it fails with STATUS_BUFFER_TOO_SMALL instead of
 * writing past the slot.
 */
#define WRB_CP_DWORD_PRESET 0xFFFFFFFCu

/*
 * A name field (WRB_CPF_USER, _POOL, _IMAGE, _IMAGE_ID, _DATA_POOL): printable ASCII without a space, '/' or '@' (the same rule
 * WrbConfigValidate applies), converted into Dst (Cap bytes with the terminator). User: a leading "client." is stripped, as the
 * core's cluster spec allows. *Present is 0 for an empty value (nothing is written: the caller keeps its default).
 */
const char *WrbCpName(WRB_CP_ID Id, const uint16_t *W, size_t Chars, char *Dst, size_t Cap, int *Present);

/* The monitor list: literal addresses (wr_mon_parse_hosts), at most Max, into Out and *NOut. Tmp (TmpCap bytes) is scratch for the
 * ASCII text. *Present is 0 for an empty value. */
const char *WrbCpMonitors(const uint16_t *W, size_t Chars, char *Tmp, size_t TmpCap, wr_addr *Out, size_t Max, uint8_t *NOut,
			  int *Present);

/*
 * The cephx key: the base64 text, or keyring text with a "key = <base64>" line (the text then starts with 'k', '[', '#' or ';':
 * a cephx key never starts with one of those, base64 of a type 1 or 2 key starts with 'A'). Tmp (TmpCap bytes) holds the ASCII copy
 * and is wiped on every path, success included; so is *Out on a failure. An empty value is WhyMissing.
 */
const char *WrbCpKey(const uint16_t *W, size_t Chars, char *Tmp, size_t TmpCap, wr_key *Out);

/* A REG_DWORD value as the loader read it (see WRB_CP_DWORD_PRESET): range checked per field. */
const char *WrbCpDword(WRB_CP_ID Id, uint32_t Raw, uint32_t *Out);

/* The one cross-field rule the loader can check before the validator runs: MaxTransfer is a multiple of BlockSize. */
const char *WrbCpBlockPair(uint32_t BlockSize, uint32_t MaxTransfer);

/* Zero n bytes in a way the compiler cannot drop (a volatile byte loop: the kernel build uses RtlSecureZeroMemory around it). */
void WrbCpWipe(void *P, size_t n);

#endif /* WRB_CONFIG_PARSE_H */
