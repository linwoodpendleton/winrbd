/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_config_parse.c - what a value read from the registry may contain (the pure half of the registry loader).
 *
 * No kernel call, no allocation, no global state: see wrb_config_parse.h. Built into the driver and, unchanged, by the harness.
 */
#include "wrb_config_parse.h"

/* ---- the reasons --------------------------------------------------------------------------------------------------------- */

/* The standard reasons of a value called n. "text" values are REG_SZ, "dword" values REG_DWORD. */
#define WHY_TEXT_TYPE(n) n " is not a text (REG_SZ) value"
#define WHY_DWORD_TYPE(n) n " is not a DWORD (REG_DWORD) value"
#define WHY_LONG(n) n " is too long"
#define WHY_CHARS(n) n " has a character that is not printable ASCII"
#define WHY_NOTSET(n) n " is not set"

/* A name: a printable ASCII word, no space, no '/' and no '@'. */
#define NAME_FIELD(vn, label, max, bad)                                                                                    \
	{ vn, WRB_CPK_TEXT, max, WHY_NOTSET(label), WHY_TEXT_TYPE(label), WHY_LONG(label), WHY_CHARS(label), bad }

#define DWORD_FIELD(vn, bad) { vn, WRB_CPK_DWORD, 0, WHY_NOTSET(vn), WHY_DWORD_TYPE(vn), NULL, NULL, bad } /* no length, no characters */

static const WRB_CP_FIELD wrb_cp_fields[WRB_CPF_COUNT] = {
	/* WRB_CPF_ENABLE */ DWORD_FIELD("Enable", "Enable must be 0 or 1"),
	/* WRB_CPF_MONITORS */
	{ "Monitors", WRB_CPK_TEXT, WRB_CP_TEXT_MAX_CHARS, WHY_NOTSET("Monitors"), WHY_TEXT_TYPE("Monitors"), WHY_LONG("Monitors"),
	  WHY_CHARS("Monitors"), "Monitors is not a list of literal monitor addresses (host names are not accepted)" },
	/* WRB_CPF_USER: "client." plus the longest id the cluster spec holds */
	NAME_FIELD("User", "User", 7u + (WR_ENTITY_MAX - 1u), "User must be a cephx user id without spaces, '/' or '@'"),
	/* WRB_CPF_POOL */ NAME_FIELD("Pool", "Pool", 127u, "Pool must be a pool name without spaces, '/' or '@'"),
	/* WRB_CPF_IMAGE */ NAME_FIELD("Image", "Image", 127u, "Image must be an image name without spaces, '/' or '@' (no snapshot)"),
	/* WRB_CPF_IMAGE_ID */ NAME_FIELD("ImageId", "ImageId", 63u, "ImageId must be an image id without spaces, '/' or '@'"),
	/* WRB_CPF_DATA_POOL */ NAME_FIELD("DataPool", "DataPool", 127u, "DataPool must be a pool name without spaces, '/' or '@'"),
	/* WRB_CPF_READ_ONLY */ DWORD_FIELD("ReadOnly", "ReadOnly must be 0 or 1"),
	/* WRB_CPF_MSGR_MODE */
	DWORD_FIELD("MsgrMode", "MsgrMode must be 1 to 5 (1 crc only, 2 crc first, 3 secure first, 4 secure only, 5 stock)"),
	/* WRB_CPF_BLOCK_SIZE */ DWORD_FIELD("BlockSize", "BlockSize must be 512 or 4096"),
	/* WRB_CPF_MAX_TRANSFER */
	DWORD_FIELD("MaxTransfer", "MaxTransfer must be 65536 to 4194304 bytes and a multiple of 512"),
	/* WRB_CPF_OPEN_TIMEOUT */ DWORD_FIELD("OpenTimeoutMs", "OpenTimeoutMs must be greater than zero (milliseconds)"),
	/* WRB_CPF_IO_TIMEOUT */ DWORD_FIELD("IoTimeoutMs", "IoTimeoutMs must be greater than zero (milliseconds)"),
	/* WRB_CPF_KEY */
	{ "Key", WRB_CPK_TEXT, 511u, WHY_NOTSET("Secret\\Key"), WHY_TEXT_TYPE("Secret\\Key"), WHY_LONG("Secret\\Key"),
	  WHY_CHARS("Secret\\Key"), "Secret\\Key is not a valid cephx key (base64 text, or a keyring line \"key = <base64>\")" },
	/* WRB_CPF_ATTACH_WAIT */ DWORD_FIELD("AttachWaitMs", "AttachWaitMs must be 0 to 120000 (milliseconds)"),
};

static const char wrb_cp_why_pair[] = "MaxTransfer must be a multiple of BlockSize";

const WRB_CP_FIELD *WrbCpField(WRB_CP_ID Id)
{
	if ((unsigned)Id >= (unsigned)WRB_CPF_COUNT) {
		return NULL;
	}
	return &wrb_cp_fields[Id];
}

/* ---- helpers ---------------------------------------------------------------------------------------------------------- */

void WrbCpWipe(void *P, size_t n)
{
	volatile unsigned char *b = (volatile unsigned char *)P;

	while (n != 0) {
		*b++ = 0;
		n--;
	}
}

/*
 * Strict UTF-16 to ASCII. Trailing NULs are the terminator of a REG_SZ (or of a value stored with more than one) and are dropped;
 * a NUL anywhere else, a character above 0x7E, a control character and DEL are refused. AllowWs lets TAB, LF and CR through (a
 * keyring is several lines). Cap is the destination size with the terminator. The destination is zeroed first, so on every
 * refusal it is zero (it may be about to hold a secret). *Len is the length in characters.
 */
static const char *WrbCpAscii(const WRB_CP_FIELD *F, const uint16_t *W, size_t Chars, int AllowWs, char *Dst, size_t Cap,
			      size_t *Len)
{
	size_t n = Chars;
	size_t i;

	*Len = 0;
	if (Cap == 0) {
		return F->WhyLong;
	}
	WrbCpWipe(Dst, Cap); /* nothing of an earlier use stays, whatever happens next */
	while (n != 0 && W[n - 1] == 0) {
		n--;
	}
	if (n > F->MaxChars || n >= Cap) {
		return F->WhyLong;
	}
	for (i = 0; i < n; i++) {
		uint16_t c = W[i];

		if ((c >= 0x20u && c <= 0x7Eu) || (AllowWs && (c == 0x09u || c == 0x0Au || c == 0x0Du))) {
			Dst[i] = (char)c;
		} else {
			WrbCpWipe(Dst, Cap);
			return F->WhyChars;
		}
	}
	Dst[n] = '\0';
	*Len = n;
	return NULL;
}

/* A name: 0x21 to 0x7E, none of '/' and '@'. */
static int WrbCpNameOk(const char *s, size_t n)
{
	size_t i;

	if (n == 0) {
		return 0;
	}
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c < 0x21u || c > 0x7Eu || c == '/' || c == '@') {
			return 0;
		}
	}
	return 1;
}

/* ---- the fields ------------------------------------------------------------------------------------------------------- */

const char *WrbCpName(WRB_CP_ID Id, const uint16_t *W, size_t Chars, char *Dst, size_t Cap, int *Present)
{
	const WRB_CP_FIELD *F = WrbCpField(Id);
	char Tmp[128]; /* the longest name field is 127 characters; a name is not a secret, so the stack is fine */
	const char *Why;
	const char *Text = Tmp;
	size_t Len = 0;
	size_t i;

	*Present = 0;
	if (F == NULL || F->Kind != WRB_CPK_TEXT || Id == WRB_CPF_MONITORS || Id == WRB_CPF_KEY) {
		return "internal error: not a name field";
	}
	Why = WrbCpAscii(F, W, Chars, 0, Tmp, sizeof(Tmp), &Len);
	if (Why != NULL) {
		return Why;
	}
	if (Len == 0) {
		return NULL; /* empty = not set */
	}
	if (Id == WRB_CPF_USER && Len >= 7u && Tmp[0] == 'c' && Tmp[1] == 'l' && Tmp[2] == 'i' && Tmp[3] == 'e' && Tmp[4] == 'n' &&
	    Tmp[5] == 't' && Tmp[6] == '.') {
		Text += 7;
		Len -= 7u;
	}
	if (!WrbCpNameOk(Text, Len)) {
		return F->WhyBad;
	}
	if (Len >= Cap) {
		return F->WhyLong;
	}
	for (i = 0; i < Len; i++) {
		Dst[i] = Text[i];
	}
	Dst[Len] = '\0';
	*Present = 1;
	return NULL;
}

const char *WrbCpMonitors(const uint16_t *W, size_t Chars, char *Tmp, size_t TmpCap, wr_addr *Out, size_t Max, uint8_t *NOut,
			  int *Present)
{
	const WRB_CP_FIELD *F = WrbCpField(WRB_CPF_MONITORS);
	wr_addr Loc[WR_MAX_MONS + 1u]; /* one more than the cluster spec holds: the parser keeps what fits and says nothing of the rest */
	size_t Len = 0;
	size_t Count = 0;
	size_t i;
	const char *Why;
	wr_status St;

	*Present = 0;
	if (Max > WR_MAX_MONS) {
		Max = WR_MAX_MONS;
	}
	Why = WrbCpAscii(F, W, Chars, 0, Tmp, TmpCap, &Len);
	if (Why != NULL) {
		return Why;
	}
	if (Len == 0) {
		return NULL;
	}
	St = wr_mon_parse_hosts(Tmp, Len, Loc, Max + 1u, &Count);
	if (St == WR_E_MON_NO_V2_ADDR) {
		return "Monitors has no msgr2 (v2) address";
	}
	if (St != WR_OK || Count == 0) {
		return F->WhyBad;
	}
	if (Count > Max) {
		return "Monitors lists more addresses than a cluster description holds (8)"; /* never a silent cut */
	}
	for (i = 0; i < Count; i++) {
		Out[i] = Loc[i];
	}
	*NOut = (uint8_t)Count;
	*Present = 1;
	return NULL;
}

const char *WrbCpKey(const uint16_t *W, size_t Chars, char *Tmp, size_t TmpCap, wr_key *Out)
{
	const WRB_CP_FIELD *F = WrbCpField(WRB_CPF_KEY);
	size_t Len = 0;
	size_t i = 0;
	const char *Why;
	wr_status St;

	Why = WrbCpAscii(F, W, Chars, 1, Tmp, TmpCap, &Len);
	if (Why != NULL) {
		return Why; /* Tmp is already zero */
	}
	while (i < Len && (Tmp[i] == ' ' || Tmp[i] == '\t' || Tmp[i] == '\r' || Tmp[i] == '\n')) {
		i++;
	}
	if (i == Len) {
		WrbCpWipe(Tmp, TmpCap);
		return F->WhyMissing;
	}
	if (Tmp[i] == 'k' || Tmp[i] == '[' || Tmp[i] == '#' || Tmp[i] == ';') {
		St = wr_key_parse_keyring(Out, Tmp, Len);
	} else {
		St = wr_key_parse_base64(Out, Tmp, Len);
	}
	WrbCpWipe(Tmp, TmpCap);
	if (St != WR_OK) {
		wr_key_wipe(Out);
		return F->WhyBad;
	}
	return NULL;
}

const char *WrbCpDword(WRB_CP_ID Id, uint32_t Raw, uint32_t *Out)
{
	const WRB_CP_FIELD *F = WrbCpField(Id);
	int Ok = 0;

	if (F == NULL || F->Kind != WRB_CPK_DWORD) {
		return "internal error: not a DWORD field";
	}
	/* top byte 0xFF: the preset of the slot survived in part, or the value is absurd for every field (WRB_CP_DWORD_PRESET) */
	if ((Raw & 0xFF000000u) != 0xFF000000u) {
		switch (Id) {
		case WRB_CPF_ENABLE:
		case WRB_CPF_READ_ONLY:
			Ok = Raw <= 1u;
			break;
		case WRB_CPF_MSGR_MODE:
			Ok = Raw >= WR_MODE_CRC_ONLY && Raw <= WR_MODE_STOCK;
			break;
		case WRB_CPF_BLOCK_SIZE:
			Ok = Raw == 512u || Raw == 4096u;
			break;
		case WRB_CPF_MAX_TRANSFER:
			Ok = Raw >= WRB_CP_MIN_MAX_TRANSFER && Raw <= WRB_CP_ABS_MAX_TRANSFER && (Raw % 512u) == 0;
			break;
		case WRB_CPF_OPEN_TIMEOUT:
		case WRB_CPF_IO_TIMEOUT:
			Ok = Raw != 0;
			break;
		case WRB_CPF_ATTACH_WAIT:
			Ok = Raw <= WRB_CP_MAX_ATTACH_WAIT_MS;
			break;
		default:
			break;
		}
	}
	if (!Ok) {
		return F->WhyBad;
	}
	*Out = Raw;
	return NULL;
}

const char *WrbCpBlockPair(uint32_t BlockSize, uint32_t MaxTransfer)
{
	if (BlockSize == 0 || (MaxTransfer % BlockSize) != 0) {
		return wrb_cp_why_pair;
	}
	return NULL;
}
