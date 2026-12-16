/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_config.c - WRB_CONFIG: defaults, validation, the handoff-table seam, and the wipe.
 *
 * The registry loader (WrbConfigLoadRegistry) is not part of the skeleton: it is a module of the first wave.
 * Nothing in this file allocates or calls a kernel API that needs a given IRQL.
 */
#include "wrb_config.h"

#include "winrbd/wr_err.h"

/* Copy a NUL-terminated name into a fixed field. FALSE when it does not fit (nothing is truncated). */
static BOOLEAN WrbCopyName(_Out_writes_(Cap) CHAR *Dst, _In_ SIZE_T Cap, _In_opt_z_ const char *Src)
{
	SIZE_T n = 0;

	Dst[0] = '\0';
	if (Src == NULL) {
		return TRUE;
	}
	while (Src[n] != '\0') {
		if (n + 1 >= Cap) {
			return FALSE;
		}
		n++;
	}
	RtlCopyMemory(Dst, Src, n);
	Dst[n] = '\0';
	return TRUE;
}

/* Printable ASCII, no '/' and no '@' (they are the separators of a pool/image@snapshot path); non-empty. */
static BOOLEAN WrbNameOk(_In_z_ const CHAR *Name)
{
	SIZE_T i;

	if (Name[0] == '\0') {
		return FALSE;
	}
	for (i = 0; Name[i] != '\0'; i++) {
		UCHAR c = (UCHAR)Name[i];
		if (c < 0x21 || c > 0x7e || c == '/' || c == '@') {
			return FALSE;
		}
	}
	return TRUE;
}

_Use_decl_annotations_ VOID WrbConfigDefaults(WRB_CONFIG *Cfg)
{
	RtlZeroMemory(Cfg, sizeof(*Cfg));
	Cfg->Version = WRB_CONFIG_VERSION;
	Cfg->MsgrMode = WR_MODE_STOCK;
	Cfg->BlockSize = WRB_BLOCK_512;
	Cfg->MaxTransfer = WRB_DEFAULT_MAX_TRANSFER;
	Cfg->OpenTimeoutMs = WRB_DEFAULT_OPEN_TIMEOUT_MS;
	Cfg->IoTimeoutMs = WRB_DEFAULT_IO_TIMEOUT_MS;
}

_Use_decl_annotations_ wr_status WrbConfigFromHandoff(const wr_handoff_info *Info, WRB_CONFIG *Cfg)
{
	wr_status st;
	UCHAR i;
	SIZE_T n;

	WrbConfigDefaults(Cfg);
	Cfg->Flags |= WRB_CF_FROM_HANDOFF;
	Cfg->AttachWaitMs = WRB_DEFAULT_BOOT_ATTACH_WAIT_MS; /* a boot disk must hold the PnP start until the network is up; the registry's AttachWaitMs, when present, replaces it */

	/* The core only speaks cephx, and only the head of an image (wr_image_open refuses a snapshot id). */
	if (Info->auth != WR_HANDOFF_AUTH_CEPHX || Info->snapshot != NULL) {
		WrbConfigWipe(Cfg);
		return WR_E_UNSUPPORTED;
	}

	/* The entity is the cephx user id without "client."; wr_cluster_spec.user is NUL terminated and WR_ENTITY_MAX bytes. */
	for (n = 0; Info->entity != NULL && Info->entity[n] != '\0'; n++) {
		if (n + 1 >= WR_ENTITY_MAX) {
			WrbConfigWipe(Cfg);
			return WR_E_HO_FIELD;
		}
		Cfg->Cluster.user[n] = Info->entity[n];
	}

	if ((Info->flags & WR_HANDOFF_F_KEY) != 0) {
		st = wr_key_from_raw(&Cfg->Cluster.key, Info->key_type, Info->key, Info->key_len);
		if (st != WR_OK) {
			WrbConfigWipe(Cfg);
			return st;
		}
		Cfg->Flags |= WRB_CF_KEY_PRESENT;
	}

	if (Info->mon_count == 0 || Info->mon_count > WR_MAX_MONS) {
		WrbConfigWipe(Cfg);
		return WR_E_HO_FIELD;
	}
	for (i = 0; i < Info->mon_count; i++) {
		Cfg->Cluster.mons[i] = Info->mons[i];
		Cfg->Cluster.mons[i].nonce = 0;
	}
	Cfg->Cluster.n_mons = Info->mon_count;

	if ((Info->flags & WR_HANDOFF_F_FSID) != 0) {
		Cfg->Cluster.fsid_known = 1;
		RtlCopyMemory(Cfg->Cluster.fsid, Info->fsid, sizeof(Cfg->Cluster.fsid));
	}

	if (!WrbCopyName(Cfg->Pool, sizeof(Cfg->Pool), Info->pool) ||
	    !WrbCopyName(Cfg->Image, sizeof(Cfg->Image), Info->image) ||
	    !WrbCopyName(Cfg->ImageId, sizeof(Cfg->ImageId), Info->image_id)) {
		WrbConfigWipe(Cfg);
		return WR_E_HO_FIELD;
	}

	Cfg->MsgrMode = Info->msgr_mode;
	Cfg->ReadOnly = (Info->flags & WR_HANDOFF_F_READONLY) != 0 ? 1 : 0;

	if (Info->nic_family != 0) {
		Cfg->Flags |= WRB_CF_NIC_KNOWN;
		Cfg->NicFamily = Info->nic_family;
		Cfg->NicPrefix = Info->nic_prefix;
		Cfg->NicVlan = (Info->flags & WR_HANDOFF_F_VLAN) != 0 ? Info->nic_vlan : 0;
		Cfg->NicMtu = Info->nic_mtu;
		RtlCopyMemory(Cfg->NicMac, Info->nic_mac, sizeof(Cfg->NicMac));
		RtlCopyMemory(Cfg->NicIp, Info->nic_ip, sizeof(Cfg->NicIp));
		RtlCopyMemory(Cfg->NicGateway, Info->nic_gateway, sizeof(Cfg->NicGateway));
		RtlCopyMemory(Cfg->NicDns, Info->nic_dns, sizeof(Cfg->NicDns));
	}
	return WR_OK;
}

_Use_decl_annotations_ wr_status WrbConfigValidate(const WRB_CONFIG *Cfg)
{
	if (Cfg->Version != WRB_CONFIG_VERSION) {
		return WR_E_ABI;
	}
	if (Cfg->Cluster.user[0] == '\0' || (Cfg->Flags & WRB_CF_KEY_PRESENT) == 0) {
		return WR_E_INVAL;
	}
	if (Cfg->Cluster.n_mons == 0 || Cfg->Cluster.n_mons > WR_MAX_MONS) {
		return WR_E_INVAL;
	}
	if (!WrbNameOk(Cfg->Pool) || !WrbNameOk(Cfg->Image)) {
		return WR_E_INVAL;
	}
	if (Cfg->DataPool[0] != '\0' && !WrbNameOk(Cfg->DataPool)) {
		return WR_E_INVAL;
	}
	if (Cfg->ImageId[0] != '\0' && !WrbNameOk(Cfg->ImageId)) {
		return WR_E_INVAL;
	}
	if (Cfg->MsgrMode < WR_MODE_CRC_ONLY || Cfg->MsgrMode > WR_MODE_STOCK) {
		return WR_E_INVAL;
	}
	if (Cfg->BlockSize != WRB_BLOCK_512 && Cfg->BlockSize != WRB_BLOCK_4096) {
		return WR_E_INVAL;
	}
	if (Cfg->MaxTransfer < WRB_MIN_MAX_TRANSFER || Cfg->MaxTransfer > WRB_ABS_MAX_TRANSFER ||
	    (Cfg->MaxTransfer % Cfg->BlockSize) != 0) {
		return WR_E_INVAL;
	}
	/* Both timeouts bound a wait: 0 would mean "for ever" (the core reads timeout_ms 0 as no timeout), which no disk may do. */
	if (Cfg->OpenTimeoutMs == 0 || Cfg->IoTimeoutMs == 0) {
		return WR_E_INVAL;
	}
	/* The attach wait holds the PnP start of the adapter: it is capped (0 = no wait is the default and always allowed). */
	if (Cfg->AttachWaitMs > WRB_MAX_ATTACH_WAIT_MS) {
		return WR_E_INVAL;
	}
	return WR_OK;
}

_Use_decl_annotations_ VOID WrbConfigWipe(WRB_CONFIG *Cfg)
{
	wr_key_wipe(&Cfg->Cluster.key);
	RtlSecureZeroMemory(Cfg, sizeof(*Cfg));
}
