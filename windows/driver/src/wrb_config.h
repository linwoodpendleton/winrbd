/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_config.h - the internal configuration of one attached image, and the two ways to fill it.
 *
 * WRB_CONFIG is the seam between "where the settings come from" and "what the driver does with them":
 *
 *   data disk (Phase 3)   WrbConfigLoadRegistry():  HKLM\SYSTEM\CurrentControlSet\Services\winrbd\Parameters
 *   boot disk (Phase 4)   WrbConfigFromHandoff():   the rBFT ACPI table the boot loader published
 *
 * Both end in the same struct and the same WrbConfigValidate(); nothing downstream knows which one ran.
 * docs/design/windows-driver.md section 8 has the registry layout, the secret handling and the decisions.
 *
 * The struct holds the cephx key (Cluster.key). It lives in non-paged memory only (the device extension), is never
 * logged, never copied into a log record or a status string, and is wiped by WrbConfigWipe() as soon as the core
 * client has copied it into its own arena (wr_client_create copies the cluster spec; the core wipes it on destroy).
 */
#ifndef WRB_CONFIG_H
#define WRB_CONFIG_H

#include "wrb_common.h"

#include "winrbd/wr_client.h"
#include "winrbd/wr_handoff.h"
#include "winrbd/wr_key.h"

#define WRB_CONFIG_VERSION 1u
#define WRB_NAME_MAX 128u /* pool and image names: at most 127 bytes and a NUL (the same bound as wr_rburl.h) */

/* Block sizes the driver can present (ROADMAP Phase 3 milestone 4: part B proves 4096; part A presents 512). */
#define WRB_BLOCK_512 512u
#define WRB_BLOCK_4096 4096u

/* Defaults. Every one can be set in the registry (section 8.2 of the design) within the limits of WrbConfigValidate. */
#define WRB_DEFAULT_MAX_TRANSFER (1024u * 1024u)
#define WRB_MIN_MAX_TRANSFER (64u * 1024u)
#define WRB_ABS_MAX_TRANSFER (4u * 1024u * 1024u)
#define WRB_DEFAULT_OPEN_TIMEOUT_MS 60000u
#define WRB_DEFAULT_IO_TIMEOUT_MS 45000u
#define WRB_MAX_ATTACH_WAIT_MS 120000u /* AttachWaitMs: how long HwFindAdapter may hold the PnP start for the image to open (design 3.2) */
/* The attach wait of a boot disk (a table of the loader named it) when the registry says nothing: an upper bound that ends the moment the image is open
 * (the least working value measured in the lab was about 7.5 s, design 29.4; owner decision of 2026-12-16: 60 s, design 30.1). A data disk keeps 0. */
#define WRB_DEFAULT_BOOT_ATTACH_WAIT_MS 60000u

/* WRB_CONFIG.Flags */
#define WRB_CF_FROM_HANDOFF 0x1u /* filled from the rBFT table (Phase 4), not from the registry */
#define WRB_CF_KEY_PRESENT 0x2u  /* Cluster.key holds a key */
#define WRB_CF_NIC_KNOWN 0x4u    /* the Nic* fields hold the loader's NIC identity (handoff only) */

typedef struct WRB_CONFIG {
	ULONG Version;           /* WRB_CONFIG_VERSION */
	ULONG Flags;             /* WRB_CF_* */

	wr_cluster_spec Cluster; /* user, key (SECRET), monitor literals, optional fsid */
	CHAR Pool[WRB_NAME_MAX];
	CHAR DataPool[WRB_NAME_MAX]; /* "" = none; required by the core when the image has the data-pool feature */
	CHAR Image[WRB_NAME_MAX];
	CHAR ImageId[64];            /* "" = open by name */

	UCHAR MsgrMode;          /* WR_MODE_* offered to monitors and OSDs */
	UCHAR ReadOnly;          /* 1 = open the image read-only (profile R1), 0 = writer (profile P1) */
	UCHAR Reserved8[2];
	ULONG BlockSize;         /* logical block size presented to Windows: 512 or 4096 */
	ULONG MaxTransfer;       /* largest SCSI transfer in bytes (a multiple of BlockSize) */
	ULONG OpenTimeoutMs;     /* image open gives up after this long (the core's open_timeout_ms) */
	ULONG IoTimeoutMs;       /* per I/O request: the core cancels it and completes it with WR_E_TIMEOUT; must be non-zero (a request must not be able to wait for ever) */
	ULONG AttachWaitMs;      /* how long HwFindAdapter holds the PnP start for the image to open (design 3.2); 0 = do not wait (the default of a data disk; a boot disk from the handoff table starts at WRB_DEFAULT_BOOT_ATTACH_WAIT_MS); at most WRB_MAX_ATTACH_WAIT_MS */

	/* The boot loader's NIC identity: carried so Phase 4 can bind the transport to the same NIC. Unused by the data disk. */
	UCHAR NicMac[6];
	UCHAR NicFamily;         /* 0, 4 or 6 */
	UCHAR NicPrefix;
	USHORT NicVlan;          /* 0 = none */
	USHORT NicMtu;
	UCHAR NicIp[16];
	UCHAR NicGateway[16];
	UCHAR NicDns[16];
} WRB_CONFIG;

/* Fill *Cfg with the defaults and nothing else (no cluster, no image): Validate fails on it until the registry or the handoff
 * table has said where to connect. Never fails. */
VOID WrbConfigDefaults(_Out_ WRB_CONFIG *Cfg);

/*
 * Phase 4 seam: the same struct from the decoded handoff table. Pure: no allocation, no I/O, no kernel call. The key is copied
 * (the table stays where it is; the caller wipes its own copy). Returns WR_OK, WR_E_UNSUPPORTED (a snapshot, auth none: the
 * core cannot open them yet), or WR_E_HO_FIELD when a string does not fit. The result still goes through WrbConfigValidate().
 */
WR_MUST_CHECK wr_status WrbConfigFromHandoff(_In_ const wr_handoff_info *Info, _Out_ WRB_CONFIG *Cfg);

/*
 * Data-disk path: read the Parameters key under the service key RegistryPath (the string DriverEntry received; the driver keeps a
 * private copy of it) into *Cfg. PASSIVE_LEVEL. Fills in the defaults first. A value that is present and wrong fails the whole
 * load with a status and a static reason (Why, never the value); an absent configuration is STATUS_OBJECT_NAME_NOT_FOUND, which the
 * adapter treats as "no disk to attach". Implemented by the registry wave (design section 8.2).
 */
WR_MUST_CHECK NTSTATUS WrbConfigLoadRegistry(_In_ PCUNICODE_STRING ServiceKey, _Out_ WRB_CONFIG *Cfg,
					     _Outptr_result_maybenull_ const char **Why);

/*
 * Boot-disk path (Phase 4 part B): *Cfg was filled from the handoff table (WrbConfigFromHandoff). Add what only this machine knows, from the same
 * Parameters key: the numeric options (BlockSize, MaxTransfer, OpenTimeoutMs, IoTimeoutMs, AttachWaitMs; never the identity, ReadOnly or MsgrMode)
 * and, when the table carried no key, Parameters\Secret\Key. A missing Parameters key or a missing Secret is success (defaults, no key: the
 * validator then refuses a table without a key). A wrong value is STATUS_INVALID_PARAMETER with a static reason; Enable = 0 is
 * STATUS_OBJECT_NAME_NOT_FOUND. PASSIVE_LEVEL. On failure the caller wipes *Cfg.
 */
WR_MUST_CHECK NTSTATUS WrbConfigLoadOverlay(_In_ PCUNICODE_STRING ServiceKey, _Inout_ WRB_CONFIG *Cfg,
					    _Outptr_result_maybenull_ const char **Why);

/* Cross-field checks: names present and printable, one monitor at least, a key of a size the core accepts, block size, limits.
 * Returns WR_OK or a core status; the reason is the core's static text for that status (wr_strerror), never the value. */
WR_MUST_CHECK wr_status WrbConfigValidate(_In_ const WRB_CONFIG *Cfg);

/* Zero everything, the key through wr_key_wipe() so the compiler cannot drop the stores. Safe on a half-filled struct. */
VOID WrbConfigWipe(_Inout_ WRB_CONFIG *Cfg);

#endif /* WRB_CONFIG_H */
