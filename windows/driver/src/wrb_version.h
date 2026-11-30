/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_version.h - version and resource strings of winrbd.sys.
 *
 * Static on purpose (WNBD generates its version header from `git describe`; a build must not need
 * a git checkout with tags).
 */
#ifndef WRB_VERSION_H
#define WRB_VERSION_H

#define WRB_VERSION_MAJOR       0
#define WRB_VERSION_MINOR       1
#define WRB_VERSION_PATCH       0
#define WRB_VERSION_BUILD       0
#define WRB_VERSION_STR         "0.1.0.0"
#define WRB_COMPANY_STR         "winrbd project"
#define WRB_PRODUCTNAME_STR     "winrbd RBD virtual disk driver"
#define WRB_FILEDESCRIPTION_STR "winrbd storport virtual miniport (RBD disk over WSK)"

#endif /* WRB_VERSION_H */
