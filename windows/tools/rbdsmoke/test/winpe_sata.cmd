@echo off
rem SPDX-License-Identifier: LGPL-2.1-or-later
rem
rem winpe_sata.cmd - the WinPE run of rbdsmoke against a QEMU SATA disk (README.md, "Tests"). Put rbdsmoke.exe and this file in
rem X:\Windows\System32 of a copy of a WinPE boot.wim and call it from startnet.cmd once COM1 exists. Disk 1 is a 64 MiB scratch disk
rem with the serial number SMOKE0001; --vendor * with --disk 1 is the lab-only way to point the tool at it. Every line goes to COM1;
rem "WRB-RC <step> <exit code>" follows each command. A FAIL line with exit code 1 or 2 is the expected answer for the steps named
rem neg-*, *-wrongseed, *-wrongsize, *-badexpect, *-badserial, *-notready, *-diff, *-short, *-none, filecheck-empty-none and badarg.
set L=--log COM1
echo WRB-SMOKE harness START> COM1
rbdsmoke.exe selftest --step selftest %L%
echo WRB-RC selftest %errorlevel% > COM1
rbdsmoke.exe find --step find-none %L%
echo WRB-RC find-none %errorlevel% > COM1
rbdsmoke.exe info --vendor * --disk 1 --expect-size 64M --expect-sector 512 --expect-serial SMOKE0001 --step info %L%
echo WRB-RC info %errorlevel% > COM1
rbdsmoke.exe info --vendor * --disk 1 --expect-size 63M --step info-badexpect %L%
echo WRB-RC info-badexpect %errorlevel% > COM1
rbdsmoke.exe scsi --vendor * --disk 1 --expect ready --step scsi %L%
echo WRB-RC scsi %errorlevel% > COM1
rbdsmoke.exe scsi --vendor * --disk 1 --expect notready --step scsi-notready %L%
echo WRB-RC scsi-notready %errorlevel% > COM1
rbdsmoke.exe online --vendor * --disk 1 --step online %L%
echo WRB-RC online %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --disk 1 --ranges 0:512,4M-512:2M+512,10M:1M,64M-1K:1K --io 0 --step hash0 %L%
echo WRB-RC hash0 %errorlevel% > COM1
rbdsmoke.exe fill --vendor * --disk 1 --ranges 0:512,4M-512:2M+512,10M:1M,64M-1K:1K --seed 77 --io 0 --step fill1 %L%
echo WRB-RC fill1 %errorlevel% > COM1
rbdsmoke.exe verify --vendor * --disk 1 --ranges 0:512,4M-512:2M+512,10M:1M,64M-1K:1K --seed 77 --io 128K --step verify1 %L%
echo WRB-RC verify1 %errorlevel% > COM1
rbdsmoke.exe verify --vendor * --disk 1 --ranges 4M-512:2M+512 --seed 78 --step verify-wrongseed %L%
echo WRB-RC verify-wrongseed %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --disk 1 --ranges 0:512,4M-512:2M+512,10M:1M,64M-1K:1K --step hash1 %L%
echo WRB-RC hash1 %errorlevel% > COM1
rbdsmoke.exe fill --vendor * --disk 1 --ranges 12M-512:3M+1K,20M:64K --seed 5 --io 64K --step fill2 %L%
echo WRB-RC fill2 %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --disk 1 --ranges 12M-512:3M+1K,20M:64K --io 1M --step hash2 %L%
echo WRB-RC hash2 %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --disk 1 --ranges 0:100 --step neg-unaligned %L%
echo WRB-RC neg-unaligned %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --disk 1 --ranges 63M:2M --step neg-pastend %L%
echo WRB-RC neg-pastend %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --disk 9 --ranges 0:512 --step neg-nodisk %L%
echo WRB-RC neg-nodisk %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --ranges 0:512 --step neg-anyvendor-nodisk %L%
echo WRB-RC neg-anyvendor-nodisk %errorlevel% > COM1
rbdsmoke.exe fill --vendor QEMU --ranges 20M:512 --seed 1 --step neg-write-nodisk %L%
echo WRB-RC neg-write-nodisk %errorlevel% > COM1
rbdsmoke.exe online --vendor QEMU --step neg-online-nodisk %L%
echo WRB-RC neg-online-nodisk %errorlevel% > COM1
rbdsmoke.exe find --vendor * --step neg-find-anyvendor %L%
echo WRB-RC neg-find-anyvendor %errorlevel% > COM1
rbdsmoke.exe filegen --file X:\t.bin --size 5M+3 --seed 9 --step filegen %L%
echo WRB-RC filegen %errorlevel% > COM1
rbdsmoke.exe filecheck --file X:\t.bin --seed 9 --size 5M+3 --step filecheck %L%
echo WRB-RC filecheck %errorlevel% > COM1
rbdsmoke.exe filecheck --file X:\t.bin --seed 9 --cached --step filecheck-cached %L%
echo WRB-RC filecheck-cached %errorlevel% > COM1
rbdsmoke.exe filecheck --file X:\t.bin --seed 10 --step filecheck-wrongseed %L%
echo WRB-RC filecheck-wrongseed %errorlevel% > COM1
rbdsmoke.exe filecheck --file X:\t.bin --seed 9 --size 5M --step filecheck-wrongsize %L%
echo WRB-RC filecheck-wrongsize %errorlevel% > COM1
rbdsmoke.exe filegen --file X:\u.bin --size 5M+3 --seed 9 --step filegen-b %L%
echo WRB-RC filegen-b %errorlevel% > COM1
rbdsmoke.exe cmp X:\t.bin X:\u.bin --step cmp-same %L%
echo WRB-RC cmp-same %errorlevel% > COM1
rbdsmoke.exe filegen --file X:\v.bin --size 5M+3 --seed 11 --step filegen-c %L%
echo WRB-RC filegen-c %errorlevel% > COM1
rbdsmoke.exe cmp X:\t.bin X:\v.bin --step cmp-diff %L%
echo WRB-RC cmp-diff %errorlevel% > COM1
rbdsmoke.exe filegen --file X:\w.bin --size 1M --seed 9 --step filegen-short %L%
echo WRB-RC filegen-short %errorlevel% > COM1
rbdsmoke.exe cmp X:\t.bin X:\w.bin --step cmp-short %L%
echo WRB-RC cmp-short %errorlevel% > COM1
rbdsmoke.exe filegen --file X:\e.bin --size 0 --seed 9 --step filegen-empty %L%
echo WRB-RC filegen-empty %errorlevel% > COM1
rbdsmoke.exe filecheck --file X:\e.bin --seed 9 --step filecheck-empty-none %L%
echo WRB-RC filecheck-empty-none %errorlevel% > COM1
rbdsmoke.exe filecheck --file X:\e.bin --seed 9 --size 0 --step filecheck-empty-size0 %L%
echo WRB-RC filecheck-empty-size0 %errorlevel% > COM1
rbdsmoke.exe sha256 X:\t.bin --step sha256 %L%
echo WRB-RC sha256 %errorlevel% > COM1
rbdsmoke.exe sha256 X:\t.bin --cached --step sha256-cached %L%
echo WRB-RC sha256-cached %errorlevel% > COM1
rbdsmoke.exe info --bogus --step badarg %L%
echo WRB-RC badarg %errorlevel% > COM1
rbdsmoke.exe find --vendor * --disk 1 --step find-vendor-any %L%
echo WRB-RC find-vendor-any %errorlevel% > COM1
rbdsmoke.exe find --vendor QEMU --step find-vendor-qemu %L%
echo WRB-RC find-vendor-qemu %errorlevel% > COM1
rbdsmoke.exe find --vendor NOPE --step find-vendor-none %L%
echo WRB-RC find-vendor-none %errorlevel% > COM1
rbdsmoke.exe scsi --vendor * --disk 1 --expect ready --expect-size 64M --expect-sector 512 --expect-serial SMOKE0001 --step scsi-expect %L%
echo WRB-RC scsi-expect %errorlevel% > COM1
rbdsmoke.exe scsi --vendor * --disk 1 --expect-serial NOPE --step scsi-badserial %L%
echo WRB-RC scsi-badserial %errorlevel% > COM1
rbdsmoke.exe hash --vendor * --disk 1 --ranges 0:1K --io 100 --step neg-io-unaligned %L%
echo WRB-RC neg-io-unaligned %errorlevel% > COM1
rbdsmoke.exe selftest --step logfile --log X:\l.txt
echo WRB-RC logfile %errorlevel% > COM1
type X:\l.txt > COM1
echo WRB-SMOKE harness DONE> COM1
