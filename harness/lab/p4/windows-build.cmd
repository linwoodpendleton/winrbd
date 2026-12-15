@echo off
rem SPDX-License-Identifier: MIT
rem windows-build.cmd - Phase 4 part A: build the lab flavours of winrbd.sys on the Windows side of the build host, from a COPY of the repository.
rem
rem   windows-build.cmd <work-dir> [packages-dir]
rem
rem   <work-dir> holds tree.tar (core\ and windows\ of the repository, made by the lab scripts). It is unpacked into <work-dir>\src, built, and the
rem   outputs are collected in <work-dir>\out\<flavour>\ (winrbd.sys, winrbd.inf, winrbd.cat, winrbd.pdb) with a SHA-256 list in <work-dir>\out\sha256.txt:
rem     LabRelease     Release + the driver log on COM2 (WrbLabSerial)                    the normal driver, for the boot timeline of the network
rem     LabBootExp     Release + WrbLabSerial + WrbBootExp                                 the same, plus the local experiment disk (ExpMode 1 / 2)
rem   devcon.exe of the WDK (Microsoft's, lab use only, never committed) is copied to <work-dir>\out\tools.
rem Builds only: no certificate, no test-signing, no install (build-driver.cmd: SignMode=Off).
setlocal
set W=%~1
set PKG=%~2
if "%W%"=="" (echo usage: windows-build.cmd work-dir [packages-dir] & exit /b 2)
if "%PKG%"=="" set PKG=D:\winrbd-build\packages\
if "%W:~-1%"=="\" set W=%W:~0,-1%
rem the directories below are deleted: only a directory inside D:\winrbd-build (the one place the build host may be written), with no "..", and only one
rem that holds the tree.tar of this build
if /i not "%W:~0,16%"=="D:\winrbd-build\" (echo work-dir must be below D:\winrbd-build\ & exit /b 2)
if not "%W:..=%"=="%W%" (echo work-dir must not contain .. & exit /b 2)
if not exist "%W%\tree.tar" (echo no tree.tar in %W% & exit /b 2)
cd /d "%W%" || exit /b 1
if exist src rmdir /s /q src
if exist out rmdir /s /q out
mkdir src
tar -xf tree.tar -C src || exit /b 1
set B=%W%\src\windows\build\build-driver.cmd
mkdir out
del result.txt 2>nul

set WRB_MSBUILD_ARGS=/p:WrbLabSerial=true
call "%B%" Release "%W%\src" "%PKG%" > build-LabRelease.log 2>&1
echo LabRelease exit %ERRORLEVEL% >> result.txt
xcopy /e /i /y "%W%\src\windows\driver\out\Release" out\LabRelease >nul
rmdir /s /q "%W%\src\windows\driver\out"

set WRB_MSBUILD_ARGS=/p:WrbLabSerial=true /p:WrbBootExp=true
call "%B%" Release "%W%\src" "%PKG%" > build-LabBootExp.log 2>&1
echo LabBootExp exit %ERRORLEVEL% >> result.txt
xcopy /e /i /y "%W%\src\windows\driver\out\Release" out\LabBootExp >nul
rmdir /s /q "%W%\src\windows\driver\out"

mkdir out\tools
copy /y "%PKG%Microsoft.Windows.WDK.x64.10.0.26100.6584\c\Tools\10.0.26100.0\x64\devcon.exe" out\tools\ >nul
powershell -NoProfile -Command "$p='%W%\'; Get-ChildItem -Recurse out -File | Where-Object { $_.Extension -in '.sys','.inf','.cat','.exe' } | ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.FullName.Substring($p.Length) } | Set-Content out\sha256.txt"
if exist out\sha256.txt (echo ALLDONE >> result.txt) else (echo SHA256-LIST-MISSING >> result.txt)
exit /b 0
