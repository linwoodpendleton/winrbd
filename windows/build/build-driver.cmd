@echo off
rem SPDX-License-Identifier: LGPL-2.1-or-later
rem
rem build-driver.cmd - build winrbd.sys with the Visual Studio 2022 Build Tools and the NuGet WDK (windows/build/README.md).
rem
rem   build-driver.cmd <Release|Debug> <source-root> [packages-dir] [analyze]
rem
rem   source-root   a directory that holds core\ and windows\ (a copy of the repository: never build inside the git checkout)
rem   packages-dir  the restored NuGet packages, default D:\wb\packages\
rem   analyze       "analyze": Code Analysis with the WDK's DriverMustFixRules rule set, warnings are errors;
rem                 "recommended": the DriverRecommendedRules rule set, warnings only (a report, not a gate)
rem
rem   WRB_VSDEVCMD  path of VsDevCmd.bat when it is not in the default place (see below)
rem   WRB_MSBUILD_ARGS  more msbuild arguments, e.g. /p:WrbLabSerial=true /p:WrbBootExp=true (lab builds, design 27)
rem   WRB_PP        a file name: before the build, write the preprocessed project (msbuild /pp: every imported file, in order, with the
rem                 file that imported it) there, so a build on a new machine image can be diagnosed (CI keeps the WDK lines of it)
rem
rem Output: <source-root>\windows\driver\out\<Config>\winrbd.sys (unsigned), winrbd.inf, the catalog, pdb\winrbd.pdb.
rem Never signs, never enables test-signing, never installs anything: SignMode=Off comes from the property sheets.
setlocal
set CFG=%~1
set SRC=%~2
set PKG=%~3
set ANALYZE=%~4
if "%CFG%"=="" set CFG=Release
if "%SRC%"=="" (echo usage: build-driver.cmd Release^|Debug source-root [packages-dir] [analyze] & exit /b 2)
if "%PKG%"=="" set PKG=D:\wb\packages\
if not "%PKG:~-1%"=="\" set PKG=%PKG%\

rem Where VsDevCmd.bat is: WRB_VSDEVCMD if set; else the Build Tools of windows\build\README.md; else the newest Visual Studio that vswhere
rem finds (a GitHub-hosted runner has Enterprise, not Build Tools; the project needs the v143 toolset, i.e. Visual Studio 2022).
set "VSDEV=%WRB_VSDEVCMD%"
if not defined VSDEV set "VSDEV=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat"
if exist "%VSDEV%" goto vsfound
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto vsfound
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDEV=%%I\Common7\Tools\VsDevCmd.bat"
:vsfound
if not exist "%VSDEV%" echo build-driver: VsDevCmd.bat not found: set WRB_VSDEVCMD& exit /b 1
call "%VSDEV%" -arch=amd64 -host_arch=amd64 >nul
if errorlevel 1 exit /b 1

rem WRB_MSBUILD_ARGS: more msbuild arguments for every configuration, for example /p:WrbLabSerial=true (the lab builds: design 12.3, 27)
set EXTRA=%WRB_MSBUILD_ARGS%
set CA=%PKG%Microsoft.Windows.WDK.x64.10.0.26100.6584\c\CodeAnalysis\
if /i "%ANALYZE%"=="analyze" set EXTRA=/p:RunCodeAnalysis=true /p:CodeAnalysisRuleSet=%CA%DriverMustFixRules.ruleset /p:CodeAnalysisTreatWarningsAsErrors=true
if /i "%ANALYZE%"=="recommended" set EXTRA=/p:RunCodeAnalysis=true /p:CodeAnalysisRuleSet=%CA%DriverRecommendedRules.ruleset /p:CodeAnalysisTreatWarningsAsErrors=false

cd /d "%SRC%\windows\driver"
if defined WRB_PP msbuild winrbd.vcxproj /nologo /v:q /p:Configuration=%CFG% /p:Platform=x64 /p:WinrbdPackages=%PKG% /pp:"%WRB_PP%"
msbuild winrbd.vcxproj /m:8 /nodeReuse:false /nologo /v:minimal /p:Configuration=%CFG% /p:Platform=x64 /p:WinrbdPackages=%PKG% %EXTRA%
exit /b %ERRORLEVEL%
