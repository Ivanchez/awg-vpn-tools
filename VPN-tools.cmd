@echo off
rem Opens VPN-tools (vpn-tools.ps1) in its own PowerShell window
setlocal
rem started from PowerShell 7, Windows PowerShell must not inherit its module path
set "PSModulePath="
if not exist "%~dp0vpn-tools.ps1" (
  echo vpn-tools.ps1 not found in %~dp0
  pause
  exit /b 1
)
rem item 4-9: this task opens the window without the UAC prompt. Copies of this file in other folders do not use it
if /i not "%~dp0"=="%ProgramFiles%\VPN-tools\" goto window
"%SystemRoot%\System32\schtasks.exe" /run /tn "\VPN-tools\Open VPN-tools" >nul 2>&1
if not errorlevel 1 exit /b 0
:window
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
start "%PS%" "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0vpn-tools.ps1"
exit /b 0
