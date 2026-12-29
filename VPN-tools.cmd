@echo off
rem Opens VPN-tools (vpn-tools.ps1) in its own PowerShell window.
rem With a word - on, off, off 10, restart, status - does it here, without a window, and returns the exit code (item 4-11)
setlocal
rem started from PowerShell 7, Windows PowerShell must not inherit its module path
set "PSModulePath="
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
rem started from a 32-bit program: System32 would give it the 32-bit PowerShell
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if exist "%~dp0vpn-tools.ps1" goto found
echo vpn-tools.ps1 not found in "%~dp0"
if "%~1"=="" pause
exit /b 1
:found
if "%~1"=="" goto window
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0vpn-tools.ps1" -VpnCommand "%~1 %~2"
exit /b %errorlevel%
:window
rem item 4-9: this task opens the window without the UAC prompt. Copies of this file in other folders do not use it
if /i not "%~dp0"=="%ProgramFiles%\VPN-tools\" goto start
"%SystemRoot%\System32\schtasks.exe" /run /tn "\VPN-tools\Open VPN-tools" >nul 2>&1
if not errorlevel 1 exit /b 0
:start
start "%PS%" "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0vpn-tools.ps1"
exit /b 0
