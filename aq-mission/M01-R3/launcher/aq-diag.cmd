@echo off
REM ===========================================================================
REM  AQ-INFRA-USB-DRIVER-M01-R3  —  TD-8817 USB network diagnosis
REM
REM  Double-click this file. Nothing is installed, nothing is elevated,
REM  no driver is loaded and no file outside this folder is written.
REM
REM  Every step only READS. Steps that could change the machine are marked
REM  [APPROVAL] and are never run by this script.
REM ===========================================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0.."
set ROOT=%CD%
set SRCDIR=%ROOT%\src
set LOG=%ROOT%\evidence\diag-log.txt
if not exist "%ROOT%\evidence" mkdir "%ROOT%\evidence"

echo.
echo ===========================================================================
echo   TD-8817  USB NETWORK INTERFACE  -  DIAGNOSTIC LAUNCHER
echo   mission AQ-INFRA-USB-DRIVER-M01-R3
echo ===========================================================================
echo   Folder: %ROOT%
echo   Log   : %LOG%
echo.
echo   This script READS ONLY.
echo   - no driver install, no driver binding change
echo   - no test mode, no signature change, no elevation
echo ===========================================================================
echo.
pause

REM ---------------------------------------------------------------- Python ---
echo [1/6] Looking for Python 3 ...
set PY=
for %%P in (python.exe py.exe) do (
  if not defined PY (
    where %%P >nul 2>nul && set PY=%%P
  )
)
if not defined PY (
  echo.
  echo   NO PYTHON FOUND.
  echo   Install Python 3.8+ from https://www.python.org/downloads/windows/
  echo   ^(tick "Add python.exe to PATH"^). Nothing else is required:
  echo   this package deliberately uses no third-party modules.
  echo.
  echo   Meanwhile you can still collect the Windows-side facts by running:
  echo       powershell -ExecutionPolicy Bypass -File "%ROOT%\launcher\collect-state.ps1"
  goto :end
)
for /f "delims=" %%V in ('%PY% -c "import sys;print(sys.version.split()[0])" 2^>nul') do set PYVER=%%V
echo       Python %PYVER% found via "%PY%"
echo.

REM -------------------------------------------------------------- Evidence ---
echo [2/6] Collecting read-only Windows facts ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "& '%ROOT%\launcher\collect-state.ps1' 2>&1 | Tee-Object -FilePath '%LOG%' -Append"
echo.

REM ------------------------------------------------------------ Environment ---
echo [3/6] Which USB transports exist on THIS machine?
echo       (nothing is installed by this check)
pushd "%SRCDIR%"
%PY% -m rndis --env --out "%ROOT%\evidence\env.json" >>"%LOG%" 2>&1
popd
if errorlevel 1 echo       [warn] environment check returned an error - see log
echo.

REM ------------------------------------------------------------- COM probe ---
echo [4/6] Finding the modem's COM port ...
set COMPORT=
for /f "tokens=1" %%C in ('powershell -NoProfile -Command "(Get-WmiObject Win32_SerialPort ^| Where-Object {$_.PNPDeviceID -like '*VID_12A7*PID_3160*'} ^| Select-Object -First 1).DeviceID"') do set COMPORT=%%C
if not defined COMPORT (
  echo       Modem not found on any COM port.
  echo       - Is the USB cable plugged in?
  echo       - Try the other USB port / a different cable.
  echo       This is a CABLE/ENUMERATION problem, not a driver verdict.
) else (
  echo       Modem is on %COMPORT%
  echo.
  echo       Running the DATA-channel probe (read-only, ~2 seconds) ...
  echo       NOTE: a silent result here means "the COM port cannot reach the
  echo             RNDIS control channel", NOT "the device is not RNDIS".
  pushd "%SRCDIR%"
  %PY% -m rndis --probe --port %COMPORT% --out "%ROOT%\evidence\probe-%COMPORT%.json" >>"%LOG%" 2>&1
  popd
  echo       verdict written to evidence\probe-%COMPORT%.json
)
echo.

REM ------------------------------------------------------------- Control -----
echo [5/6] CONTROL-channel test  (the only test that can settle the question)
if exist "%SystemRoot%\System32\UsbDkHelper.dll" (
  echo       UsbDk is present. Running the control-channel handshake ...
  pushd "%SRCDIR%"
  %PY% -m rndis --probe --control --out "%ROOT%\evidence\probe-control.json" >>"%LOG%" 2>&1
  popd
  echo       verdict written to evidence\probe-control.json
) else (
  echo       UsbDk is NOT installed, so the control channel is unreachable.
  echo.
  echo       This is expected and is NOT a finding about the modem.
  echo       Installing UsbDk is a SEPARATE decision for the owner: it adds a
  echo       Red Hat signed kernel filter driver. Read
  echo       docs\DEPENDENCIES-FA.md before deciding.
  echo.
  echo       [APPROVAL] This launcher will NOT install it.
)
echo.

REM ---------------------------------------------------------------- Summary --
echo [6/6] Summary
echo       ------------------------------------------------------------------
if exist "%ROOT%\evidence\probe-control.json" (
  echo       Control channel test ran  -> see probe-control.json
) else (
  echo       Control channel test SKIPPED - UsbDk absent.
  echo       Until it runs, the firmware question is UNANSWERED.
)
echo       ------------------------------------------------------------------
echo       Send back the whole "evidence" folder.
echo       It contains no credentials and no traffic - only device facts.
echo.

:end
echo.
pause
endlocal
