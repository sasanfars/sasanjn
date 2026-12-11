@echo off
REM ===========================================================================
REM  AQ-INFRA-USB-DRIVER-M01-R5  --  READ-ONLY DIAGNOSTIC LAUNCHER
REM
REM  This file is the DEFAULT entry point. It is deliberately incapable of
REM  touching the device. It does NOT:
REM    * open any COM port for writing  (R4-02 finding: R3 did)
REM    * capture or redirect a USB device
REM    * send RNDIS INITIALIZE or any control message
REM    * install, remove or rebind any driver
REM    * request -ExecutionPolicy Bypass       (language is Restricted)
REM    * write anywhere except .\evidence\
REM
REM  The ACTIVE path lives in launcher\aq-active.cmd and refuses to run unless
REM  the owner sets AQ_R5_AUTHORIZATION to the exact consent sentence.
REM ===========================================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0.."
set ROOT=%CD%
set PYTHONPATH=%ROOT%\src
set LOG=%ROOT%\evidence\diag-log.txt
if not exist "%ROOT%\evidence" mkdir "%ROOT%\evidence"

echo.
echo ===========================================================================
echo   TD-8817 USB NETWORK INTERFACE -- READ-ONLY DIAGNOSTICS
echo   mission AQ-INFRA-USB-DRIVER-M01-R5
echo ===========================================================================
echo   Folder : %ROOT%
echo   Log    : %LOG%
echo.
echo   Mode   : READ-ONLY. No device capture. No COM port opened.
echo            No RNDIS initialisation. No driver install. No policy change.
echo ===========================================================================
echo.
timeout /t 3 >nul

REM -------------------------------------------------------- PowerShell facts ---
REM NOTE: -ExecutionPolicy Restricted, never Bypass (R4-02).
echo [1/4] Collecting read-only Windows facts ...
powershell -NoProfile -NonInteractive -ExecutionPolicy Restricted ^
  -File "%ROOT%\launcher\collect-state.ps1" > "%LOG%" 2>&1
if errorlevel 1 (
  echo       [warn] collector returned non-zero; see %LOG%
) else (
  echo       ok - written to %LOG%
)
echo.

REM ------------------------------------------------------------- Environment ---
echo [2/4] Transports / adapters present on this machine ...
pushd "%ROOT%\src"
python -m rndis --env --out "%ROOT%\evidence\env.json" >>"%LOG%" 2>&1
if errorlevel 1 echo       [warn] see log
popd
echo.

REM --------------------------------------------------------- Static ABI check ---
echo [3/4] Verifying the UsbDk bindings against the pinned v1.00-22 headers ...
pushd "%ROOT%"
python tools\abi_verify.py >>"%LOG%" 2>&1
if errorlevel 1 (
  echo       [FAIL] ABI check disagrees with the headers - do not run the active path
) else (
  echo       ok - bindings consistent with headers (see evidence\abi-verification.json^)
)
popd
echo.

REM ---------------------------------------------------------------- Verdict ----
echo [4/4] Summary
echo       -------------------------------------------------------------------
if exist "%ROOT%\evidence\env.json" (
  echo       environment facts  : collected
) else (
  echo       environment facts  : MISSING
)
echo       control-channel test: NOT RUN (needs separate authorisation)
echo.
echo       Read-only diagnostics cannot answer whether the firmware speaks
echo       RNDIS. That requires the active, separately authorised path:
echo           launcher\aq-active.cmd
echo       -------------------------------------------------------------------
echo       Send back the whole "evidence" folder. It contains device facts
echo       only: no traffic, no credentials.
echo.
pause
endlocal
