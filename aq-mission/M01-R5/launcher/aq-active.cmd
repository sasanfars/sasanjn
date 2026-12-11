@echo off
REM ===========================================================================
REM  AQ-INFRA-USB-DRIVER-M01-R5  --  ACTIVE TEST ENTRY POINT
REM
REM  This is the ONLY file that can capture the device. It does nothing until
REM  the owner supplies the consent sentence, which is exactly:
REM
REM      set AQ_R5_AUTHORIZATION=I AUTHORIZE ACTIVE USB TEST ON THIS WORKSTATION
REM
REM  Even once authorised, it does NOT:
REM    * install UsbDk (that is step 2 of the acceptance sequence, performed by
REM      the owner with the exact package whose SHA-256 is printed here)
REM    * change any security policy, test mode or signature setting
REM    * touch the OpenVPN TAP adapter
REM    * reboot the machine
REM    * use COM7 for anything
REM ===========================================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0.."
set ROOT=%CD%
set PYTHONPATH=%ROOT%\src

echo.
echo ===========================================================================
echo   TD-8817 USB NETWORK INTERFACE -- ACTIVE TEST (device capture)
echo ===========================================================================
echo   This path redirects a REAL USB device and sends a REAL RNDIS handshake.
echo   Nothing is installed by this script. Constraints are printed below.
echo.

if "%AQ_R5_AUTHORIZATION%"=="I AUTHORIZE ACTIVE USB TEST ON THIS WORKSTATION" goto :authorised

echo   NOT AUTHORISED.
echo.
echo   To authorise, open a terminal in this folder and run:
echo.
echo       set AQ_R5_AUTHORIZATION=I AUTHORIZE ACTIVE USB TEST ON THIS WORKSTATION
echo       launcher\aq-active.cmd
echo.
echo   Then read docs\ACCEPTANCE-FA.md and follow steps 3-7 only.
echo   Step 2 (installing UsbDk) is a separate, owner-performed action whose
echo   exact package hash is recorded in docs\DEPENDENCIES-FA.md.
echo.
pause
endlocal
exit /b 2

:authorised
echo   Authorisation token accepted.
echo.
echo   HARD CONSTRAINTS (enforced by the code, not by this script):
echo     - only the device matching VID_12A7^&PID_3160 is captured
echo     - INITIALIZE goes out on EP0 through UsbDk, never on a COM port
echo     - every reply must match our RequestId, or it is rejected
echo     - the TAP adapter must be named explicitly with --tap-guid
echo     - the redirect is released in a finally block, even on Ctrl-C
echo.

where python >nul 2>nul
if errorlevel 1 (
  echo   Python 3.8+ is required and was not found on PATH.
  pause
  endlocal
  exit /b 3
)

pushd "%ROOT%"
python tools\active_session.py --operator "%USERNAME%" %*
set RC=%ERRORLEVEL%
popd

echo.
if %RC%==0 (
  echo   Active run completed. Evidence written under evidence\.
) else (
  echo   Active run ended with code %RC%. See evidence\active-session.json
  echo   and the printed reason. A non-zero code is NOT proof the firmware
  echo   lacks RNDIS; read the verdict class in the JSON.
)
echo.
pause
endlocal
exit /b %RC%
