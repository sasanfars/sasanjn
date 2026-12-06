@echo off
rem AQ-Secretary M28 - start on http://127.0.0.1:8728/
setlocal
cd /d "%~dp0.."
if "%AQ_PYTHON%"=="" set AQ_PYTHON=python
"%AQ_PYTHON%" -B -m aqsec --config secretary.json serve %*
endlocal
