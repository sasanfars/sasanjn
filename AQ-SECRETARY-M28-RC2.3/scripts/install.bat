@echo off
rem AQ-Secretary M28 RC2 - install (Windows). Usage: scripts\install.bat [--self-test]
rem Browser controller tools: use scripts\install.ps1 -WithBrowser (needs Node.js >= 18).
rem Does not change execution policy, ACLs, services, scheduled tasks or the registry.
setlocal
cd /d "%~dp0.."
if "%AQ_PYTHON%"=="" set AQ_PYTHON=python
if not exist secretary.json copy config\secretary.example.json secretary.json >nul
if not exist state mkdir state
"%AQ_PYTHON%" -B -m aqsec --config secretary.json init
if errorlevel 1 goto :fail
if /i not "%~1"=="--self-test" goto :done
pushd tests
"%AQ_PYTHON%" -B -m unittest discover -s . -p "test_*.py"
set RC=%ERRORLEVEL%
popd
if not "%RC%"=="0" goto :fail
:done
echo Installed. Start with scripts\start.bat
endlocal & exit /b 0
:fail
echo Install FAILED.
endlocal & exit /b 1
