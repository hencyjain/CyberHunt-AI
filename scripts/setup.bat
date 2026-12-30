@echo off
setlocal
cd /d "%~dp0.." || exit /b 1
set "PYTHON_CHECK=import struct,sys; sys.exit(not (sys.version_info[:2] in ((3,11),(3,12)) and struct.calcsize('P') == 8))"
where py >nul 2>nul
if errorlevel 1 goto try_path
py -3.11 -c "%PYTHON_CHECK%" >nul 2>nul
if not errorlevel 1 goto python311
py -3.12 -c "%PYTHON_CHECK%" >nul 2>nul
if not errorlevel 1 goto python312

:try_path
where python >nul 2>nul
if errorlevel 1 goto missing
python -c "%PYTHON_CHECK%" >nul 2>nul
if errorlevel 1 goto missing
python -m scripts.setup_windows
exit /b %errorlevel%

:python311
py -3.11 -m scripts.setup_windows
exit /b %errorlevel%

:python312
py -3.12 -m scripts.setup_windows
exit /b %errorlevel%

:missing
echo Install 64-bit Python 3.11 or 3.12 from python.org and reopen Command Prompt.
exit /b 1
