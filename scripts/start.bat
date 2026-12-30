@echo off
setlocal
cd /d "%~dp0.." || exit /b 1
if not exist ".venv\Scripts\python.exe" (
    echo Windows environment missing. Run scripts\setup.bat first.
    exit /b 1
)
".venv\Scripts\python.exe" -c "import dotenv,fastapi,streamlit,uvicorn" >nul 2>nul
if errorlevel 1 (
    echo Windows environment is incomplete or unusable. Run scripts\setup.bat.
    exit /b 1
)
".venv\Scripts\python.exe" -m scripts.serve %*
exit /b %errorlevel%
