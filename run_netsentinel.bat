@echo off
cd /d "%~dp0"
where pythonw.exe >nul 2>nul
if %errorlevel%==0 (
  start "" pythonw.exe "%~dp0app.py"
  exit /b 0
)
start "NETSENTINEL" python "%~dp0app.py"
exit /b 0
