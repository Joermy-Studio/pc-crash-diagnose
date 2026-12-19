@echo off
cd /d "%~dp0"
schtasks /Run /TN CrashWatch >nul 2>&1
if errorlevel 1 start "" pythonw -m crashwatch run
timeout /t 4 >nul
start "" http://127.0.0.1:8765/
