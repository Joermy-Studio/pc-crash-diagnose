@echo off
cd /d "%~dp0"
python -m crashwatch export
explorer "%~dp0diagnostics\exports"
pause
