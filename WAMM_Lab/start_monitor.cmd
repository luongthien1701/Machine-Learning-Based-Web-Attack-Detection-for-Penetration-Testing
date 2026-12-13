@echo off
cd /d "%~dp0.."
".venv\Scripts\python.exe" -u WAMM_Lab\run.py --mode monitor
pause
