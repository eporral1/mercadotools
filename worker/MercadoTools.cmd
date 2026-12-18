@echo off
setlocal
cd /d "%~dp0"
python -X utf8 windows.py
if errorlevel 1 pause
