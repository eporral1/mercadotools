@echo off
setlocal
cd /d "%~dp0"
python -X utf8 avisos.py buscar --cada 120
pause
