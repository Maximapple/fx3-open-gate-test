@echo off
rem FX3 (7.02) / FX3A (2.02): OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
rem Put back 3840x2560 24p+30p open gate and screen steps (I20, S17, L20, L17, TO6). Pass --no-si or --no-meta if applied with them.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" putback30 %*
echo.
pause
