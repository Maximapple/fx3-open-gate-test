@echo off
rem FX3 (7.02) / FX3A (2.02), OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.
rem ARRI LogC4 + ARRI Wide Gamut 4 (LC16 + AW16) in place of S-Log3 + S-Gamut3.Cine, over USB.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" arri-look %*
echo.
pause
