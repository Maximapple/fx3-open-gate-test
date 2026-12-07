@echo off
rem FX3 (7.02) / FX3A (2.02): Apply (p36 check + p37 COW mprotect) for pal25_hevc_422_fx3_v1 (XAVC S 4K 25p 4:2:2 10-bit 140M -> HEVC 4:2:2 10-bit).
rem OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" pal25-hevc422 %*
echo.
pause
