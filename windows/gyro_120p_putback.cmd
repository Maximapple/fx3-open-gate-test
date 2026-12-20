@echo off
rem FX3 (7.02) / FX3A (2.02): put back 4K 100p/120p Gyroflow metadata (W20: restore stock SD card fps<=60 cap in libmpr.so mpr::GetLmbMlogRecStatus).
rem OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
rem WRITES into the camera's memory (libmpr.so; not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" gyro-120p-putback %*
echo.
pause
