@echo off
rem FX3 (7.02): put FX2-style AWB Priority tuning (awb_fx2_fx3_v1) back to stock in RAM (G17). OFFLINE-EMULATED ONLY.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" awb-putback %*
echo.
pause
