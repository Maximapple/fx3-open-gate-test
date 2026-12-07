@echo off
rem FX3 (7.02): FX2-style AWB Priority tuning (awb_fx2_fx3_v1). OFFLINE-EMULATED ONLY (NOT yet run on physical hardware).
rem WRITES into the camera's volatile coprocessor RAM (not firmware, not settings): White +97, Ambience -1.
rem Runs read-only check (G15) first, then applies 3 words (G16). Put back with awb_fx2_putback or a 10-second battery pull.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" awb %*
echo.
pause
