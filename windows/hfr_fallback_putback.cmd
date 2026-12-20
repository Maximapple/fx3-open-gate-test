@echo off
rem FX3 (7.02) / FX3A (2.02): put back HFR 50p/60p/120p 16:9 auto-fallback (hfr_fallback_fx3_v3: h38, k17, h17).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" hfr-fallback-putback %*
echo.
pause
