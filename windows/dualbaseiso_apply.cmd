@echo off
rem FX3 (7.02): One-Button Dual Base ISO Toggle (dualbaseiso_fx3_v1, q36/q37).
rem OFFLINE-EMULATED ONLY -- not yet tested on physical hardware. FX3 7.02 only.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" dualbaseiso %*
echo.
pause
