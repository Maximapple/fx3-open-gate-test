@echo off
rem FX3 (7.02): Put back One-Button Dual Base ISO Toggle (q38).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" dualbaseiso-putback %*
echo.
pause
