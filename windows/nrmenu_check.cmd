@echo off
rem FX3 (7.02): READ-ONLY check (n36) for nrmenu_fx3_v1 (Video NR native menu + Custom Key + 2560p playback classifier). OFFLINE-EMULATED ONLY.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" nrmenu-check %*
echo.
pause
