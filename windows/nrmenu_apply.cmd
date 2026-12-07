@echo off
rem FX3 (7.02): Video NR native menu + Custom Key + 2560p playback classifier (nrmenu_fx3_v1; n36 check + n37 apply).
rem OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE. Volatile RAM only; cold boot returns it to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" nrmenu %*
echo.
pause
