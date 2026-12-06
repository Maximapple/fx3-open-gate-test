@echo off
rem FX3 (7.02) / FX3A (2.02): enable Animal Eye AF in video (A16, A19; OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE).
rem WRITES into the camera's memory (not firmware, not settings). Dial on stills. A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" animal-eye-af %*
echo.
pause
