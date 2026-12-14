@echo off
rem FX3 (7.02) / FX3A (2.02): put back ARRI LogC4 + AWG4 to stock S-Log3 + S-Gamut3.Cine (AW17, LC17).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" arri-look-putback %*
echo.
pause
