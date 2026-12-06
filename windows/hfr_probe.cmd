@echo off
rem FX3 (7.02) / FX3A (2.02): READ-ONLY probe_127b520 (h15) for HFR auto-fallback. Zero memory writes.
rem Dumps *(uint16_t*)0x127b520 and surrounding Imager/debug/C-col words plus checks cpapp-b.bin guards/sites.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" hfr-probe %*
echo.
pause
