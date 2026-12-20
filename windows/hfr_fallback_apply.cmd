@echo off
rem FX3 (7.02) / FX3A (2.02): HFR 50p/60p/120p 16:9 auto-fallback (hfr_fallback_fx3_v3). OFFLINE-EMULATED ONLY (NOT YET RUN ON PHYSICAL HARDWARE).
rem Run hfr_probe.cmd first to verify live 0x127b520. WRITES into camera memory (not firmware, not settings).
rem Replaces outsz2560_fx3_v1/lcdfill. Put back with hfr_fallback_putback.cmd or a 10-second battery pull.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" hfr-fallback %*
echo.
pause
