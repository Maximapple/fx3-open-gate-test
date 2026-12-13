@echo off
title FX3 / FX3A Suppress Popups Apply
rem Sony FX3 7.02 / FX3A 2.02: Erlla Method 13 popup suppression (hs10bit_fx3_v1 HS37 + ntscpal_fx3_v1 NP37).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem 100%% volatile RAM-only appFw.so patches. hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
cd /d "%~dp0"
echo ==== FX3 / FX3A Suppress Popups Apply (hs10bit_fx3_v1 + ntscpal_fx3_v1) ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
echo hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" --suppress-popups-only %*
echo.
pause
