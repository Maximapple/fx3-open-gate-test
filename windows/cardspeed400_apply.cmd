@echo off
rem FX3 (firmware 7.02): tiered V30/V60 safe card-speed cap <= 400 Mbps (cardspeed400_fx3_v1: c36 check, c37 apply).
rem OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE. Targets FX3 7.02 (FX3A 2.02 is cleanly refused).
rem Allows <= 400 Mbps profiles (XAVC HS/S 4K up to 280M/300M, XAVC S-I HD 89M-222M, XAVC S-I 4K 24p/25p/30p 240M-300M) on V30/V60 cards,
rem while keeping >= 500 Mbps modes (XAVC S-I 4K 50p 500M, 60p 600M, S&Q 4K 120p 1000M-1200M, dual-slot) blocked. Independent of open-gate states.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" cardspeed400 %*
echo.
pause
