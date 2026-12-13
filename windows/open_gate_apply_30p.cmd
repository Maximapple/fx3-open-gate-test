@echo off
rem FX3 (7.02) / FX3A (2.02): OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
rem Apply 3840x2560 open gate at 24p (23.98p) and 30p (29.97p / 25p PAL), including SteadyShot Active modes (0x8c0, 0x28c0, 0x820, 0x2820): TO5, L16, L19, I19, S16 (pass --no-si to omit XAVC S-I 4K, or --no-meta for TON19).
rem WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
rem Record only at 23.98p/25p/29.97p in XAVC HS 4K, XAVC S 4K, or XAVC S-I 4K. Do NOT record at 50p/60p/100p/120p. Put back with open_gate_putback_30p.cmd (with matching flags).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx3_apply.py" apply30 %*
echo.
pause
