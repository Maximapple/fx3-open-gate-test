#!/bin/bash
# FX3 (7.02) / FX3A (2.02), OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# ARRI LogC4 + ARRI Wide Gamut 4 (LC16 + AW16) in place of S-Log3 + S-Gamut3.Cine, over USB (ported from fx2-open-gate-test#34).
# Set Picture Profile to Gamma=S-Log3 and Color Mode=S-Gamut3.Cine. Cold boot with the battery out before running, still mode.
# Put back with arri_look_putback (run putback before power-off if Table A in 0x02a4000d is flushed).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply arri-look "$@"
