#!/bin/bash
# FX3 (7.02) / FX3A (2.02), OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# RED Log3G10 + REDWideGamutRGB (LG16 + RW16) in place of S-Log3 + S-Gamut3.Cine, over USB (ported from fx2-open-gate-test#34).
# Set Picture Profile to Gamma=S-Log3 and Color Mode=S-Gamut3.Cine. Mutually exclusive with ARRI LogC4/AWG4.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply red-look "$@"
