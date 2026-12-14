#!/bin/bash
# FX3 (7.02) / FX3A (2.02): put back ARRI LogC4 + AWG4 to stock S-Log3 + S-Gamut3.Cine (AW17, LC17).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply arri-look-putback "$@"
