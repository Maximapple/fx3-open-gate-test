#!/bin/bash
# FX3 (7.02) / FX3A (2.02): put back RED Log3G10 + REDWideGamutRGB to stock S-Log3 + S-Gamut3.Cine (RW17, LG17).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply red-look-putback "$@"
