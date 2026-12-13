#!/bin/bash
# FX3 (7.02) / FX3A (2.02): OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# Put back 3840x2560 24p+30p open gate and screen steps (I20, S17, L20, L17, TO6). Pass --no-si or --no-meta if applied with them.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply putback30 "$@"
