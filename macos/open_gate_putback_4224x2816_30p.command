#!/bin/bash
# FX3 (7.02) / FX3A (2.02): OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# Put back 4224x2816 24p+30p open gate and screen steps (S17, K20, K17, TW6, N17). Pass --rate300 or --no-meta if applied with them.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply putback4224-30 "$@"
