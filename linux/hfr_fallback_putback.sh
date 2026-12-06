#!/bin/bash
# FX3 (7.02) / FX3A (2.02): put back HFR 50p/60p/120p 16:9 auto-fallback (hfr_fallback_fx3_v3: h38, k17, h17).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hfr-fallback-putback "$@"
