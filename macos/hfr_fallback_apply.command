#!/bin/bash
# FX3 (7.02) / FX3A (2.02): HFR 50p/60p/120p 16:9 auto-fallback (hfr_fallback_fx3_v3). OFFLINE-EMULATED ONLY (NOT YET RUN ON PHYSICAL HARDWARE).
# Run hfr_probe.command first to verify live 0x127b520. WRITES into camera memory (not firmware, not settings).
# Replaces outsz2560_fx3_v1/lcdfill. Put back with hfr_fallback_putback.command or a 10-second battery pull.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hfr-fallback "$@"
