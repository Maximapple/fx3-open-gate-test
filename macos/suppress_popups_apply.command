#!/bin/bash
# Sony FX3 7.02 / FX3A 2.02: Erlla Method 13 popup suppression (hs10bit_fx3_v1 HS37 + ntscpal_fx3_v1 NP37).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# 100% volatile RAM-only appFw.so patches (zero flash, NAND, Backup.bin, or sdboot-loader writes).
# hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
echo "==== FX3 / FX3A Suppress Popups Apply (hs10bit_fx3_v1 + ntscpal_fx3_v1) ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
echo "hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot)."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --suppress-popups-only "$@"
