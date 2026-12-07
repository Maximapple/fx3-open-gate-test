#!/bin/bash
# FX3 (7.02): FX2-style AWB Priority tuning (awb_fx2_fx3_v1). OFFLINE-EMULATED ONLY (NOT yet run on physical hardware).
# WRITES into the camera's volatile coprocessor RAM (not firmware, not settings): White +97, Ambience -1.
# Runs read-only check (G15) first, then applies 3 words (G16). Put back with awb_fx2_putback or a 10-second battery pull.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply awb "$@"
