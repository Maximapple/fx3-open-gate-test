#!/bin/bash
# FX3 (7.02) / FX3A (2.02): 4K 100p/120p Gyroflow metadata (W19: relax SD card fps<=60 cap in libmpr.so mpr::GetLmbMlogRecStatus).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# WRITES into the camera's memory (libmpr.so; not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
# Per-frame rtmd grows from 3 KB to 11 KB (~983 KB/s at 120p); slow SD cards (V30/V60) may hit write stalls.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply gyro-120p "$@"
