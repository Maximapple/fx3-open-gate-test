#!/bin/bash
# FX3 (7.02) / FX3A (2.02): put back 4K 100p/120p Gyroflow metadata (W20: restore stock SD card fps<=60 cap in libmpr.so mpr::GetLmbMlogRecStatus).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# WRITES into the camera's memory (libmpr.so; not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply gyro-120p-putback "$@"
