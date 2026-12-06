#!/bin/bash
# FX3 (7.02) / FX3A (2.02): enable Animal Eye AF in video (A16, A19; OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE).
# WRITES into the camera's memory (not firmware, not settings). Dial on stills. A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply animal-eye-af "$@"
