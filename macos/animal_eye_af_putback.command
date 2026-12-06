#!/bin/bash
# FX3 (7.02) / FX3A (2.02): put Animal Eye AF in video back to stock (A20, A17).
# WRITES into the camera's memory (not firmware, not settings). Dial on stills. A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply animal-eye-af-putback "$@"
