#!/bin/bash
# FX3 (7.02): put FX2-style AWB Priority tuning (awb_fx2_fx3_v1) back to stock in RAM (G17). OFFLINE-EMULATED ONLY.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply awb-putback "$@"
