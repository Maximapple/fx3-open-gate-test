#!/bin/bash
# FX3 (7.02): One-Button Dual Base ISO Toggle (dualbaseiso_fx3_v1, q36/q37).
# OFFLINE-EMULATED ONLY -- not yet tested on physical hardware. FX3 7.02 only.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply dualbaseiso "$@"
