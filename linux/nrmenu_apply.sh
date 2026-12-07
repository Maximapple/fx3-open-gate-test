#!/bin/bash
# FX3 (7.02): Video NR native menu + Custom Key + 2560p playback classifier (nrmenu_fx3_v1; n36 check + n37 apply).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE. Volatile RAM only; cold boot returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply nrmenu "$@"
