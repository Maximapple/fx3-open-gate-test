#!/bin/bash
# FX3 (7.02): READ-ONLY check (n36) for nrmenu_fx3_v1 (Video NR native menu + Custom Key + 2560p playback classifier). OFFLINE-EMULATED ONLY.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply nrmenu-check "$@"
