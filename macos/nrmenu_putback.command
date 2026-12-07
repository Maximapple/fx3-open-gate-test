#!/bin/bash
# FX3 (7.02): put Video NR native menu + Custom Key + 2560p playback classifier (nrmenu_fx3_v1) back to stock in RAM (n38). OFFLINE-EMULATED ONLY.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply nrmenu-putback "$@"
