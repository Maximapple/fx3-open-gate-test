#!/bin/bash
# FX3 (firmware 7.02): put back the tiered <= 400 Mbps card-speed cap (cardspeed400_fx3_v1: c38).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply cardspeed400-putback "$@"
