#!/bin/bash
# FX3 (7.02) / FX3A (2.02): READ-ONLY probe_127b520 (h15) for HFR auto-fallback. Zero memory writes.
# Dumps *(uint16_t*)0x127b520 and surrounding Imager/debug/C-col words plus checks cpapp-b.bin guards/sites.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hfr-probe "$@"
