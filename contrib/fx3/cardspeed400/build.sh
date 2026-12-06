#!/bin/bash
# Build the three cardspeed400 helper libraries (c36 check, c37 apply, c38 put back) for FX3 7.02
# (design cardspeed400_fx3_v1) with the kit's freestanding AArch64 flags.
# Usage: build.sh PYTHON_WITH_ZIGLANG
set -e
PY="${1:-python3}"
H="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$H/../../.." && pwd)"
HELP="$REPO/windows/tools/camera_tests/CT6_memory_read_check/helper"
OUT="$REPO/windows/tools/camera_tests/CT6_memory_read_check/helper_fx3"
for L in 36 37 38; do
  "$PY" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror -fPIC -shared -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now \
    -g0 -s -Wl,-z,max-page-size=4096 -DLEVEL=$L -I"$HELP" "$H/fx3cardspeed400.c" -o "$OUT/libJit_fx3_c$L.so"
  echo "$(shasum -a 256 "$OUT/libJit_fx3_c$L.so" | cut -c1-64) $(stat -f %z "$OUT/libJit_fx3_c$L.so" 2>/dev/null || stat -c %s "$OUT/libJit_fx3_c$L.so") c$L"
done
