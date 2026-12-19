#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Reproducibly builds ILME-FX3 7.02 RAM-only Worldwide 5GHz Wi-Fi unlock helpers.
set -eu
if [ "$#" -ne 1 ]; then
    echo 'usage: sh build.sh NEW_OUTPUT_DIRECTORY' >&2
    exit 2
fi
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out_arg=$1
if [ -e "$out_arg" ]; then
    echo "output directory already exists: $out_arg" >&2
    exit 1
fi
run_cc() {
    if [ -n "${ZIG_PY:-}" ]; then
        "$ZIG_PY" -m ziglang cc "$@"
    elif [ -n "${ZIG:-}" ]; then
        "$ZIG" cc "$@"
    elif command -v zig >/dev/null 2>&1; then
        zig cc "$@"
    else
        python3 -m ziglang cc "$@"
    fi
}
mkdir -p -- "$out_arg"
cd -- "$out_arg"
out=$(pwd)
mkdir intermediates
cd intermediates
export LC_ALL=C TMPDIR="$PWD" ZIG_GLOBAL_CACHE_DIR="$PWD/cache/global" ZIG_LOCAL_CACHE_DIR="$PWD/cache/local" SOURCE_DATE_EPOCH=0
COMMON="-target aarch64-linux-gnu -shared -fPIC -O2 -s -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables -Wall -Wextra -Werror -Wl,--build-id=none -Wl,--no-undefined -Wl,-z,now -Wl,-z,max-page-size=4096 -Wl,-soname,libJit.so"
# shellcheck disable=SC2086
run_cc $COMMON -DLEVEL=1 "$src/src/fx3_wifi5ghz.c" -o "$out/libJit_fx3_wifi5ghz_apply.so"
# shellcheck disable=SC2086
run_cc $COMMON -DLEVEL=0 "$src/src/fx3_wifi5ghz.c" -o "$out/libJit_fx3_wifi5ghz_putback.so"
rm -rf "$out/intermediates"
