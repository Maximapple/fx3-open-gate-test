#!/bin/bash
# Build the ten FX3 write libraries from the A7 IV helper's source (helper/readcheck.c), with this build's tables and constants.
# usage: build_fx3_write.sh        (writes libJit_fx3_L<level>.so for levels 5 6 16 17 19 20, libJit_fx3_S16.so / _S17.so, N19 / N20, P29 / P30, I19 / I20 and O5)
# 2026-11-26 (open gate at 25p and 29.97p too): L5/L6 carry ogsq_fx3_v2 (v1's cells + drive mode 0x820, the stored records of 0x820 and 0x8c0 in NTSC
# and PAL form: MULTI_REC), L19/L20 ogfile2560_hs_s_fx3_v3 (+ 29.97p), I19/I20 ogfilesi2560_fx3_v2 (+ 29.97p). O5 is the earlier L5 (ogsq_fx3_v1,
# 24p only, NTSC record only), byte for byte: fx3_apply.py apply --only-24p. Its put back is the new L6, which puts back either.
# The FX3 counterpart of helper_s3/build_s3_write.sh (the A7S III kit, which ran on an A7S III). Flags are those of helper/rebuild.sh.
# Differences from the A7S III build: the headers of gen_fx3_write.py, the FX3 7.02 libsencore.so to link against, and for levels 5/6
# the sensor object's address (0x127ab68; the drive-parameter pointer is at control +0x698 as on the A7S III; record 0x15c bytes).
# No C19/C20: the FX3 kit has no preview-key routine (the camera's own Anamorphic Desqueeze is kept).
set -e
H="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${FX3_LIBSENCORE:-}" ]; then
  SEN="$FX3_LIBSENCORE"
else
  SEN="$H/../../../work/extracted/fx3_702/0700_part_image/dev/nflasha15/lib/libsencore.so"
fi
if [ -n "${ZIG_PYTHON:-}" ]; then
  PY="$ZIG_PYTHON"
elif [ -x "$H/../../../work/venv_zig/Scripts/python.exe" ]; then
  PY="$H/../../../work/venv_zig/Scripts/python.exe"
else
  PY="python3"
fi
cd "$H/../helper"
CC=("$PY" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror -fPIC -shared -nostdlib -ffreestanding
    -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now -g0 -s -Wl,-z,max-page-size=4096)
MODE="${1:-}"
if [ "$MODE" = "" ]; then
for L in 5 6; do
  "${CC[@]}" -DLEVEL=$L '-DSITES_H="expected_sites_ogsq_fx3_v2.h"' '-DDESIGN_LABEL="ogsq_fx3_v2"' -DIMAGER=0x127ab68UL -DCTRL_DRVPARAM=0x698U \
    readcheck.c "$SEN" -o "$H/libJit_fx3_L$L.so"
done
"${CC[@]}" -DLEVEL=5 '-DSITES_H="expected_sites_ogsq_fx3_v1.h"' '-DDESIGN_LABEL="ogsq_fx3_v1"' -DIMAGER=0x127ab68UL -DCTRL_DRVPARAM=0x698U \
  readcheck.c "$SEN" -o "$H/libJit_fx3_O5.so"
for L in 16 17; do
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_outsz2560_fx3_v1.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_L$L.so"
done
# Levels 19/20: the encoder side with the MP4 header heights (ogfile2560_hs_s_fx3_v2, 2026-11-25: tkhd, stsd and Sony's PROF say 3840x2560,
# as the A7 IV's ogfile2560_hs_s_v2). N19/N20: the same levels with the first kit's ogfile2560_hs_s_fx3_v1 (no header heights; it ran on an FX3).
for L in 19 20; do
  "${CC[@]}" -DLEVEL=$L '-DMP_H="expected_mp_ogfile2560_hs_s_fx3_v3.h"' -DAVCAM_PHYS=0x401000000UL readcheck.c -o "$H/libJit_fx3_L$L.so"
  "${CC[@]}" -DLEVEL=$L '-DMP_H="expected_mp_ogfile2560_hs_s_fx3_v1.h"' -DAVCAM_PHYS=0x401000000UL readcheck.c -o "$H/libJit_fx3_N$L.so"
done
# The rear-screen step: the same levels 16/17 with the screen and de-squeeze words.
for L in 16 17; do
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_lcd32dsq_fx3_v1.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_S$L.so"
done
# Levels 29/30: in-camera 3:2 playback fix (avdec32_fx3_v2: 14 code words across 7 pages + 1 data word of av-cam.bin, including
# native 3:2 get_aspect_ratio fix for 3840x2560), with the instruction-cache handling of readcheck.c levels 29 and 30. Optional (P29 / P30).
for L in 29 30; do
  "${CC[@]}" -DLEVEL=$L '-DAD_H="expected_ad_avdec32_fx3_v2.h"' -DAVCAM_PHYS=0x401000000UL readcheck.c -o "$H/libJit_fx3_P$L.so"
done
# I19/I20 (2026-11-25): the same levels 19/20 with ogfilesi2560_fx3_v1, XAVC S-I 4K at 3840x2560 (the A7 IV's ogfilesi2560_v1 at the FX3's tables).
# One more step of the apply, after the others; its sites are none of L19's.
for L in 19 20; do
  "${CC[@]}" -DLEVEL=$L '-DMP_H="expected_mp_ogfilesi2560_fx3_v2.h"' -DAVCAM_PHYS=0x401000000UL readcheck.c -o "$H/libJit_fx3_I$L.so"
done
# The 4224 x 2816 state (2026-11-28; modding/FX3_PORT.md): the same levels with other tables. H = sensor side with the first stage passed one to one
# (ogh2816_fx3_v1: v2's cells, MULTI_REC), D = output planes (dmm7slot_fx3_v1), K = output size and encoder side at 4224 x 2816, J = the encoder side
# without the MP4 header size (K20 puts it back too), R = the encoder side with the 100M settings at 300 Mbps.
for L in 5 6; do
  "${CC[@]}" -DLEVEL=$L '-DSITES_H="expected_sites_ogh2816_fx3_v1.h"' '-DDESIGN_LABEL="ogh2816_fx3_v1"' -DIMAGER=0x127ab68UL -DCTRL_DRVPARAM=0x698U \
    readcheck.c "$SEN" -o "$H/libJit_fx3_H$L.so"
done
for L in 16 17; do
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_dmm7slot_fx3_v1.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_D$L.so"
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_outsz4224_fx3_v1.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_K$L.so"
done
for L in 19 20; do
  "${CC[@]}" -DLEVEL=$L '-DMP_H="expected_mp_ogfile4224_fx3_v1.h"' -DAVCAM_PHYS=0x401000000UL readcheck.c -o "$H/libJit_fx3_K$L.so"
  "${CC[@]}" -DLEVEL=$L '-DMP_H="expected_mp_ogfile4224r300_fx3_v1.h"' -DAVCAM_PHYS=0x401000000UL readcheck.c -o "$H/libJit_fx3_R$L.so"
done
"${CC[@]}" -DLEVEL=19 '-DMP_H="expected_mp_ogfile4224nm_fx3_v1.h"' -DAVCAM_PHYS=0x401000000UL readcheck.c -o "$H/libJit_fx3_J19.so"
# N16 / N17 (2026-11-29, F1263; modding/FX3_PORT.md): the output planes with the HD layout's last 0x3f6 slot as a spacer (dmm7slot_fx3_v2).
# D16's enlarged HD plane put that layout over its block and movie mode froze (repo issue 11); N16 replaces D16 in apply4224.
for L in 16 17; do
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_dmm7slot_fx3_v2.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_N$L.so"
done
# Noise reduction control levers (CamNrv 3DNR bypass, CAMNRS spatial NR bypass, LIM28 bypass).
for P in "V nrvoff" "Y nrsoff" "U lim28off" "Z nrslim28off"; do
  set -- $P
  for L in 16 17; do
    "${CC[@]}" -DLEVEL=$L "-DWORDS_H=\"expected_words_$2_fx3_v1.h\"" readcheck.c "$SEN" -o "$H/libJit_fx3_$1$L.so"
  done
done
fi
# Open-gate dead/hot-pixel fix (ddxbase_fx3_v1): read-only check (b15), cave (a16/a17), single atomic commit word (b16/b17).
if [ "$MODE" = "--only-ddxbase" ] || [ "$MODE" = "" ]; then
"${CC[@]}" -Wno-unused-function -Wno-unused-const-variable -Wno-unused-variable -DDUMP=0 \
  -I "$H/../helper" -I "$H" "$H/ddxbase_check.c" "$SEN" -o "$H/libJit_fx3_b15.so"
for L in 16 17; do
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_ddxbase_fx3_cave_v1.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_a$L.so"
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_ddxbase_fx3_commit_v1.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_b$L.so"
done
fi
# FX2-style AWB Priority tuning (awb_fx2_fx3_v1; offline-emulated only): read-only check (G15), apply (G16), putback (G17).
if [ "$MODE" = "--only-awb" ] || [ "$MODE" = "" ]; then
"${CC[@]}" -Wno-unused-function -Wno-unused-const-variable -Wno-unused-variable -DDUMP=0 \
  '-DCHECK_H="expected_awb_check_fx3_v1.h"' '-DCHECK_DESIGN="awb_fx2_fx3_v1"' \
  -I "$H/../helper" -I "$H" "$H/cp_words_check.c" "$SEN" -o "$H/libJit_fx3_G15.so"
for L in 16 17; do
  "${CC[@]}" -DLEVEL=$L '-DWORDS_H="expected_words_awb_fx2_fx3_v1.h"' readcheck.c "$SEN" -o "$H/libJit_fx3_G$L.so"
done
fi
# PAL 25p HEVC 4:2:2 10-bit (pal25_hevc_422_fx3_v1; offline-emulated only): read-only check (p36), COW apply (p37), putback (p38).
if [ "$MODE" = "--only-pal25-hevc422" ] || [ "$MODE" = "" ]; then
for L in 36 37 38; do
  "${CC[@]}" -DLEVEL=$L '-DMP_H="expected_mp_pal25_hevc_422_fx3_v1.h"' pal25_hevc_422.c -o "$H/libJit_fx3_p$L.so"
done
fi
# Video NR native menu + Custom Key + 2560p playback classifier (nrmenu_fx3_v1; offline-emulated only): n36/n37/n38.
if [ "$MODE" = "--only-nrmenu" ] || [ "$MODE" = "" ]; then
for L in 36 37 38; do
  "${CC[@]}" -DLEVEL=$L '-DPB_H="expected_pb_nrmenu_fx3_v1.h"' readcheck.c -o "$H/libJit_fx3_n$L.so"
done
fi
cd "$H"
hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
if [ "$MODE" = "--only-ddxbase" ]; then
  for N in b15 a16 a17 b16 b17; do echo "$(hash_file libJit_fx3_$N.so) $(wc -c < libJit_fx3_$N.so | tr -d ' ') step $N"; done
elif [ "$MODE" = "--only-awb" ]; then
  for N in G15 G16 G17; do echo "$(hash_file libJit_fx3_$N.so) $(wc -c < libJit_fx3_$N.so | tr -d ' ') step $N"; done
elif [ "$MODE" = "--only-pal25-hevc422" ]; then
  for N in p36 p37 p38; do echo "$(hash_file libJit_fx3_$N.so) $(wc -c < libJit_fx3_$N.so | tr -d ' ') step $N"; done
elif [ "$MODE" = "--only-nrmenu" ]; then
  for N in n36 n37 n38; do echo "$(hash_file libJit_fx3_$N.so) $(wc -c < libJit_fx3_$N.so | tr -d ' ') step $N"; done
else
  for L in 5 6 16 17 19 20; do echo "$(hash_file libJit_fx3_L$L.so) $(wc -c < libJit_fx3_L$L.so | tr -d ' ') level $L"; done
  for N in N19 N20 S16 S17 P29 P30 I19 I20 O5 H5 H6 D16 D17 K16 K17 K19 K20 J19 R19 R20 N16 N17 V16 V17 Y16 Y17 U16 U17 Z16 Z17 b15 a16 a17 b16 b17 G15 G16 G17 p36 p37 p38 n36 n37 n38; do echo "$(hash_file libJit_fx3_$N.so) $(wc -c < libJit_fx3_$N.so | tr -d ' ') step $N"; done
fi
