# ntsc30_hevc_fx3a_v1 — Full-Frame H.265 (HEVC) 4K 29.97p (RAM-Only)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

RAM-only apply/putback step libraries for **ILME-FX3A (2.02)** that switch the XAVC S 4K `VideoParamComb` (VPC) selectors inside `appFw.so` `PT_LOAD[0]`:

- **4:2:0 path:** `VPC 0` (AVC 4:2:0 8-bit) → `VPC 5` (HEVC 4:2:0 10-bit)
- **4:2:2 path:** `VPC 2` (AVC 4:2:2 10-bit) → `VPC 7` (HEVC 4:2:2 10-bit)

Both `mpr_SetMovieRecParam` (record path) and `convert2MovieMainParams` (status / remaining-time path) are updated together, preserving `w23 = w26` at the join label with zero code caves (5 words (retargets cbz/b.eq in mpr_SetMovieRecParam so the shared jump-table mov w0,#2 is untouched)).

## Artifacts

- Apply: `windows/tools/camera_tests/CT6_memory_read_check/helper_fx3/libJit_fx3a_ntsc30hevc_apply.so`
- Putback: `windows/tools/camera_tests/CT6_memory_read_check/helper_fx3/libJit_fx3a_ntsc30hevc_putback.so`
- Design: `windows/tools/modding/designs/ntsc30_hevc_fx3a_v1.json`

## `libmpr.so` Rate-Check Note (`RateCheck::Normal_HEVC_Long_4K`)

`libmpr.so`'s `getMediaTransferRateCheckType_Normal_HEVC_Long_4K` (`0x10359c`) contains rows only for `fps_cls` `0` (50/60p), `3` (24p), and `4` (100/120p). NTSC 29.97p (`fps_code=4` / `6` → `fps_cls=1`) returns `rate_class=0` unless card-speed check is disabled or `norm_fps` maps `4,6 -> 3`.

## Safety

- Strictly **RAM-only** (COW `mprotect` on `appFw.so` code pages + `dc cvau`/`ic ivau`).
- Zero flash writes, zero `/setting` edits, zero mounts.
- Full SHA-256 guards on both functions + exact old-value guard on all 5 words + rollback on partial write failure.
- Cold boot (battery out 10 s) or running `libJit_fx3a_ntsc30hevc_putback.so` restores stock firmware.
