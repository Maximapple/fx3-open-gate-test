# FX3 / FX3A De-Squeeze AF Fix & 1.7x/1.8x Anamorphic Ratios

> **Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Ports ZV-E1 PR #54 (`desqueeze_af` + `1.7x/1.8x` anamorphic ratios) to **FX3 7.02 / FX3A 2.02** using disjoint steps `d43..d48` (`LEVELS["d"] = 3300`).

## Stock vs. Ported on FX3 7.02 / FX3A 2.02

- **Already stock**: FX3/FX3A includes native `De-Squeeze Display` menu options (`1=1.3x, 2=1.5x, 3=1.65x, 4=2.0x`), unlike ZV-E1 which lacks the menu item (`dsqmenu`).
- **Missing & added by `desqueeze_af_fx3_v1` (`d43..d45`)**:
  - `.text` tail cave (`0xacaa80..`, `< 0xacb000`) hooked at `cpActAfWindow` (`0x128510`) & `cpActTrackingFrame` (`0x129490`): recomputes `480.0 / src_h` Y-coordinates, allows HDMI `r0 == 2` overlay rects (`[-5..645] x [-5..485]`, min `160x160`), and supports 3:2 / Cinema OSD fallback rects.
- **Missing & added by `anamorphic_17_18x_fx3_v1` (`d46..d48`)**:
  - `.text` tail cave (`0xacac20..`, `< 0xacb000`) expanding `SetDeSqueeze` (`0x5f5454`: `cmp r1, #5 -> #7`), `desqueeze_ratio` (`0x1df6a4`, disjoint from `lcd32dsq_fx3_v1` `S16`), and `hdmi_desqueeze_ratio` (`0x1dfb2c`, disjoint from `hdmi32_fx3_v1` `m44`) to support **`5 = 1.7x`** and **`6 = 1.8x`** alongside stock `1..4` (`1.3x, 1.5x, 1.65x, 2.0x`).
- **FX3A 2.02 & safety**: 100% volatile `cpapp-b.bin` RAM only, zero NVRAM/flash writes, zero touch of FX3A timestamp page `0x4a8000`.

## Usage

```bash
python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py desqueeze-af --selftest
python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py anamorphic-17-18x --selftest
python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py apply --desqueeze-af --anamorphic-17-18x --dry-run
```
