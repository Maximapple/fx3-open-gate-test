# FX3 / FX3A Clean 3:2 HDMI & OSD (`hdmi32_fx3_v1` + `hdmi32_pro_fx3_v1`)

> **Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Volatile coprocessor RAM patches (`cpapp-b.bin` RAM only; zero flash/NVRAM writes, compatible with both **FX3 7.02** and **FX3A 2.02** — zero writes to FX3A timestamp page `0x4a8000` and zero overlap with existing `S16` `lcd32dsq_fx3_v1`). A 10-second battery pull returns the camera to stock.

## Stock vs. Ported on FX3 7.02 / FX3A 2.02

- **Already stock / handled by `S16`**: FX3/FX3A already includes 4 De-Squeeze Display menu ratios (`1=1.3x, 2=1.5x, 3=1.65x, 4=2.0x`), and `lcd32dsq_fx3_v1` (`S16`) sets LCD 3:2 `picture_ratio`, LCD `desqueeze_ratio`, and disables `2.0x` 4:3 centre crop when applied.
- **Missing & added by `hdmi32_fx3_v1` (`m43..m45`)**:
  - `picture_ratio` (`0x1df794`) HDMI pillarbox path (`fit == 2`, `0x1df7f8..0x1df810`, zero overlap with `S16`'s `0x1df7b8..0x1df7bc`): scales 16:9 HDMI to 3:2 (`1620x1080` in `1920x1080`, `3240x2160` in `3840x2160`).
  - `hdmi_desqueeze_ratio` (`0x1dfb18`, stock in `fx3`): updates all four stock ratios for 3:2 HDMI active area (`1.3x = 20/39`, `1.5x = 4/9`, `1.65x = 40/99`, `2.0x = 1/3`).
  - `2.0x` 4:3 centre crop disable at unguarded `0x5faf18` (`cmp r0, #1; b #0x5faff0`), keeping standalone `hdmi32` uncropped without colliding with `S16` guards/sites.
- **Missing & added by `hdmi32_pro_fx3_v1` (`m46..m48`)**:
  - Dead-zero `.text` tail cave at `0xaca960..0xacaa58` (allocated window `0xaca960..0xacaa90`, pre-guard `0xaca950`, strictly `< 0xacb000` where `cpapp-b.bin` startup MMU `0x108398..0x108780` / table `0x12812c` switches from `XN=0` `.text` to `XN=1` `.rodata`, and disjoint from `desqueeze-osd` / `hfr-fallback` `0xacae10..0xacaf20` / `ddxbase` `0xacaf40..`): `pillarbox_rect_3x2`, `should_apply_3x2`, `is_open_gate_drive_mode` via `DRV_GLOBAL 0x127b520` for `0x8c0`/`0x28c0`/`0x820`/`0x2820`.
  - Note: FX3 `0x1df994` does not have ZV-E1/A7S III's Cinema OSD `0x16e06895` squeeze block, so Hook 1 (`0x1df994`) preserves 3:2 HDMI OSD rect when `sl == 4`, `[sp+0x30] == 0`, and `is_desqueeze_enabled(sb) != 1` (routing de-squeezed output to stock `0x1df9aa`). Hook 2a (`0x5f935c`) saves `panel_aspect` (`0x5f8ca8`) into unused stack slot `[sp+0x38]` and Hook 2b (`0x5f9478`) preserves 3:2 chunk `0x17` OSD rect only on HDMI (`panel_aspect == 2`) when de-squeeze is off.

## Usage

```bash
python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py hdmi32 --dry-run
python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py hdmi32-pro --selftest
python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py apply --hdmi32 --hdmi32-pro --selftest
```
