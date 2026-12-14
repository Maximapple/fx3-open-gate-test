# FX3 7.02 / FX3A 2.02 ARRI LogC4 + AWG4 and RED Log3G10 + RWG (RAM-only USB kit)

**Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Ported from `@zayday2255`'s camera-verified RAM-only steps in `ArcaneLantern/fx2-open-gate-test#34`:

| Look | Step IDs | Target in FX3 `7.02` coprocessor RAM | Design |
|---|---|---|---|
| ARRI LogC4 (gamma) | `LC16` / `LC17` | 7 S-Log3 records (`0xc6f2f4`, stride `0x238`, 903 words, `-DLINE_BATCH`, 63 DMA writes) | `logc4_fx3_v1` |
| ARRI Wide Gamut 4 (gamut) | `AW16` / `AW17` | Table A in backup block `0x02a4000d` (`0x11df54c`, 39 words / 13 WB matrices) | `awg4_fx3_v1` |
| RED Log3G10 v3 (gamma) | `LG16` / `LG17` | 7 S-Log3 records (`0xc6f2f4`, stride `0x238`, 903 words, `-DLINE_BATCH`, 63 DMA writes) | `log3g10_fx3_v1` |
| REDWideGamutRGB (gamut) | `RW16` / `RW17` | Table A in backup block `0x02a4000d` (`0x11df54c`, 39 words / 13 WB matrices) | `rwg_fx3_v1` |

## Usage

Set Picture Profile **Gamma = S-Log3** and **Color Mode = S-Gamut3.Cine**.

```bash
python fx3_apply.py arri-look       # LC16 + AW16
python fx3_apply.py arri-look-putback
python fx3_apply.py red-look        # LG16 + RW16
python fx3_apply.py red-look-putback
```

Individual gamma/gamut forms are also available: `logc4`, `awg4`, `log3g10`, `rwg` (and `-putback`).

### Notes
- **Mutual exclusion:** `LC16` and `LG16` refuse each other's bytes; `AW16` and `RW16` refuse each other's bytes. Always run `-putback` before switching looks.
- **Backup block `0x02a4000d`:** Table A lives inside coprocessor backup block `0x02a4000d`. Run putback (`AW17`/`RW17` or `*-putback`) before power-off if the camera flushes backup RAM.
- **Gamut matrices:** Derived per-WB from FX3's own stock `0110_backup` `S-Gamut3.Cine` Table A (`[-85, 138, 157, -19, 108, 290, ...]` in Q10 off-diagonal format) via `inv(M_target) @ M_sg3cine`.

## Rebuild / Offline Verification

```bash
python contrib/fx3/arri_red_curves/build_arri_red_curves_fx3.py --verify-only
pytest tests/test_arri_red_curves_fx3.py
```
