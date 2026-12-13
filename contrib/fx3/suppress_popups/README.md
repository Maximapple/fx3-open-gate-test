# FX3 / FX3A (`ILME-FX3` 7.02 / `ILME-FX3A` 2.02) — Erlla Method 13 (`suppress_popups`)

**STATUS: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

100% volatile RAM-only `appFw.so` patches (zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes; a cold boot removes everything):

- **`hs10bit_fx3_v1`** (levels `HS36` check / `HS37` apply / `HS38` put back; 65 sites, 260 bytes, caution `0x3bd -> 0x407` `CAUTION_ID_NO_CAUTION_DISPLAY`):
  - 55 `.text` (`seg0`) sites (2 callers `0x01ccc8d0`/`0x01cdb934` + 8 caution getters `0x01e55f78..0x01e561ec` + 45 option-row constructor `mov w3/w5, #0x3bd` sites `0x02054d88..0x020554e0`) + 10 `.data.rel.ro` (`seg1`) option rows (`va 0x043e9b54..0x043fc5ac`).
  - **Takes effect immediately in RAM.**
- **`ntscpal_fx3_v1`** (levels `NP36` check / `NP37` apply / `NP38` put back; 2 sites, 8 bytes, cautions `0x300` "Running on NTSC." / `0x308` "Running on PAL."):
  - Patches `cbz w21` -> `b` at `0x02325170` and `0x02325640` in `rep_boot_controller::init` (both jump straight to `0x407` / skip path).
  - **Applies to warm standby/resume cycles only (not cold boot).**

Rebuild & compile (requires unpacked FX3 7.02 `appFw.so` SHA-256 `545c5053a74e04ffbf2bbaaf80f558092dd545ed2298b2395ca547dbba58290f`):

```bash
python contrib/fx3/suppress_popups/build_suppress_popups_fx3.py --appfw /path/to/appFw.so --compile
```
