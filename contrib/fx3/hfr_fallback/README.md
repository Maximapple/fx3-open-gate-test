# FX3 7.02 / FX3A 2.02: HFR 50p/60p/120p 16:9 Auto-Fallback (`hfr_fallback_fx3_v3`)

**Status:** OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE (ARM32 Thumb-2 + AArch64 Unicorn + compiled ELF execution).

Enables seamless open-gate 3:2 (`3840x2560`) recording at **23.98p / 24p / 25p / 29.97p** alongside `L5` (`ogsq_fx3_v2`), `L19` (`ogfile2560_hs_s_fx3_v3`), and `I19` (`ogfilesi2560_fx3_v2`), while automatically falling back to Sony's stock `3840x2160` 16:9 path at **50p / 59.94p / 100p / 119.88p** and **S&Q >30 fps** without purple banding, black-frame corruption, or crashes.

## Steps (`fx3_apply.py` / `fx3_run.py`)

| Step | Target | Description |
|---|---|---|
| `h15` | `cpapp-b.bin` (RO) | Read-only probe of `*(uint16_t*)0x127b520` (`Imager 0x127aff0 + 0x530`), debug/C-col ranges, code pages (`0x857000`, `0x859000`), and guards/sites (zero writes) |
| `h36` | `libmpr.so` (RO) | Read-only check of 17 guards and 33 `libmpr.so` sites (zero writes) |
| `h16` / `h17` | `cpapp-b.bin` | Apply / zero 65-word Thumb-2 cave at `0xacae10..0xacaf14` (disjoint from `fx3#32` `0xaca960`, `fx3#35` `0xacaa80`, `ddxbase` `0xacaf40`) |
| `k16` / `k17` | `cpapp-b.bin` | Atomic apply / restore of 4 single-word 4-byte-aligned branch commits (`0x41c20c` `CP-size3`, `0x1df484` `CP-lcdfill`, `0x407d74` `CP-25p30p-mode`, `0x9d0fe0` `CP-50p60p-mode`) |
| `h37` / `h38` | `libmpr.so` | `.rela.dyn` cave `0x6eb10` + `L2-lvl-avc` (`0x21fb0c`) + `MPR-sq-norm` (`0x11d578`) + `MPR-comb-1/2` (`0xd1524`, `0xd179c`) + `MPR-clip-info` (`0xd51c4`) + `MPR-l2-mp4` (`0x21ff9c`) + post-`SetVideoFrame` NRT XML hook (`0x25027c`) |

## Build & Verify Offline

```bash
python3 contrib/fx3/hfr_fallback/build_hfr_fallback.py /path/to/0700_part_image/dev
```
