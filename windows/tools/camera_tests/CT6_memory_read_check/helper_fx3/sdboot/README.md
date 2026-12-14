# helper_fx3/sdboot: ILME-FX3 (firmware 7.02) start-up loader, build `fx3boot_v1`

> **STATUS: OFFLINE-EMULATED ONLY — NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE (REQUIRES §5.6 RAM-ONLY RUN + §5.7 EXPLICIT OWNER GO-AHEAD).**
>
> Do **not** install onto any camera's flash (`/etc/fx3boot`, `/etc/ld.so.preload`) until §5.6 (RAM-only run from `/tmp_wbshd/fx3boot` via `W1..W22`, plan `W50..W60`, `W30`) has run on a real FX3 7.02 and the owner gives explicit approval (§5.7) for that install.

## What is in this directory

| File | Role |
|---|---|
| `fx3boot_hook.c` / `fx3boot_hook.so` | Preload hook named in `/etc/ld.so.preload`. Freestanding AArch64 shared object (zero `DT_NEEDED`, zero imports). Reads `/sys/kernel/debug/suspend_stats`, atomically claims `/tmp_wbshd/fx3boot.g<n>` via `O_CREAT \| O_EXCL`, double-forks, closes inherited fds, verifies every payload file in `/etc/fx3boot` against its compiled-in SHA-256 manifest, and execs `fx3boot_helper`. |
| `fx3boot_helper.c` / `fx3boot_helper` | Freestanding static AArch64 ELF (no `PT_INTERP`, no `PT_DYNAMIC`, so `/etc/ld.so.preload` is never loaded into it). Enforces `AGENTS.md` Rules A, B, C, D, and E before any step runs; reads `FX3BOOT.TXT` directly from `/dev/mmcb1` or `/dev/mmcb` (`O_RDONLY`, no `mount`); runs pinned step libraries; monitors `im.elf` for 60 s after the last step before clearing Rule B's attempt counter. |
| `fx3boot_cp.c` / `fx3boot_cp.so` | Coprocessor IPC shim (`soname libsencore.so`) providing `_Z9dmm_allocjPj`, `_Z8dmm_freej`, and `sen_dma_transfer` via FX3 7.02 `libosal_uipc.so` queues (`0x0061003c`, `0x928a0770`) and `/dev/pcidma` ioctl `0x40185001`. |
| `fx3boot_mp_gen.c` | Generated from `helper/readcheck.c` with `MP_EDITS`: levels 18–20 (`X60`, `X62`–`X71`) operating on `im.elf` via `/proc/<pid>/maps` and `/proc/<pid>/mem`. |
| `fx3boot_read_out_gen.c` | Generated from `helper_fx3/fx3read.c` with `OUT_EDITS`: `X61` read-only check reading `im.elf` maps and memory. |
| `fx3boot_put.c` | Kit staging step (`W1`–`W22`): writes payload chunks to `/tmp_wbshd/fx3boot/<name>.part`, reads back, compares, and renames atomically. RAM only. |
| `fx3boot_ctl.c` | Kit control steps: `W30` (RAM-only run now), `W40` (flash install), `W41` (flash uninstall, unlinks `/etc/ld.so.preload` first), `W42` (read-only status), `W50`–`W57` / `W60` (RAM plan selection), `W58` / `W59` (create/remove `/etc/fx3boot/off`). |
| `fx3boot_sys.h`, `fx3boot_out.h` | Freestanding AArch64 Linux syscall wrappers, SHA-256 implementation, and kit result framing. |
| `fx3boot_manifest.h`, `fx3boot_hookfile.h`, `fx3boot_plans.h`, `fx3boot_pins.json` | Build-generated manifest, hook record, compiled-in plan allowlist, and SHA-256 pins. |
| `libJit_fx3_{L5,L16,S16,H5,N16,K16}.so` | Copied byte-for-byte from `helper_fx3/` and verified against `fx3_run.py` pinned SHA-256s. |
| `libJit_fx3_X60..X71.so`, `libJit_fx3_W1..W60.so` | Built outside-`im.elf` step libraries and loader management steps. |
| `build_fx3boot.py`, `update_runner.py`, `pins_for_runner.py` | Build script, `fx3_run.py` pin updater, and pin/manifest verifier. |
| `emu/prepare_emu.py`, `emu/emu_fx3boot.py`, `emu/emu_fx3cp_diff.py`, `emu/emu_fx3read_out.py` | Offline Unicorn AArch64 full-stack emulation harness covering `AGENTS.md` §5.1–§5.5. |
| `emu/RESULT_emu_fx3boot.txt` | Recorded output of `emu_fx3boot.py --save-result` (`OFFLINE-EMULATED ONLY`). |

## Plans

All boot-time plans come strictly from `FX3BOOT.TXT` (max 256 bytes, matched against the compiled-in allowlist in `fx3boot_plans.h`; unrecognized or oversized files behave as absent):

- `check`: `X61` (read-only)
- `og2560`: `L5 L16 X62 S16` (put-back: `X63`)
- `og2560si`: `L5 L16 X62 X70 S16` (put-back: `X71 X63`)
- `og2560nometa`: `L5 L16 X66 S16` (put-back: `X63`)
- `og4224`: `N16 H5 K16 X64 S16` (put-back: `X65`)
- `og4224nometa`: `N16 H5 K16 X67 S16` (put-back: `X65`)
- `og4224r300`: `N16 H5 K16 X68 S16` (put-back: `X69`)
- `realrows`: `H5 L16 X62 S16` (put-back: `X63`)
- `realrowssi`: `H5 L16 X62 X70 S16` (put-back: `X71 X63`)

## Offline Build and Verification

Point `FX3_DEV` at the unpacked FX3 7.02 firmware `0700_part_image/dev` tree:

```sh
FX3_DEV=/path/to/0700_part_image/dev python3 -B build_fx3boot.py
python3 -B pins_for_runner.py --check
FX3_DEV=/path/to/0700_part_image/dev python3 -B emu/prepare_emu.py
FX3_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_fx3boot.py --save-result
FX3_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_fx3cp_diff.py
FX3_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_fx3read_out.py
```

Again: **OFFLINE-EMULATED ONLY — NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE (REQUIRES §5.6 RAM-ONLY RUN + §5.7 EXPLICIT OWNER GO-AHEAD).**
