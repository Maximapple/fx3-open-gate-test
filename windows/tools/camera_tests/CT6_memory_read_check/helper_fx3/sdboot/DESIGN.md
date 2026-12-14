# FX3 (7.02) Start-up Loader Design (`fx3boot_v1`)

> **STATUS: OFFLINE-EMULATED ONLY — NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE (REQUIRES §5.6 RAM-ONLY RUN + §5.7 EXPLICIT OWNER GO-AHEAD).**

This design implements the ILME-FX3 firmware 7.02 start-up loader (`helper_fx3/sdboot`) ported from the FX2 1.01 and ZV-E1 2.02 loader architecture and constrained strictly by `AGENTS.md` §§1–6.

## 1. Architecture and Allowed Operations (`AGENTS.md` §1 & §2)

1. **`fx3boot_hook.so`** (`/etc/fx3boot/fx3boot_hook.so`, loaded via `/etc/ld.so.preload`):
   - Freestanding AArch64 shared object with zero `DT_NEEDED` and zero undefined symbols.
   - Reads `/sys/kernel/debug/suspend_stats` (`0` on cold boot or unreadable, `>= 1` on suspend-resume).
   - Atomically claims `/tmp_wbshd/fx3boot.g<n>` via `openat(..., O_WRONLY | O_CREAT | O_EXCL, 0600)`. All non-winning programs return at once.
   - The winning process double-forks, closes descriptors `0..1023`, opens `/dev/null` on `0/1/2`, calls `setsid()`, verifies every file in `/etc/fx3boot` against the compiled-in SHA-256 manifest (`fx3boot_manifest.h`), and execs `/etc/fx3boot/fx3boot_helper`.
   - Does **not** interpret `off`, counters, or the SD card (Rule E).

2. **`fx3boot_helper`** (`/etc/fx3boot/fx3boot_helper`):
   - Freestanding **static** AArch64 ELF (`-static`, no `PT_INTERP`, no `PT_DYNAMIC`), so `/etc/ld.so.preload` is never loaded into it.
   - Guarded by atomic `O_CREAT | O_EXCL` on `/tmp_wbshd/fx3boot.lock.<n>`. A second helper in the same boot triggers Rule C/D self-removal immediately before any step.
   - All permanent writes are strictly limited to:
     - Creating and deleting empty (0-byte) counter files `/etc/fx3boot/nosd`, `/etc/fx3boot/try1`, `/etc/fx3boot/try2`.
     - Self-removal: `unlink("/etc/ld.so.preload")` **first** (with `fsync` of `/etc`), then deleting `/etc/fx3boot/*` and `rmdir("/etc/fx3boot")`.
   - All runtime logs, lock files, staged files, and step results go to `/tmp_wbshd/` (RAM disk).
   - Memory writes occur exclusively through pinned step libraries (`libJit_fx3_*.so`) via `LD_PRELOAD` on `/bin/busybox true`, with `fx3boot_cp.so` (`soname libsencore.so`) providing coprocessor transfers for steps that require `libsencore.so`.

## 2. Self-Removal and Counter Rules (`AGENTS.md` §3)

- **Counters are 0-byte empty files** (`/etc/fx3boot/nosd`, `/etc/fx3boot/try1`, `/etc/fx3boot/try2`) created with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` and verified with `lstat` (`S_IFREG`, `st_size == 0`) + 0-byte `read`.
- **Rule C (every doubt ends in removal):** before any SD wait or step runs, `ctr_check()` inspects `nosd`, `try1`, and `try2`. Any non-empty file, symlink, directory, unreadable/unwritable counter, or `try2` without `try1` triggers immediate `self_remove()`.
- **Rule B (two crashes in a row):** checked before Rule A / SD access. Notes `try1` / `try2` before step 1; clears ONLY after `im.elf` stays alive with the same single PID for 60 s (`12 * 5 s`) after the last step. Finding both `try1` and `try2` triggers immediate `self_remove()` with zero steps.
- **Rule A (two cold boots in a row with no SD card):** first no-card cold boot creates empty `/etc/fx3boot/nosd` and runs stock; second consecutive no-card cold boot removes the loader. Any cold boot with card present (with or without `FX3BOOT.TXT`) clears `nosd` and runs stock.

## 3. SD Card as Data Only (`AGENTS.md` §4)

- `fx3boot_helper` never calls `mount`. It opens `/dev/mmcb1` or `/dev/mmcb` with `O_RDONLY | O_NOFOLLOW` and parses FAT16, FAT32, or exFAT root directory entries for `FX3BOOT.TXT`.
- File size is capped at 256 bytes (`SD_FILE_CAP`), trimmed of ASCII whitespace, and matched strictly against the compiled-in `fx3boot_plans[]` allowlist (`fx3boot_plans.h`).
- Unrecognized, empty, missing, or oversized `FX3BOOT.TXT` behaves identically to an absent settings file: no plan is applied and the loader stays installed.

## 4. Offline Verification Gates (`AGENTS.md` §5.1–§5.5)

All offline gates run inside `emu/emu_fx3boot.py`, `emu/emu_fx3cp_diff.py`, and `emu/emu_fx3read_out.py` using Unicorn AArch64 and the real FX3 7.02 `/lib/ld-2.25.so`, `libc-2.25.so`, `/bin/busybox`, `startBTCore.sh`, `libosal_uipc.so`, `av-cam.bin`, and `libmpr.so`:

- **§5.1**: Exact SHA-256 verification of all 21 payload files and 37 kit steps (`W1`–`W22`, `W30`, `W40`–`W42`, `W50`–`W60`, `X60`–`X71`), staging, `W40` refusals/install, `W42`, `W58`/`W59`, `W41`, tampered payload rejection, truncated-hook hazard, warm-boot plans (`og2560`, `og2560si`, `og2560nometa`, `og4224`, `og4224r300`, `realrows`, `realrowssi`, `check`), `LD_DEBUG=files` shadowing, multi-lib put-back on `fail_cache`, firmware/multi-`im.elf` refusals, and `W30` RAM-only execution.
- **§5.2**: Storm test (`startBTCore.sh` + `/usr/bin/btproperty.elf` + shell pipelines + external binaries under `/etc/ld.so.preload` -> strictly 1 `fx3boot_helper` exec, baseline output preserved).
- **§5.3**: Broken-claim test (`BROKEN_CLAIM` hook -> Rule C/D detects second helper, unlinks `/etc/ld.so.preload` first, deletes `/etc/fx3boot/`, 0 coprocessor writes).
- **§5.4**: Power-on sequences for Rules A, B, and C, card without file, unrecognized/oversized `FX3BOOT.TXT`, warm card-out put-back, PID-change/crash x2 self-removal, and damaged/unreadable/unwritable counters.
- **§5.5**: Full syscall trace audit of all traced operations verifying zero operations outside `AGENTS.md` §1.

**Next required gates before any flash install:** §5.6 (RAM-only run on real FX3 7.02 via `W1`–`W22`, plan `W50`–`W57`/`W60`, `W30`) and §5.7 (explicit owner approval).
