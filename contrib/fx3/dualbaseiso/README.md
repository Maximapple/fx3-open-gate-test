# FX3 7.02 One-Button Dual Base ISO Toggle (`dualbaseiso_fx3_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware. FX3 `7.02` only.**

Volatile RAM-only patch for Sony ILME-FX3 firmware `7.02` (`appFw.so`, SHA-256 `545c5053a74e04ffbf2bbaaf80f558092dd545ed2298b2395ca547dbba58290f`). No flash, NAND, `Backup.bin`, or bootloader files are modified; a 10-second battery pull (cold boot) or `dualbaseiso-putback` (`q38`) restores stock behavior.

## Behavior

- **Active mode**: Movie mode (`*appfw_system_mode() == 3`) when Cine EI is **not** active (`!(*log_on == 1 && *log_mv_on == 1 && *log_mode in (2, 3))`). Note: Log Shooting OFF with stale Cine EI mode still allows toggling.
- **Triggers**:
  - Physical **Trash / Delete (C4)** button (`0x00090000` ON / `0x00090001` OFF / `0x00090002` REPEAT), or
  - Any Custom Key remapped to **Switch Base ISO** (`EVENT_FUNC_CUSTOM_BASE_ISO_SELECT_ON` `0x00200052` / `_OFF` `0x00200053`).
- **Toggle rule**: Reads current Movie/shared ISO property (`get_is_separate_movie_iso() ? *get_movie_iso_prop() : *get_iso_prop()`). If at Low Base ISO (`800`, enum `0x0E`), switches to High Base ISO (`12800`, enum `0x1A`); otherwise switches to `800` (`0x0E`). Swallows the trigger event (`KEY_NONE = 0x00000005`).
- **Pass-through**: Stills (`mode == 2`), Playback (`mode == 4`), and active Cine EI (`log_on == 1 && log_mv_on == 1 && log_mode in (2, 3)`) pass straight through to stock handlers untouched.
- **Zero-NVRAM guarantee**:
  - Skips `write_backup_shadow` (`0x027AD010` at `0x027E21B0` and `0x027E21F0`) while inside toggle (`state.in_toggle == 1`).
  - Hooks `Backup_write` thread & wrapper sites (`0x02EBF5E0` / `0x02EBF62C`, disjoint from `Backup_write@PLT` at `0x01592F80`) to return `0` without calling `Backup_write` for `BKID_ISO` (`0x02CF032D`) and `BKID_MOVIE_ISO` (`0x02CF138C`) once toggled (`state.active == 1`).
- **RX cave / RW state**:
  - RX cave `0x01588000..0x01588800` (dead `.rela.dyn` `R_AARCH64_RELATIVE` `0x101` 0-addend records).
  - RW state `0x09DC5800..0x09DC5840` (inside `PT_LOAD[1]` zero-BSS page `< 0x09DC6000`).
  - Pinned steps `q36` (check), `q37` (apply), `q38` (putback).

## Launchers / CLI

- `python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py dualbaseiso` (`--selftest` / `--dry-run`)
- `python windows/tools/camera_tests/CT6_memory_read_check/fx3_apply.py dualbaseiso-putback`
- `macos/dualbaseiso_apply.command` / `macos/dualbaseiso_putback.command`
- `linux/dualbaseiso_apply.sh` / `linux/dualbaseiso_putback.sh`
- `windows/dualbaseiso_apply.cmd` / `windows/dualbaseiso_putback.cmd`
