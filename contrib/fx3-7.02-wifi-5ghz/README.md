# ILME-FX3 7.02 — Worldwide 5GHz Wi-Fi Unlock (QCA6174A)

Optional standalone **RAM-only** freestanding AArch64 helpers (`libJit_fx3_wifi5ghz_apply.so` / `libJit_fx3_wifi5ghz_putback.so`).

- `libWlanResource.so + 0xa580`: `18e7ff97a0feff37` -> `63008052a30f0139` (overrides `Backup_read(0x00A5000B/0x00A5000C)` region code to `03`: `ccodeno.txt` (`3,BA`) / `db.txt` (`country BA: DFS-ETSI`)).
- `libNetService.so + 0x7c00c`: `fd7bbda960018052` -> `20008052c0035fd6` (`isValidWifi5GHz()` -> `1`).
- Atomic check-before-write across both libraries, full ARM64 I-cache maintenance (`dc cvau; dsb ish; ic ivau; dsb ish; isb`), zero flash writes, zero `/dev/mem`, zero `libc`.
- Toggle `Network -> Wi-Fi -> Wi-Fi Connect` OFF -> ON once after applying.
- Users remain responsible for complying with local 5 GHz radio / DFS regulations.

**Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

GPL-3.0-only. Generalized from [`Mehanna98/Project-Wildcard-a6700`](https://github.com/Mehanna98/Project-Wildcard-a6700) (ILCE-6700 2.00 BCM4339 research).
