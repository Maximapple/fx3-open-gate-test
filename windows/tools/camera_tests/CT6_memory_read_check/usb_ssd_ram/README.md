# RAM-Only USB-C 3.0 SSD Slot-2 Redirection (`ILME-FX3 7.02` / `ILME-FX3A 2.02`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Clean, hardened, **100% RAM-only** port of USB-C 3.0 SuperSpeed Host + Slot-2 (`0x1010 -> /nondev/rm2`) redirection to `/dev/sda`, audited from `SonyHax/fx3-open-gate-research/usb-ssd-standalone/`.

## What Changed From Upstream in This Clean Port
- **Removed `/dev/mem` RW mapping** (no OSD framebuffer mapping or hardcoded `libObj.so` GRM pointer). Status logs go to `/tmp_wbshd/usb_ssd_ram.log`; re-running over USB fetches and clears the log.
- **Removed `/proc/udm/usb_beets` writes** (not ported from the upstream probe).
- **Added stock-only `ensure_stock_usb_kmods()`** checking `/proc/modules` and loading only the 7 allowlisted Sony `/usr/kmod/*.ko` modules (`xhci-hcd`, `xhci-plat-hcd`, `usb_current`, `usb_buspwr`, `scsi_mod`, `sd_mod`, `usb-storage`) with `lstat` regular-file and `<= 4 MB` checks.
- **Added strict old-value guards & atomic ordering:** validates exact unique `devinfo` match for Slot 2 (refuses Slot-1 collision), checks `old_fn == mcmn_drv_rm_open` (or already `mcmn_drv_scsi_open`), preflights all 5 instructions in `mcmn_drv_scsi_open` before writing any word, verifies all 5 read back before flipping `devinfo[i].open`.
- **Replaced substring `SIGKILL` daemon killer** with exclusive `flock(LOCK_EX | LOCK_NB)` on `/tmp_wbshd/usb_ssd_ram.lock`.
- **Opens `/dev/sda` with `O_RDONLY`** for SSD detection and VBR/MBR logging (this daemon performs zero writes to `/dev/sda`).
- **Hardened `ptrace` remote `ioctl` cleanup:** validates aligned `svc #0` in `libc`, checks stack scratch bounds, unconditionally restores saved 16 stack bytes + registers (`ERESTART* -> -EINTR`), and detaches on every exit path.
- **Dual-firmware support:** verified byte-identical `libInfraMediaCommon.so`, `libInfraMediaConfig.so`, `libInfraUsbCmn.so`, `usb_buspwr.ko`, `usb-storage.ko`, and `xhci-plat-hcd.ko` across `ILME-FX3 7.02` and `ILME-FX3A 2.02`.

## Limitations & Recovery
- **100% RAM-only:** zero flash writes (`/usr`, `/etc`, `/var`, `/setting`, `Backup.bin` untouched). Pulling the battery reverts everything to factory stock.
- **No suspend/hibernation re-arm:** power-switch suspend/resume may drop USB host mode; this standalone tool does not install a persistent daemon.

## Build & Offline Verification
```bash
python -m pip install ziglang pyelftools unicorn capstone pytest
python build_usb_ssd_ram.py
python run_usb_ssd_ram.py --selftest --firmware-shown 7.02
python run_usb_ssd_ram.py --selftest --firmware-shown 2.02
python -m pytest test_usb_ssd_ram.py -v
```
