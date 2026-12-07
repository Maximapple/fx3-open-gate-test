"""Offline AArch64 + Thumb-2 Unicorn emulation and consistency tests for awb_fx2_fx3_v1 (G15/G16/G17)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_FX3 = CT6 / "helper_fx3"
DESIGN = ROOT / "windows/tools/modding/designs/awb_fx2_fx3_v1.json"
WORDS_H = CT6 / "helper/expected_words_awb_fx2_fx3_v1.h"
CHECK_H = CT6 / "helper/expected_awb_check_fx3_v1.h"

sys.path.insert(0, str(CT6))
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402

try:
    from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB
    from unicorn import arm64_const as A64
    from unicorn import arm_const as A32
    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False

CP_BASE = 0x108000
MAX_LIB_BYTES = 65520


def _find_cpapp() -> Path | None:
    cands = []
    if os.environ.get("FX3_CPAPP_B"):
        cands.append(Path(os.environ["FX3_CPAPP_B"]))
    cands.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8/cpapp-b.bin")
    cands.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin")
    for p in cands:
        if p.is_file():
            return p
    return None


def _elf_info(so_path: Path) -> tuple[list[str], list[tuple], list[tuple], list[int]]:
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    return [cstr(va2off(tags[5]) + n) for n in needed], ph, list(tags.items()), []


def _run_cp_elf(so_path: Path, ram: bytearray, fail_write_nth: int | None = None) -> tuple[str, list[tuple[int, int, int, int]]]:
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    assert [cstr(va2off(tags[5]) + n) for n in needed] == ["libsencore.so"]
    name = lambda i: cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            val = SOB + add if info & 0xFFFFFFFF == 1027 else stubs[name(info >> 32)]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]

    st = {"out": bytearray(), "dma": [], "writes": 0, "alloc": 0}
    X = lambda n: getattr(A64, f"UC_ARM64_REG_X{n}")

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X(0)) == 0x42
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            st["dma"].append((d, src, dst, n))
            if d == 0:
                assert dst == PHYS and n in (64, 4096) and src % 64 == 0
                lo = max(src, CP_BASE)
                hi = min(src + n, CP_BASE + len(ram))
                chunk = bytearray(n)
                if hi > lo:
                    chunk[lo - src:hi - src] = ram[lo - CP_BASE:hi - CP_BASE]
                uc.mem_write(BUF, bytes(chunk))
                uc.reg_write(X(0), 0)
            elif d == 1:
                assert src == PHYS and n == 64 and dst % 64 == 0
                st["writes"] += 1
                if fail_write_nth is not None and st["writes"] == fail_write_nth:
                    uc.reg_write(X(0), 1)
                else:
                    ram[dst - CP_BASE:dst - CP_BASE + n] = bytes(mu.mem_read(BUF, n))
                    uc.reg_write(X(0), 0)
            else:
                raise AssertionError(f"bad dma dir {d}")

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            r = 4 if path == "/dev/mem" else 3 if path.endswith("readcheck_result.txt") else -2
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr in (57, 61, 63, 175, 215):
            r = 0
        elif nr in (48, 83):
            r = -2
        elif nr == 222:
            assert a0 == 0 and a1 <= 0x2000 and a4 == 4 and a5 == PHYS
            r = BUF
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, STUB, STUB + 48)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0x80000)
        mu.reg_write(A64.UC_ARM64_REG_LR, STOP)
        mu.emu_start(fn, STOP, count=20_000_000)
    assert st["alloc"] == 0, "DMM buffer leak"
    return st["out"].decode("utf8", "replace"), st["dma"]


def _thumb_run_awb_consumer(ram: bytearray, mode: int, amb_bias: int = 13, wh_bias: int = 13) -> tuple[int, int]:
    """Run FX3 Thumb-2 AWB priority consumer 0x23a778..0x23a7d4 on cpapp-b RAM image."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    img_base, img_size = 0x100000, 0x300000
    r6_base, stack_base, stop = 0x2000000, 0x3000000, 0x23A7D4
    mu.mem_map(img_base, img_size)
    mu.mem_write(CP_BASE, bytes(ram[0:0x200000]))
    mu.mem_map(r6_base, 0x2000)
    mu.mem_map(stack_base, 0x4000)

    # Stock object fields read around 0x23a76c..0x23a7d4
    mu.mem_write(r6_base + 0x930, bytes([wh_bias & 0xFF, amb_bias & 0xFF, 0x00, 0x00]))
    r9_base = r6_base + 0x1000
    fp_ptr = r6_base + 0x1100
    mu.mem_write(r9_base + 4, struct.pack("<I", fp_ptr))
    mu.mem_write(fp_ptr + 3, b"\x01")
    mu.mem_write(stack_base + 0x100 + 0x1C, struct.pack("<I", 0x1234))

    mu.reg_write(A32.UC_ARM_REG_SP, stack_base + 0x100)
    mu.reg_write(A32.UC_ARM_REG_R6, r6_base)
    mu.reg_write(A32.UC_ARM_REG_R9, r9_base)
    mu.reg_write(A32.UC_ARM_REG_R11, mode)  # 0=Standard, 1=Ambience, 2=White
    mu.reg_write(A32.UC_ARM_REG_R0, 0)
    mu.reg_write(A32.UC_ARM_REG_R5, 0)
    mu.reg_write(A32.UC_ARM_REG_R8, 0)
    mu.reg_write(A32.UC_ARM_REG_R12, 0)
    mu.reg_write(A32.UC_ARM_REG_R2, 0)

    mu.emu_start(0x23A76C | 1, stop, count=200)
    r0_shifted = struct.unpack("<i", mu.mem_read(stack_base + 0x100, 4))[0]
    r3 = struct.unpack("<i", struct.pack("<I", mu.reg_read(A32.UC_ARM_REG_R3)))[0]
    return r0_shifted >> 1, r3


class AwbFx2Fx3Tests(unittest.TestCase):
    def test_pins_levels_and_design_consistency(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        words_text = WORDS_H.read_text(encoding="utf8")
        check_text = CHECK_H.read_text(encoding="utf8")
        self.assertEqual(design["design"], "awb_fx2_fx3_v1")
        self.assertIn('#define WORDS_DESIGN "awb_fx2_fx3_v1"', words_text)
        self.assertIn("#if LEVEL == 17", words_text)
        for s in design["sites"]:
            self.assertIn(s["ram_address"], words_text)
            self.assertIn(s["ram_address"], check_text)
        for step in ("G15", "G16", "G17"):
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            p = HELPER_FX3 / name
            blob = p.read_bytes()
            self.assertLessEqual(len(blob), MAX_LIB_BYTES)
            self.assertEqual(hashlib.sha256(blob).hexdigest(), sha, step)
            needed, *_ = _elf_info(p)
            self.assertEqual(needed, ["libsencore.so"])
            for marker in (b"/Users/", b"paradev", b"camera_private", b"D08D601F53D9"):
                self.assertNotIn(marker, blob)
        self.assertEqual(len(set(fx3_run.LEVELS.values())), len(fx3_run.LEVELS))
        self.assertEqual(fx3_run.LEVELS["G15"], 8015)

    def test_cli_wiring_launchers_and_kit_options(self):
        self.assertEqual(fx3_apply.STEPS["awb-check"], ("G15",))
        self.assertEqual(fx3_apply.STEPS["awb"], ("G15", "G16"))
        self.assertEqual(fx3_apply.STEPS["awb-putback"], ("G17",))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["awb"], True), ("G15", "G16"))

        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        self.assertIn("--awb", ui["extra"])
        for act in (("awb-check",), ("awb",), ("awb-putback",)):
            self.assertIn(act, [tuple(a["args"]) for a in ui["actions"]])
        for rel in ("linux/awb_fx2_apply.sh", "linux/awb_fx2_putback.sh",
                    "macos/awb_fx2_apply.command", "macos/awb_fx2_putback.command",
                    "windows/awb_fx2_apply.cmd", "windows/awb_fx2_putback.cmd"):
            self.assertTrue((ROOT / rel).is_file(), rel)

        for cmd in (["awb", "--selftest"], ["awb-putback", "--selftest"],
                    ["awb-check", "--dry-run"], ["apply", "--awb", "--dry-run"]):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), *cmd],
                               capture_output=True, text=True, check=True)
            self.assertEqual(r.returncode, 0, cmd)

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_elf_lifecycle_refusals_and_rollback(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        cpapp = _find_cpapp()
        if cpapp is not None:
            ram0 = bytearray(cpapp.read_bytes())
        else:
            ram0 = bytearray(0x200000)
            for g in design["guards"]:
                fo = int(g["file_off"], 16)
                ram0[fo:fo + g["len"]] = bytes.fromhex(g["bytes"])
            for s in design["sites"]:
                fo = int(s["file_off"], 16)
                ram0[fo:fo + 4] = bytes.fromhex(s["old"])

        g15, g16, g17 = (HELPER_FX3 / fx3_run.PINS[k][0] for k in ("G15", "G16", "G17"))
        ram = bytearray(ram0)

        out, dma = _run_cp_elf(g15, ram)
        self.assertIn("== level 15 verdict: READY:", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        out, _ = _run_cp_elf(g16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        for s in design["sites"]:
            fo = int(s["file_off"], 16)
            self.assertEqual(ram[fo:fo + 4], bytes.fromhex(s["new"]))

        out, dma = _run_cp_elf(g16, ram)
        self.assertIn("NOTHING TO DO:", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        out, dma = _run_cp_elf(g15, ram)
        self.assertIn("== level 15 verdict: APPLIED:", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        # Verify order constraint on G17: writes 0x23a788, 0x23a77c, 0x23a780
        ram_pb = bytearray(ram)
        out, dma = _run_cp_elf(g17, ram_pb)
        self.assertIn("DONE: every site holds the target bytes (put back)", out)
        write_lines = [dst for d, _, dst, _ in dma if d == 1]
        self.assertEqual(write_lines, [0x23A780, 0x23A740, 0x23A780])
        self.assertEqual(ram_pb, ram0)

        # Guard mismatch refuses with 0 writes
        bad_guard = bytearray(ram0)
        g0 = int(design["guards"][0]["file_off"], 16)
        bad_guard[g0] ^= 0xFF
        out, dma = _run_cp_elf(g16, bad_guard)
        self.assertIn("nothing is written", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        # Foreign word refuses with 0 writes
        bad_site = bytearray(ram0)
        s0 = int(design["sites"][0]["file_off"], 16)
        bad_site[s0] ^= 0xFF
        out, dma = _run_cp_elf(g16, bad_site)
        self.assertIn("nothing is written", out)
        self.assertTrue(all(d == 0 for d, _, _, _ in dma))

        # Rollback on second write failure restores exact stock RAM
        rb = bytearray(ram0)
        out, _ = _run_cp_elf(g16, rb, fail_write_nth=2)
        self.assertIn("NOT DONE:", out)
        self.assertEqual(rb, ram0)

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_thumb2_awb_consumer_behavior_and_intermediate_order(self):
        cpapp = _find_cpapp()
        if cpapp is None:
            self.skipTest("FX3 cpapp-b.bin not present on host")
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        ram0 = bytearray(cpapp.read_bytes())

        # Stock: Standard=0, Ambience=+13, White=+13
        self.assertEqual(_thumb_run_awb_consumer(ram0, 0), (0, 0))
        self.assertEqual(_thumb_run_awb_consumer(ram0, 1), (13, 13))
        self.assertEqual(_thumb_run_awb_consumer(ram0, 2), (13, 13))

        # Intermediate after word 0 only (0x23a780): Standard/Ambience unaffected; White executes safe ldrb.w r0,[r6,#0x161]
        mid = bytearray(ram0)
        s0 = design["sites"][0]
        mid[int(s0["file_off"], 16):int(s0["file_off"], 16) + 4] = bytes.fromhex(s0["new"])
        self.assertEqual(_thumb_run_awb_consumer(mid, 0), (0, 0))
        self.assertEqual(_thumb_run_awb_consumer(mid, 1), (13, 13))
        _thumb_run_awb_consumer(mid, 2)

        # Applied via real G16 ELF: Standard=0, Ambience=-1, White=+97
        ram = bytearray(ram0)
        _run_cp_elf(HELPER_FX3 / fx3_run.PINS["G16"][0], ram)
        self.assertEqual(_thumb_run_awb_consumer(ram, 0), (0, 0))
        self.assertEqual(_thumb_run_awb_consumer(ram, 1), (-1, -1))
        self.assertEqual(_thumb_run_awb_consumer(ram, 2), (97, 97))

        # Intermediate during putback (0x23a788 + 0x23a77c restored, 0x23a780 still new): safe ldrb.w r0,[r6,#0x161]
        pb_mid = bytearray(ram)
        for s in (design["sites"][2], design["sites"][1]):
            pb_mid[int(s["file_off"], 16):int(s["file_off"], 16) + 4] = bytes.fromhex(s["old"])
        self.assertEqual(_thumb_run_awb_consumer(pb_mid, 1), (13, 13))
        _thumb_run_awb_consumer(pb_mid, 2)

        # Put back via real G17 ELF -> stock outputs restored identically
        _run_cp_elf(HELPER_FX3 / fx3_run.PINS["G17"][0], ram)
        self.assertEqual(_thumb_run_awb_consumer(ram, 0), (0, 0))
        self.assertEqual(_thumb_run_awb_consumer(ram, 1), (13, 13))
        self.assertEqual(_thumb_run_awb_consumer(ram, 2), (13, 13))


if __name__ == "__main__":
    unittest.main()
