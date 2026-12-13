# SPDX-License-Identifier: GPL-3.0-only
"""Offline Unicorn and lifecycle tests for suppress_popups on Sony FX3 7.02 / FX3A 2.02.

Covers Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  - hs10bit_fx3_v1 (65 sites: 55 seg0 [2 callers + 8 getters + 45 ctors] + 10 .data.rel.ro, 0x3bd -> 0x407): immediate in RAM
  - ntscpal_fx3_v1 (2 sites, 0x300 / 0x308): warm standby/resume cycles only

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import fx3_run as F  # noqa: E402

CONTRIB = ROOT / "contrib/fx3/suppress_popups"
DESIGNS = ROOT / "windows/tools/modding/designs"
S3 = CT6 / "helper_fx3"
LIB_MAX = 65520
SEG1_VA_START = 0x03D20000
SEG1_DELTA = 0x10000

NTSC1_SNIP = (0x02325158, bytes.fromhex(
    "e00313aa53f31d94572a1894150040b9e00313aa52f21d94f5300034a0af40b9"
    "e00400341f040071e0040054347000f0166300f094ce0491d6b23b91e10314aa"
    "e00316aae2208052337000f0b5a300b073820791242b3194b5861891e10313aa"
    "e00315aa202b3194e10314aae00316aae22080521f1b3194e10313aae00315aa"
    "1c1b3194e2208052006300f0e10314aa00f03b9175b5c997006300f0e10313aa"
    "00343c9171b5c99700d490522000a0722eb7c99769682e943500001402608052"
    "4effff17026180524cffff17"
))
NTSC2_SNIP = (0x02325628, bytes.fromhex(
    "e00313aa1ff21d9423291894150040b9e00313aa1ef11d9435040034a0af40b9"
    "600300341f04007160030054347000f0166300f094ce0491d6b23b91e10314aa"
    "e00316aac23e8052337000f0b5a300b073820791f0293194b5861891e10313aa"
    "e00315aaec293194e10314aae00316aac23e8052eb193194e10313aae00315aa"
    "e8193194c23e8052ccfeff170260805271ffff17026180526fffff17df060071"
    "21060054e280805236ffff17"
))
HS_C1_SNIP = (0x01CCC8CC, bytes.fromhex("ffd20271e1020054a0778052e30313aaa2130191a1030191a04300b9e0808052a0830829e00315aa47ffff970d000014"))
HS_C2_SNIP = (0x01CDB930, bytes.fromhex("dfd2027181040054a07780529642409195424091b8030191a04300b9e0808052b5223d91e20318aaa0830829c0aa47f9"))
HS_GET1_SNIP = (0x01E55F70, bytes.fromhex("9f120071a14e8052a07780520000811af35341a9fd7bc3a8c0035fd6"))
HS_GET3_SNIP = (0x01E56074, bytes.fromhex("e080805241000054a0778052f35341a9fd7bc3a8c0035fd6edffff17"))
HS_CTOR1_SNIP = (0x02054DA0, bytes.fromhex("e20316aae00312aae10317aaa37780520bd0f497af3740f9e50315aa"))


def _build_appfw_pages(design: dict, patched: bool = False) -> dict[int, bytearray]:
    pages: dict[int, bytearray] = {}

    def put_bytes(off: int, data: bytes) -> None:
        for i, b in enumerate(data):
            p = (off + i) & ~0xFFF
            if p not in pages:
                pages[p] = bytearray(b"\x00" * 0x1000)
            pages[p][(off + i) & 0xFFF] = b

    for g in design["guards"]:
        put_bytes(int(g["file_off"], 16), bytes.fromhex(g["expected"]))
    for p in design["patches"]:
        put_bytes(int(p["file_off"], 16), bytes.fromhex(p["new" if patched else "old"]))
    return pages


def _read_appfw(pages: dict[int, bytearray], off: int, n: int) -> bytes:
    return bytes(pages[(off + i) & ~0xFFF][(off + i) & 0xFFF] for i in range(n))


def _va_to_foff(va: int) -> int:
    return va if va < SEG1_VA_START else va - SEG1_DELTA


def _emulate_pb_elf(so_path: Path, pages: dict[int, bytearray], fail_on_pwrite_idx: int | None = None) -> tuple[str, int]:
    AP_BASE = 0x10000000
    SEG0_END = AP_BASE + 0x03D0F79D
    SEG1_BEG = AP_BASE + SEG1_VA_START
    SEG1_END = AP_BASE + 0x09DC5778
    ELF_BASE = 0x20000000
    STACK_TOP = 0x210F0000
    STOP_ADDR = 0x22000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(ELF_BASE, 0x40000)
    mu.mem_map(0x21000000, 0x100000)
    mu.mem_map(STOP_ADDR, 0x1000)
    mu.mem_write(STOP_ADDR, b"\xc0\x03\x5f\xd6")

    raw = so_path.read_bytes()
    with so_path.open("rb") as f:
        ef = ELFFile(f)
        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(ELF_BASE + seg["p_vaddr"], raw[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]])
        rela = ef.get_section_by_name(".rela.dyn")
        if rela:
            for r in rela.iter_relocations():
                if r["r_info_type"] == 1027:
                    mu.mem_write(ELF_BASE + r["r_offset"], struct.pack("<Q", ELF_BASE + r["r_addend"]))
        ia_sec = ef.get_section_by_name(".init_array")
        ia = mu.mem_read(ELF_BASE + ia_sec["sh_addr"], ia_sec["sh_size"])
        inits = [struct.unpack_from("<Q", ia, i)[0] for i in range(0, len(ia), 8) if struct.unpack_from("<Q", ia, i)[0]]

    maps_bytes = (
        f"{AP_BASE:x}-{SEG0_END:x} r-xp 00000000 00:00 1 /usr/lib/appFw.so\n"
        f"{SEG1_BEG:x}-{SEG1_END:x} rw-p 03d10000 00:00 1 /usr/lib/appFw.so\n"
    ).encode("ascii")
    fds: dict[int, tuple[str, int]] = {}
    nxt = [10]
    out = bytearray()
    pwrite_calls = [0]

    def cstr(ptr: int) -> str:
        buf = bytearray()
        for i in range(256):
            b = bytes(mu.mem_read(ptr + i, 1))
            if b == b"\x00":
                break
            buf.extend(b)
        return buf.decode("utf-8", "replace")

    def on_intr(uc, intno, _):
        if intno != 2:
            uc.emu_stop()
            return
        nr = uc.reg_read(A.UC_ARM64_REG_X8)
        a0 = uc.reg_read(A.UC_ARM64_REG_X0)
        a1 = uc.reg_read(A.UC_ARM64_REG_X1)
        a2 = uc.reg_read(A.UC_ARM64_REG_X2)
        a3 = uc.reg_read(A.UC_ARM64_REG_X3)
        res = -1
        if nr == 175:
            res = 0
        elif nr == 56:
            path = cstr(a1)
            if path in ("/proc/self/maps", "/proc/self/mem", "/tmp_wbshd/readcheck_result.txt"):
                fd = nxt[0]
                nxt[0] += 1
                fds[fd] = (path, 0)
                res = fd
        elif nr == 57:
            fds.pop(a0, None)
            res = 0
        elif nr == 63:
            path, pos = fds.get(a0, ("", 0))
            if path == "/proc/self/maps":
                chunk = maps_bytes[pos:pos + a2]
                uc.mem_write(a1, chunk)
                fds[a0] = (path, pos + len(chunk))
                res = len(chunk)
        elif nr == 64:
            if a0 in fds and fds[a0][0] == "/tmp_wbshd/readcheck_result.txt":
                out.extend(bytes(uc.mem_read(a1, a2)))
                res = a2
        elif nr == 67:
            path, _ = fds.get(a0, ("", 0))
            if path == "/proc/self/mem" and AP_BASE <= a3 < SEG1_END:
                off = _va_to_foff(a3 - AP_BASE)
                uc.mem_write(a1, _read_appfw(pages, off, a2))
                res = a2
        elif nr == 68:
            path, _ = fds.get(a0, ("", 0))
            if path == "/proc/self/mem" and AP_BASE <= a3 < SEG1_END:
                pwrite_calls[0] += 1
                if fail_on_pwrite_idx is not None and pwrite_calls[0] == fail_on_pwrite_idx:
                    res = -5
                else:
                    off = _va_to_foff(a3 - AP_BASE)
                    buf = bytes(uc.mem_read(a1, a2))
                    for i, b in enumerate(buf):
                        p = (off + i) & ~0xFFF
                        if p in pages:
                            pages[p][(off + i) & 0xFFF] = b
                    res = a2
        uc.reg_write(A.UC_ARM64_REG_X0, res & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    for fn in inits:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP_ADDR)
        mu.emu_start(fn, STOP_ADDR, count=500000)
    return out.decode("utf-8", "replace"), pwrite_calls[0]


def _patch_snippet(base: int, raw: bytes, patches: list[dict]) -> bytes:
    buf = bytearray(raw)
    end = base + len(buf)
    for p in patches:
        va = int(p["va"], 16)
        if base <= va < end:
            off = va - base
            buf[off:off + 4] = bytes.fromhex(p["new"])
    return bytes(buf)


def _emu_ntsc_site(snip: tuple[int, bytes], patches: list[dict], patched: bool, w21: int, sys_val: int) -> tuple[str, int | None]:
    base, raw = snip
    code = _patch_snippet(base, raw, patches) if patched else raw
    is_site1 = base == 0x02325158
    entry = 0x02325170 if is_site1 else 0x02325640
    caution_stop = (0x02325218, 0x02325220) if is_site1 else (0x023256B8, 0x023256C0)
    skip_stop = 0x0232578C if is_site1 else 0x023256C4

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0x02325000, 0x1000)
    mu.mem_map(0x7000000, 0x2000)
    mu.mem_write(base, code)
    mu.mem_write(skip_stop, b"\xc0\x03\x5f\xd6")
    mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
    mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
    mu.mem_write(0x70010AC, struct.pack("<I", sys_val))
    mu.reg_write(A.UC_ARM64_REG_W21, w21)
    result = []

    def on_code(uc, addr, _sz, _ud):
        if addr in caution_stop:
            result.append(("caution", uc.reg_read(A.UC_ARM64_REG_W2)))
            uc.emu_stop()
        elif addr == skip_stop:
            result.append(("skipped", None))
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(entry, 0x02325FFF, count=32)
    return result[0]


class SuppressPopupsFX3Tests(unittest.TestCase):
    def _load(self, name: str) -> tuple[dict, str]:
        txt = (DESIGNS / f"{name}.json").read_text(encoding="utf8")
        return json.loads(txt), hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    def test_designs_pins_and_elf_constraints(self):
        for name, count, cid_key, cid_val in (
            ("hs10bit_fx3_v1", 65, "hs10bit", "0x3bd"),
            ("ntscpal_fx3_v1", 2, "ntsc", "0x300"),
        ):
            d, build_id = self._load(name)
            self.assertEqual((DESIGNS / f"{name}.json").read_text(encoding="utf8"), (CONTRIB / f"{name}.json").read_text(encoding="utf8"))
            self.assertFalse(d["persistent_writes"])
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertEqual(len(d["patches"]), count)
            self.assertEqual(d["caution_ids"][cid_key], cid_val)
            pfx = "HS" if "hs10bit" in name else "NP"
            for lvl in (36, 37, 38):
                step = f"{pfx}{lvl}"
                fname, pin_sha, _ = F.WRITE_STEPS[step]
                p = S3 / fname
                self.assertTrue(p.is_file(), fname)
                raw = p.read_bytes()
                self.assertLessEqual(len(raw), LIB_MAX)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), pin_sha)
                self.assertEqual(F.DESIGN_BUILD[step], build_id)
                with p.open("rb") as f:
                    ef = ELFFile(f)
                    dyn = ef.get_section_by_name(".dynamic")
                    needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"] if dyn else []
                    self.assertEqual(needed, [])

    def test_emulated_pb_lifecycle_apply_putback_guards_and_rollback(self):
        saved_which = F.WHICH
        try:
            for name, pfx in (("hs10bit_fx3_v1", "HS"), ("ntscpal_fx3_v1", "NP")):
                design, _ = self._load(name)
                so36 = S3 / F.WRITE_STEPS[f"{pfx}36"][0]
                so37 = S3 / F.WRITE_STEPS[f"{pfx}37"][0]
                so38 = S3 / F.WRITE_STEPS[f"{pfx}38"][0]
                k36, k37, k38 = f"{pfx}36", f"{pfx}37", f"{pfx}38"

                stock_pages = _build_appfw_pages(design, patched=False)
                pages = {k: bytearray(v) for k, v in stock_pages.items()}

                F.WHICH = k36
                txt36, wr36 = _emulate_pb_elf(so36, pages)
                res36 = F.write_result(txt36.encode())
                self.assertEqual(wr36, 0)
                self.assertTrue(res36["header_ok"] and res36["complete"])
                self.assertEqual(res36["s3"]["outcome"], "CHECK READY")

                F.WHICH = k37
                txt37, _ = _emulate_pb_elf(so37, pages)
                res37 = F.write_result(txt37.encode())
                self.assertTrue(res37["header_ok"] and res37["complete"])
                self.assertEqual(res37["s3"]["outcome"], "DONE")

                F.WHICH = k36
                txt36_app, _ = _emulate_pb_elf(so36, pages)
                res36_app = F.write_result(txt36_app.encode())
                self.assertEqual(res36_app["s3"]["outcome"], "CHECK APPLIED")

                F.WHICH = k37
                txt37_again, wr_again = _emulate_pb_elf(so37, pages)
                self.assertEqual(wr_again, 0)
                self.assertEqual(F.write_result(txt37_again.encode())["s3"]["outcome"], "NOTHING TO DO")

                F.WHICH = k38
                txt38, _ = _emulate_pb_elf(so38, pages)
                res38 = F.write_result(txt38.encode())
                self.assertTrue(res38["header_ok"] and res38["complete"])
                self.assertEqual(res38["s3"]["outcome"], "DONE")
                self.assertEqual(pages, stock_pages)

                F.WHICH = k38
                txt38_again, wr38_again = _emulate_pb_elf(so38, pages)
                self.assertEqual(wr38_again, 0)
                self.assertEqual(F.write_result(txt38_again.encode())["s3"]["outcome"], "NOTHING TO DO")

                bad_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                g_off = int(design["guards"][1]["file_off"], 16)
                bad_pages[g_off & ~0xFFF][g_off & 0xFFF] ^= 0xFF
                F.WHICH = k37
                txt_ref, wr_ref = _emulate_pb_elf(so37, bad_pages)
                self.assertEqual(wr_ref, 0)
                self.assertIn("!! refused:", txt_ref)

                rb_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                txt_rb, _ = _emulate_pb_elf(so37, rb_pages, fail_on_pwrite_idx=2)
                self.assertIn("NOT DONE: a step failed; every site this run touched was put back", txt_rb)
                self.assertEqual(rb_pages, stock_pages)
        finally:
            F.WHICH = saved_which

    def test_unicorn_execution_proof_ntscpal_and_hs10bit(self):
        d_ntsc, _ = self._load("ntscpal_fx3_v1")
        d_hs, _ = self._load("hs10bit_fx3_v1")

        for snip in (NTSC1_SNIP, NTSC2_SNIP):
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w21=1, sys_val=0), ("caution", 0x300))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w21=1, sys_val=1), ("caution", 0x308))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w21=1, sys_val=0), ("skipped", None))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w21=1, sys_val=1), ("skipped", None))

        # File Format 0xb4 caller (0x1ccc8d0)
        for patched, expected in ((False, "caution_0x3bd"), (True, "skipped")):
            base, snip = HS_C1_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x01CCC000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x01CCC92C, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_W23, 0xB4)
            seen = []

            def on_c1(uc, addr, _sz, _ud):
                if addr == 0x01CCC8E8:
                    w = struct.unpack("<I", uc.mem_read(0x7001040, 4))[0]
                    seen.append(f"caution_{w:#x}")
                    uc.emu_stop()
                elif addr == 0x01CCC92C:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_c1)
            mu.emu_start(base, 0x01CCC930, count=32)
            self.assertEqual(seen, [expected])

        # Rec Setting 0xb4 caller (0x1cdb934)
        for patched, expected in ((False, "caution_0x3bd"), (True, "skipped")):
            base, snip = HS_C2_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x01CDB000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x01CDB9C4, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_W22, 0xB4)
            seen = []

            def on_c2(uc, addr, _sz, _ud):
                if addr == 0x01CDB94C:
                    w = struct.unpack("<I", uc.mem_read(0x7001040, 4))[0]
                    seen.append(f"caution_{w:#x}")
                    uc.emu_stop()
                elif addr == 0x01CDB9C4:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_c2)
            mu.emu_start(base, 0x01CDB9C8, count=32)
            self.assertEqual(seen, [expected])

        # Getter 1 (csel on w20 == 4)
        for patched, w20, want in ((False, 4, 0x3BD), (True, 4, 0x407), (False, 1, 0x275), (True, 1, 0x275)):
            base, snip = HS_GET1_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x01E55000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_W20, w20)
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

        # Getter 3 (Z=1 -> 0x3bd -> 0x407; Z=0 -> 0x407)
        for patched, nzcv, want in ((False, 1 << 30, 0x3BD), (True, 1 << 30, 0x407), (False, 0, 0x407)):
            base, snip = HS_GET3_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x01E56000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_NZCV, nzcv)
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

        # Ctor-2 (mov w3, #0x3bd -> mov w3, #0x407)
        for patched, want in ((False, 0x3BD), (True, 0x407)):
            base, snip = HS_CTOR1_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x02054000, 0x1000)
            mu.mem_write(base, code)
            stop = 0x02054DB0
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W3), want)

    def test_cli_selftest_dry_run_desktop_launchers_and_docs(self):
        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        for flag in ("--suppress-popups-check", "--suppress-hs10bit-only", "--suppress-hs10bit-putback",
                     "--suppress-ntsc-pal-only", "--suppress-ntsc-pal-putback", "--suppress-popups-only", "--suppress-popups-putback"):
            self.assertIn((flag,), act_args)
        box_args = [tuple(b["args"]) for b in ui["boxes"]]
        self.assertIn(("--suppress-hs10bit",), box_args)
        self.assertIn(("--suppress-ntsc-pal",), box_args)
        for flag in ("--suppress-hs10bit", "--suppress-ntsc-pal", "--suppress-popups"):
            self.assertIn(flag, ui["extra"])

        for rel in ("macos/suppress_popups_check.command", "macos/suppress_popups_apply.command", "macos/suppress_popups_putback.command",
                    "windows/suppress_popups_check.cmd", "windows/suppress_popups_apply.cmd", "windows/suppress_popups_putback.cmd",
                    "linux/suppress_popups_check.sh", "linux/suppress_popups_apply.sh", "linux/suppress_popups_putback.sh"):
            self.assertTrue((ROOT / rel).is_file(), rel)

        readme = (ROOT / "README.md").read_text(encoding="utf8")
        c_readme = (CONTRIB / "README.md").read_text(encoding="utf8")
        for doc in (readme, c_readme):
            self.assertIn("OFFLINE-EMULATED ONLY", doc)
            self.assertIn("warm standby/resume", doc)
            self.assertIn("immediately in RAM", doc)

        for cmd in (
            ["--suppress-popups-check", "--selftest"],
            ["--suppress-popups-only", "--selftest"],
            ["--suppress-popups-putback", "--selftest"],
            ["--suppress-hs10bit-check", "--selftest"],
            ["--suppress-hs10bit-only", "--selftest"],
            ["--suppress-hs10bit-putback", "--selftest"],
            ["--suppress-ntsc-pal-check", "--selftest"],
            ["--suppress-ntsc-pal-only", "--selftest"],
            ["--suppress-ntsc-pal-putback", "--selftest"],
            ["--suppress-popups-only", "--popup-mode", "hs10bit", "--dry-run"],
            ["--suppress-popups-only", "--popup-mode", "ntsc-pal", "--dry-run"],
            ["apply", "--suppress-popups", "--selftest"],
            ["apply", "--suppress-hs10bit", "--suppress-ntsc-pal", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), *cmd],
                               capture_output=True, text=True, encoding="utf8", errors="replace", timeout=60)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr[-400:]}")


if __name__ == "__main__":
    unittest.main()
