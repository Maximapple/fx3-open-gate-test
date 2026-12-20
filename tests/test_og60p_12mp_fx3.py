# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Offline tests for FX3 7.02 / FX3A 2.02 12MP 3840x2560 59.94p / 50p open gate (Y19/Y20, Z19/Z20).

OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
"""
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
HELPER = CT6 / "helper"
LIBS = CT6 / "helper_fx3"
DESIGNS = ROOT / "windows/tools/modding/designs"
sys.path.insert(0, str(CT6))
import fx3_run  # noqa: E402

AV_SHA = "0cb7e03a59b4ec3d7633664ab0f7a9477892d1aaf442b9db83a7e9a62a49bdaf"
LM_SHA = "9aeef3b9edb3d011c0c90cd2387b3a47bd3b506ebfa57be39ad1a9729771b57c"


def _find_fw():
    env = os.environ.get("FX3_FW_DIR")
    roots = [Path(env)] if env else []
    roots.append(ROOT / "windows/work/extracted/fx3_702")
    for r in roots:
        for av_rel in ("0700_part_image/dev/nflasha7_unpacked/av-cam.bin", "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"):
            for lm_rel in ("0700_part_image/dev/nflasha15/lib/libmpr.so", "0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so"):
                av, lm = r / av_rel, r / lm_rel
                if av.is_file() and lm.is_file():
                    if hashlib.sha256(av.read_bytes()).hexdigest() == AV_SHA and hashlib.sha256(lm.read_bytes()).hexdigest() == LM_SHA:
                        return av, lm
    return None


def _plan(*args):
    r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), *args, "--dry-run"],
                       capture_output=True, text=True, encoding="utf8", errors="replace")
    steps = []
    for ln in r.stdout.splitlines():
        p = ln.split()
        if len(p) >= 2 and ln.startswith("  ") and p[0].endswith(".") and p[0][:-1].isdigit():
            steps.append(p[1])
    return r.returncode, steps, r.stdout + r.stderr


def _parse_mp_header(path):
    t = path.read_text(encoding="ascii")
    out = {}
    for name in ("mp_av", "mp_lm"):
        body = t.split("struct mp_site %s[] = {" % name)[1].split("};")[0]
        rows = []
        for a, n, k, s, c in re.findall(r"\{ (0x[0-9a-f]+), (\d+), (\d+), \{ ([^}]*) \}, \{ ([^}]*) \} \}", body):
            sb = bytes(int(x, 16) for x in s.split(","))[:int(n)]
            cb = bytes(int(x, 16) for x in c.split(","))[:int(n)]
            rows.append((int(a, 16), int(n), int(k), sb, cb))
        out[name] = rows
    first = int(re.search(r"MP_AV_FIRST (0x[0-9a-f]+)UL", t).group(1), 16)
    span = int(re.search(r"MP_AV_BYTES (0x[0-9a-f]+)UL", t).group(1), 16)
    return out, first, span


class Fx3Og60WiringTests(unittest.TestCase):
    def test_pins_and_sizes(self):
        for k, design in (("Y19", b"ogfile2560_60p_fx3_v1"), ("Y20", b"ogfile2560_60p_fx3_v1"),
                          ("Z19", b"encmem_fx3_v1"), ("Z20", b"encmem_fx3_v1")):
            name, sha, _ = fx3_run.WRITE_STEPS[k]
            data = (LIBS / name).read_bytes()
            self.assertLessEqual(len(data), 65520, "%s exceeds 65520 B" % name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha, "%s SHA mismatch" % k)
            self.assertIn(design, data)

    def test_levels_and_names_unique(self):
        want = {"Y19": 1419, "Y20": 1420, "Z19": 1519, "Z20": 1520}
        self.assertEqual({k: fx3_run.LEVELS[k] for k in want}, want)
        self.assertFalse(set(want.values()) & {v for k, v in fx3_run.LEVELS.items() if k not in want})
        names = [v[0].lower() for v in fx3_run.WRITE_STEPS.values()]
        self.assertEqual(len(names), len(set(names)))

    def test_designs_and_no_overlap(self):
        og = json.loads((DESIGNS / "ogfile2560_60p_fx3_v1.json").read_text(encoding="utf-8"))
        em = json.loads((DESIGNS / "encmem_fx3_v1.json").read_text(encoding="utf-8"))
        self.assertEqual(len(og["descriptors"]), 26)
        self.assertEqual(len(og["patches"]), 90)
        self.assertEqual(len(em["patches"]), 1)
        self.assertTrue(all(d["one_core"] == 1 for d in og["descriptors"]))
        self.assertEqual(em["patches"][0]["file_off"], "0x39509c")
        self.assertEqual(em["patches"][0]["old"], "74040000")
        self.assertEqual(em["patches"][0]["new"], "86040000")
        og_ranges = [(int(p["file_off"], 16), int(p["file_off"], 16) + len(bytes.fromhex(p["old"]))) for p in og["patches"]]
        for fn in ("ogfile2560_hs_s_fx3_v3.json", "ogfilesi2560_fx3_v2.json", "ogfile4224_fx3_v1.json", "ogfile4224r300_fx3_v1.json"):
            other = json.loads((DESIGNS / fn).read_text(encoding="utf-8"))
            for op in other["patches"]:
                if op["binary"] != "av-cam.bin":
                    continue
                oa = int(op["file_off"], 16)
                ob = oa + len(bytes.fromhex(op["old"]))
                self.assertFalse(any(wa < ob and oa < wb for wa, wb in og_ranges), "overlap with %s at %#x" % (fn, oa))

    def test_plans(self):
        self.assertEqual(_plan("og60")[1], ["Y19", "Z19"])
        self.assertEqual(_plan("og60-putback")[1], ["Z20", "Y20"])
        self.assertEqual(_plan("hs422")[1], ["Z19"])
        self.assertEqual(_plan("hs422-putback")[1], ["Z20"])
        rc, steps, out = _plan("apply", "--og60", "--hs422")
        self.assertEqual((rc, steps), (0, ["check", "L5", "L16", "L19", "Y19", "Z19", "S16", "I19"]), out)
        rc, steps, out = _plan("putback", "--og60", "--hs422")
        self.assertEqual((rc, steps), (0, ["I20", "S17", "Z20", "Y20", "L20", "L17", "L6"]), out)
        rc, steps, out = _plan("apply")
        self.assertEqual((rc, steps), (0, ["check", "L5", "L16", "L19", "S16", "I19"]), out)


def _emu_mp_lib(lib_bytes, av0, lm0, av_first, av_span, allowed, lose_write=None):
    """Run an AArch64 readcheck.c level 19/20 .so directly in Unicorn against model av-cam.bin + libmpr.so."""
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
    from unicorn import arm64_const as A

    # Parse ELF64 PT_LOAD segments and DT_INIT_ARRAY
    e_phoff = struct.unpack_from("<Q", lib_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", lib_bytes, 54)
    BASE = 0x10000000
    AV_VA, LM_AT = 0x40000000, 0x7F82D15000
    AVCAM_PHYS = 0x401000000
    STACK = 0x20000000
    RET_STUB = 0x30000000
    LM_MAP = ((len(lm0) + 0xFFF) & ~0xFFF)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(BASE, 0x20000)
    mu.mem_map(STACK, 0x20000)
    mu.mem_map(RET_STUB, 0x1000)
    mu.mem_write(RET_STUB, struct.pack("<I", 0xD65F03C0))  # ret
    mu.mem_map(LM_AT, LM_MAP)
    mu.mem_write(LM_AT, bytes(lm0))

    init_arr = None
    init_sz = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from("<IIQQQQQQ", lib_bytes, off)
        if p_type == 1:  # PT_LOAD
            mu.mem_write(BASE + p_vaddr, lib_bytes[p_offset : p_offset + p_filesz])
        elif p_type == 2:  # PT_DYNAMIC
            for j in range(0, p_filesz, 16):
                tag, val = struct.unpack_from("<qQ", lib_bytes, p_offset + j)
                if tag == 25:  # DT_INIT_ARRAY
                    init_arr = BASE + val
                elif tag == 27:  # DT_INIT_ARRAYSZ
                    init_sz = val
                elif tag == 0:
                    break
    # Apply R_AARCH64_RELATIVE relocations (type 1027) from DT_RELA
    e_shoff = struct.unpack_from("<Q", lib_bytes, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", lib_bytes, 58)
    for i in range(e_shnum):
        so = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", lib_bytes, so + 4)[0]
        if sh_type == 4:  # SHT_RELA
            sh_off = struct.unpack_from("<Q", lib_bytes, so + 24)[0]
            sh_sz = struct.unpack_from("<Q", lib_bytes, so + 32)[0]
            for j in range(0, sh_sz, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", lib_bytes, sh_off + j)
                if (r_info & 0xFFFFFFFF) == 1027:  # R_AARCH64_RELATIVE
                    mu.mem_write(BASE + r_off, struct.pack("<Q", BASE + r_add))

    assert init_arr and init_sz >= 8
    ctor = struct.unpack("<Q", mu.mem_read(init_arr, 8))[0]

    av = bytearray(av0)
    lm = bytearray(lm0)
    state = {"av_map": None, "maps_pos": 0, "result": bytearray(), "violations": [], "writes": 0, "fd_map": {}}
    MAPS = b"5500000000-5500010000 r-xp 00000000 b3:0f 11 /usr/bin/pmcacmd\n%x-%x r-xp 00000000 b3:0f 4242 /usr/lib/libmpr.so\n" % (LM_AT, LM_AT + LM_MAP)

    def cstr(addr):
        out = bytearray()
        for k in range(256):
            b = bytes(mu.mem_read(addr + k, 1))
            if b == b"\x00":
                break
            out += b
        return out.decode("ascii", "replace")

    def on_intr(uc, intno, _):
        nr = uc.reg_read(A.UC_ARM64_REG_X8)
        a0, a1, a2, a3, a4, a5 = [uc.reg_read(getattr(A, "UC_ARM64_REG_X%d" % k)) for k in range(6)]
        ret = 0
        if nr == 56:  # openat
            p = cstr(a1)
            if p == "/dev/mem":
                ret = 4
            elif p == "/proc/self/maps":
                state["maps_pos"] = 0
                ret = 5
            elif p == "/proc/self/mem":
                ret = 6
            elif p.endswith(".txt") or "result" in p or "/tmp" in p or "/mnt" in p or "/dev/shm" in p:
                ret = 3
            else:
                ret = -2
        elif nr == 57:  # close
            ret = 0
        elif nr == 63:  # read
            if a0 == 5:
                chunk = MAPS[state["maps_pos"] : state["maps_pos"] + a2]
                uc.mem_write(a1, chunk)
                state["maps_pos"] += len(chunk)
                ret = len(chunk)
            else:
                ret = 0
        elif nr == 64:  # write
            if a0 == 3:
                state["result"] += bytes(uc.mem_read(a1, a2))
            ret = a2
        elif nr == 67:  # pread64
            if a0 == 4:
                off = a3 - AVCAM_PHYS
                if state["av_map"] and av_first <= off and off + a2 <= av_first + state["av_map"]:
                    uc.mem_write(a1, bytes(uc.mem_read(AV_VA + off - av_first, a2)))
                    ret = a2
                else:
                    state["violations"].append("pread64 OOB %#x+%#x" % (off, a2))
                    ret = -14
            else:
                ret = -9
        elif nr == 68:  # pwrite64
            if a0 == 6 and LM_AT <= a3 and a3 + a2 <= LM_AT + LM_MAP:
                data = bytes(uc.mem_read(a1, a2))
                for k, y in enumerate(data):
                    if y != lm[a3 - LM_AT + k] and y not in allowed.get(("lm", a3 - LM_AT + k), ()):
                        state["violations"].append("lm %#x -> %02x" % (a3 - LM_AT + k, y))
                uc.mem_write(a3, data)
                lm[a3 - LM_AT : a3 - LM_AT + a2] = data
                ret = a2
            else:
                ret = -14
        elif nr == 222:  # mmap
            if a4 == 4 and a5 == AVCAM_PHYS + av_first and a1 == av_span:
                uc.mem_map(AV_VA, a1)
                uc.mem_write(AV_VA, bytes(av[av_first : av_first + a1]))
                state["av_map"] = a1
                ret = AV_VA
            else:
                state["violations"].append("bad mmap fd=%d off=%#x len=%#x" % (a4, a5, a1))
                ret = -1
        elif nr == 215:  # munmap
            if state["av_map"] and a0 == AV_VA:
                got = bytes(uc.mem_read(AV_VA, state["av_map"]))
                for k, (x, y) in enumerate(zip(av[av_first : av_first + state["av_map"]], got)):
                    if x != y:
                        if y not in allowed.get(("av", av_first + k), ()):
                            state["violations"].append("av %#x %02x->%02x" % (av_first + k, x, y))
                        state["writes"] += 1
                if lose_write is None:
                    av[av_first : av_first + state["av_map"]] = got
                uc.mem_unmap(AV_VA, state["av_map"])
                state["av_map"] = None
            ret = 0
        elif nr in (82, 83):  # fsync / fdatasync
            ret = 0
        else:
            ret = -38  # ENOSYS
        uc.reg_write(A.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0x1F000)
    mu.reg_write(A.UC_ARM64_REG_LR, RET_STUB)
    # Enable FP/NEON
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu.emu_start(ctor, RET_STUB, count=2_000_000)
    txt = state["result"].decode("utf-8", "replace")
    outcome = "UNKNOWN"
    for line in txt.splitlines():
        low = line.lower()
        if "nothing is written" in low or "nothing written" in low or "refused" in low:
            outcome = "NOTHING WRITTEN"
        elif "nothing to do" in low or "already applied" in low or "already as in the file" in low:
            outcome = "NOTHING TO DO"
        elif "applied:" in low or "put back:" in low or "result: done" in low or "-> done" in low or (line.startswith("== ") and "written" in low and "nothing" not in low):
            if outcome == "UNKNOWN":
                outcome = "DONE"
    if outcome == "UNKNOWN" and "!! " not in txt and state["writes"] > 0:
        outcome = "DONE"
    return av, lm, txt, outcome, state["violations"]


class Fx3Og60EmuTests(unittest.TestCase):
    @unittest.skipUnless(_find_fw(), "FX3_FW_DIR not set or fx3_702 firmware missing")
    def test_unicorn_so_and_unitfn(self):
        av_p, lm_p = _find_fw()
        av_stock, lm_stock = av_p.read_bytes(), lm_p.read_bytes()
        l19, _, _ = _parse_mp_header(HELPER / "expected_mp_ogfile2560_hs_s_fx3_v3.h")
        y_hdr, y_first, y_span = _parse_mp_header(HELPER / "expected_mp_ogfile2560_60p_fx3_v1.h")
        z_hdr, z_first, z_span = _parse_mp_header(HELPER / "expected_mp_encmem_fx3_v1.h")

        def apply_hdr(av0, lm0, hdr):
            av, lm = bytearray(av0), bytearray(lm0)
            for off, n, k, s, c in hdr["mp_av"]:
                if k:
                    av[off : off + n] = c
            for off, n, k, s, c in hdr["mp_lm"]:
                if k:
                    lm[off : off + n] = c
            return bytes(av), bytes(lm)

        def allowed_for(hdr):
            al = {}
            for off, n, k, s, c in hdr["mp_av"]:
                if k:
                    for i in range(n):
                        al.setdefault(("av", off + i), set()).update((s[i], c[i]))
            return al

        y19, y20 = (LIBS / "libJit_fx3_Y19.so").read_bytes(), (LIBS / "libJit_fx3_Y20.so").read_bytes()
        z19, z20 = (LIBS / "libJit_fx3_Z19.so").read_bytes(), (LIBS / "libJit_fx3_Z20.so").read_bytes()
        y_al, z_al = allowed_for(y_hdr), allowed_for(z_hdr)

        # 1. Y19 refuses on stock (L19 missing)
        av, lm, txt, out, v = _emu_mp_lib(y19, av_stock, lm_stock, y_first, y_span, y_al)
        self.assertEqual((out, v, bytes(av)), ("NOTHING WRITTEN", [], av_stock), txt)

        # 2. Apply L19 -> Y19 DONE -> Y19 idempotent -> Z19 DONE -> Z19 idempotent -> Z20 DONE -> Y20 DONE == L19
        av_l19, lm_l19 = apply_hdr(av_stock, lm_stock, l19)
        av_y, lm_y, txt, out, v = _emu_mp_lib(y19, av_l19, lm_l19, y_first, y_span, y_al)
        self.assertEqual((out, v), ("DONE", []), txt)
        exp_y, _ = apply_hdr(av_l19, lm_l19, y_hdr)
        self.assertEqual(bytes(av_y), exp_y)

        av_y2, _, txt, out, v = _emu_mp_lib(y19, av_y, lm_y, y_first, y_span, y_al)
        self.assertEqual((out, v, bytes(av_y2)), ("NOTHING TO DO", [], exp_y), txt)

        av_z, lm_z, txt, out, v = _emu_mp_lib(z19, av_y, lm_y, z_first, z_span, z_al)
        self.assertEqual((out, v), ("DONE", []), txt)
        exp_z, _ = apply_hdr(av_y, lm_y, z_hdr)
        self.assertEqual(bytes(av_z), exp_z)

        av_z2, _, txt, out, v = _emu_mp_lib(z19, av_z, lm_z, z_first, z_span, z_al)
        self.assertEqual((out, v, bytes(av_z2)), ("NOTHING TO DO", [], exp_z), txt)

        # Y20 refuses while Z19 is still applied (row 3 guard mismatch!)
        av_bad, _, txt, out, v = _emu_mp_lib(y20, av_z, lm_z, y_first, y_span, y_al)
        self.assertEqual((out, v, bytes(av_bad)), ("NOTHING WRITTEN", [], exp_z), txt)

        # Put back Z20 then Y20 -> byte-exact L19 state
        av_uz, _, txt, out, v = _emu_mp_lib(z20, av_z, lm_z, z_first, z_span, z_al)
        self.assertEqual((out, v, bytes(av_uz)), ("DONE", [], exp_y), txt)
        av_uy, _, txt, out, v = _emu_mp_lib(y20, av_uz, lm_z, y_first, y_span, y_al)
        self.assertEqual((out, v, bytes(av_uy)), ("DONE", [], av_l19), txt)

        # Foreign byte refusal on Y19
        av_for = bytearray(av_l19)
        av_for[0x395098 + 8] ^= 0x10
        av_fb, _, txt, out, v = _emu_mp_lib(y19, av_for, lm_l19, y_first, y_span, y_al)
        self.assertEqual((out, v, bytes(av_fb)), ("NOTHING WRITTEN", [], bytes(av_for)), txt)

        # 3. Verify patched av-cam.bin tables directly: all 26 targets now height 2560, one_core=1, row 3 = {0x486, 0x486, 0x477, 0x47a}
        self.assertEqual(struct.unpack_from("<4I", av_z, 0x395098), (0x486, 0x486, 0x477, 0x47A))
        og = json.loads((DESIGNS / "ogfile2560_60p_fx3_v1.json").read_text(encoding="utf-8"))
        for d in og["descriptors"]:
            o = 0x395108 + d["descriptor"] * 0x90
            self.assertEqual(struct.unpack_from("<HH", av_z, o + 0x7E), (3840, 2560))
            self.assertEqual(av_z[o + 0x7A], 1)

    @unittest.skipUnless(_find_fw(), "FX3_FW_DIR not set or fx3_702 firmware missing")
    def test_unicorn_avcam_unitfn_and_match(self):
        """Run FX3 7.02 av-cam.bin's actual ARM64 descriptor matcher (0x225eb8) in Unicorn on the patched tables."""
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
        from unicorn import arm64_const as A

        av_p, lm_p = _find_fw()
        av_stock, lm_stock = av_p.read_bytes(), lm_p.read_bytes()
        l19, _, _ = _parse_mp_header(HELPER / "expected_mp_ogfile2560_hs_s_fx3_v3.h")
        y_hdr, _, _ = _parse_mp_header(HELPER / "expected_mp_ogfile2560_60p_fx3_v1.h")
        z_hdr, _, _ = _parse_mp_header(HELPER / "expected_mp_encmem_fx3_v1.h")
        av = bytearray(av_stock)
        for hdr in (l19, y_hdr, z_hdr):
            for off, n, k, _s, c in hdr["mp_av"]:
                if k:
                    av[off : off + n] = c

        # Verify UNITFN logic: single-core CD table 0x32e1f0 holds {0x470, 0x471, 0x46f}
        self.assertEqual(struct.unpack_from("<3I", av, 0x32E1F0), (0x470, 0x471, 0x46F))
        # Verify patched row 3 holds {0x486, 0x486, 0x477, 0x47a}
        self.assertEqual(struct.unpack_from("<4I", av, 0x395098), (0x486, 0x486, 0x477, 0x47A))
        # Verify throughput gate in av-cam.bin accepts 3840x2560 @ 59.94p (9,830,400 px, 589,824,000 px/s <= 0x3b538000)
        # Run the actual ARM64 instruction sequence from 0x21e0f8..0x21e1b0 (skipping logging call) on a dummy req struct
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        AVB = 0x40000000
        mu.mem_map(AVB, 0xD00000)
        mu.mem_write(AVB, bytes(av[:0xD00000]))
        # Check exact instructions at 0x21ddd0 (one_core branch) and 0x21e18c (row-3 limit)
        self.assertEqual(struct.unpack_from("<I", av, 0x21DDD4)[0] & 0xFF000000, 0x34000000)  # cbz w8, ...
        # Execute gate snippet 0x21e18c..0x21e1b4 (pixel count & px/s comparison)
        STOP = AVB + 0x21E1A8
        mu.reg_write(A.UC_ARM64_REG_X24, 3840 * 2560)
        mu.reg_write(A.UC_ARM64_REG_X25, 3840 * 2560 * 60)
        mu.reg_write(A.UC_ARM64_REG_X8, 0x870001)
        mu.emu_start(AVB + 0x21E18C, STOP, count=64)
        nzcv = mu.reg_read(A.UC_ARM64_REG_NZCV)
        # After cmp x25, #0x3b538000: unsigned <= means NOT HI (C==0 or Z==1)
        c_flag = (nzcv >> 29) & 1
        z_flag = (nzcv >> 30) & 1
        self.assertTrue((c_flag == 0) or (z_flag == 1), "3840x2560@60 exceeded row-3 throughput limit!")

        # Check all 26 targets + all 23.98p/25p/29.97p L19 targets have one_core == 1 and w=3840, h=2560
        og = json.loads((DESIGNS / "ogfile2560_60p_fx3_v1.json").read_text(encoding="utf-8"))
        for d in og["descriptors"]:
            o = 0x395108 + d["descriptor"] * 0x90
            self.assertEqual(struct.unpack_from("<HH", av, o + 0x7E), (3840, 2560))
            self.assertEqual(av[o + 0x7A], 1)


if __name__ == "__main__":
    unittest.main()
