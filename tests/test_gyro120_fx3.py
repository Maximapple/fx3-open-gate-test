"""Offline verification and AArch64 Unicorn emulation tests for 4K 100p/120p Gyroflow metadata (`gyro120_fx3_v1`, W19 / W20).

Covers BOTH FX3 7.02 and FX3A 2.02. OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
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
from unittest.mock import patch

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A64

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import ct1_common as c  # noqa: E402
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402

DESIGN_PATH = ROOT / "windows/tools/modding/designs/gyro120_fx3_v1.json"
HEADER_PATH = CT6 / "helper/expected_mp_gyro120_fx3_v1.h"

FUNC_OFF = 0x0CAEB4
LOG_STUB_OFF = 0x0C8C70
FPS_STUB_OFF = 0x07CFD0
AV_PHYS = 0x401000000
AV_FIRST = 0x395000
AV_BYTES = 0x1000
LM_BASE = 0x7F00000000


def _find_fw(env_var, name, rel_fallback):
    candidates = []
    if os.environ.get(env_var):
        candidates.append(Path(os.environ[env_var]))
    if os.environ.get("FX3_FW_DIR"):
        fw_dir = Path(os.environ["FX3_FW_DIR"])
        candidates.extend([fw_dir / name, *list(fw_dir.rglob(name))])
    candidates.append(ROOT / rel_fallback)
    for p in candidates:
        if p.is_file():
            return p
    return None


def _elf_needed(so_path):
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
    return [cstr(va2off(tags[5]) + n) for n in needed]


def _parse_mp_header():
    text = HEADER_PATH.read_text(encoding="utf8")
    def parse_table(name):
        blk = text.split(f"static const struct mp_site {name}[] = {{")[1].split("};")[0]
        rows = []
        for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*(\d+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", blk):
            off = int(m.group(1), 16)
            ln = int(m.group(2))
            kind = int(m.group(3))
            old = bytes(int(x, 16) for x in m.group(4).split(","))[:ln]
            new = bytes(int(x, 16) for x in m.group(5).split(","))[:ln]
            rows.append((off, ln, kind, old, new))
        return rows
    return parse_table("mp_av"), parse_table("mp_lm")


def _load_elf_arm64(so_path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STACK, STOP = 0x10000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STACK, 0x100000), (STOP, 0x1000)):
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
    assert needed == []
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert info & 0xFFFFFFFF == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, STACK, STOP, init


def _run_mp_elf(so_path, av_buf, lm_buf, fail_lm_write_readback=False):
    mu, STACK, STOP, init = _load_elf_arm64(so_path)
    lm_span = (len(lm_buf) + 0xFFF) & ~0xFFF
    AV_MAP = 0x30000000
    mu.mem_map(AV_MAP, AV_BYTES)
    mu.mem_write(AV_MAP, bytes(av_buf[:AV_BYTES]))
    mu.mem_map(LM_BASE, lm_span)
    mu.mem_write(LM_BASE, bytes(lm_buf))

    maps_bytes = f"{LM_BASE:x}-{LM_BASE + lm_span:x} r-xp 00000000 fd:00 42 /usr/lib/libmpr.so\n".encode()
    st = {"out": bytearray(), "lm_writes": [], "fds": {}}
    X = lambda n: getattr(A64, f"UC_ARM64_REG_X{n}")

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            if path == "/dev/mem":
                r = 4
            elif path == "/proc/self/maps":
                r = 5
                st["fds"][5] = [maps_bytes, 0]
            elif path == "/proc/self/mem":
                r = 6
            elif path.endswith("readcheck_result.txt"):
                r = 3
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                buf, pos = st["fds"][a0]
                chunk = buf[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 67:
            assert a0 == 4 and a3 >= AV_PHYS + AV_FIRST and a3 + a2 <= AV_PHYS + AV_FIRST + AV_BYTES
            off = a3 - (AV_PHYS + AV_FIRST)
            uc.mem_write(a1, bytes(av_buf[off:off + a2]))
            r = a2
        elif nr == 68:
            assert a0 == 6 and a3 >= LM_BASE and a3 + a2 <= LM_BASE + len(lm_buf)
            data = bytes(uc.mem_read(a1, a2))
            off = a3 - LM_BASE
            st["lm_writes"].append((off, data))
            if fail_lm_write_readback and len(st["lm_writes"]) == 1:
                corrupt = bytes(b ^ 0xFF for b in data)
                uc.mem_write(a3, corrupt)
                lm_buf[off:off + a2] = corrupt
            else:
                uc.mem_write(a3, data)
                lm_buf[off:off + a2] = data
            r = a2
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 57:
            st["fds"].pop(a0, None)
            r = 0
        elif nr == 222:
            assert a4 == 4 and a5 == AV_PHYS + AV_FIRST and a1 == AV_BYTES
            r = AV_MAP
        elif nr == 215:
            r = 0
        elif nr in (61, 78, 160, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    return st["out"].decode(), st


def _emu_get_lmb_mlog(lm_bytes):
    """Emulate FX3/FX3A mpr::GetLmbMlogRecStatus across the full input matrix."""
    code_start = 0x0CAE80
    code_end = 0x0CB040
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(A64.UC_ARM64_REG_CPACR_EL1, uc.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    OBJ0, OBJ1, OUT1, OUT2, STACK, STOP = 0x20000000, 0x20002000, 0x20004000, 0x20004010, 0x30000000, 0x40000000
    for base, size in ((0x0007C000, 0x2000), (0x000C8000, 0x4000), (OBJ0, 0x1000), (OBJ1, 0x1000), (OUT1, 0x1000), (STACK, 0x10000), (STOP, 0x1000)):
        uc.mem_map(base, size)
    uc.mem_write(code_start, lm_bytes[code_start:code_end])
    uc.mem_write(LOG_STUB_OFF, struct.pack("<I", 0xD65F03C0))
    uc.mem_write(FPS_STUB_OFF, struct.pack("<I", 0xD65F03C0))
    fps_val = [0]

    def on_fps(u, _addr, _sz, _user):
        u.reg_write(A64.UC_ARM64_REG_W0, fps_val[0])

    uc.hook_add(UC_HOOK_CODE, on_fps, begin=FPS_STUB_OFF, end=FPS_STUB_OFF + 4)

    def call(fps, skip_cap, cap_fps, dev_type, fs_type, speed, proxy, slot=0):
        fps_val[0] = fps
        uc.mem_write(OBJ0 + 0x82C, struct.pack("<I", 0))
        uc.mem_write(OBJ0 + 0x784, bytes([skip_cap]))
        uc.mem_write(OBJ0 + 0x838, struct.pack("<H", cap_fps))
        base = OBJ0 + slot * 0x18
        uc.mem_write(base + 0x78C, struct.pack("<III", dev_type, fs_type, 0))
        uc.mem_write(base + 0x798, struct.pack("<I", speed))
        uc.mem_write(OBJ1 + 0x280, struct.pack("<I", slot))
        uc.mem_write(OBJ1 + 0x140, bytes([proxy]))
        uc.mem_write(OUT1, struct.pack("<I", 0x55))
        uc.mem_write(OUT2, struct.pack("<I", 0x55))
        uc.reg_write(A64.UC_ARM64_REG_X0, OBJ0)
        uc.reg_write(A64.UC_ARM64_REG_X1, OBJ1)
        uc.reg_write(A64.UC_ARM64_REG_X2, OUT1)
        uc.reg_write(A64.UC_ARM64_REG_X3, OUT2)
        uc.reg_write(A64.UC_ARM64_REG_SP, STACK + 0x8000)
        uc.reg_write(A64.UC_ARM64_REG_X30, STOP)
        uc.emu_start(FUNC_OFF, STOP)
        return struct.unpack("<I", uc.mem_read(OUT1, 4))[0], struct.unpack("<I", uc.mem_read(OUT2, 4))[0]

    return call


class Gyro120Fx3Test(unittest.TestCase):
    def test_libraries_are_present_and_pinned(self):
        for step in ("W19", "W20"):
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            path = fx3_run.S3 / name
            self.assertTrue(path.is_file(), f"missing {path}")
            self.assertEqual(c.sha256(path.read_bytes()), sha, step)
            self.assertEqual(_elf_needed(path), [])
            self.assertIn(b"gyro120_fx3_v1", path.read_bytes())

    def test_level_numbers_and_step_ids_do_not_collide(self):
        self.assertEqual(fx3_run.LEVELS["W19"], 3219)
        self.assertEqual(fx3_run.LEVELS["W20"], 3220)
        vals = [fx3_run.LEVELS[k] for k in fx3_run.WRITE_STEPS]
        self.assertEqual(len(set(vals)), len(vals))
        so_names = [v[0].lower() for v in fx3_run.WRITE_STEPS.values()]
        self.assertEqual(len(set(so_names)), len(so_names))
        lower_keys = [k.lower() for k in fx3_run.WRITE_STEPS]
        self.assertEqual(lower_keys.count("w19"), 1)
        self.assertEqual(lower_keys.count("w20"), 1)

    def test_design_header_alignment_and_no_overlap(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
        mp_av, mp_lm = _parse_mp_header()
        self.assertEqual(len(mp_av), 1)
        self.assertEqual(len(mp_lm), 4)
        self.assertEqual(sum(1 for r in mp_lm if r[2] == 1), 1)
        site = design["sites"][0]
        sa = int(site["file_off"], 16)
        self.assertEqual(sa % 4, 0)
        span_lo, span_hi = sa - 16, sa + 20
        for other_path in sorted((ROOT / "windows/tools/modding/designs").glob("*.json")):
            if other_path == DESIGN_PATH:
                continue
            other = json.loads(other_path.read_text(encoding="utf8"))
            for p in other.get("patches", []) + other.get("sites", []):
                if p.get("binary") == "libmpr.so":
                    oa = int(p["file_off"], 16)
                    on = len(p["old"]) // 2
                    self.assertFalse(oa < span_hi and span_lo < oa + on, f"overlap with {other_path.name} at {oa:#x}")

    def test_forms_flags_launchers_and_desktop_options(self):
        self.assertEqual(fx3_apply.STEPS["gyro-120p"], ("W19",))
        self.assertEqual(fx3_apply.STEPS["gyro-120p-putback"], ("W20",))
        for name in ("gyro_120p_apply", "gyro_120p_putback"):
            self.assertTrue((ROOT / "macos" / f"{name}.command").is_file(), name)
            self.assertTrue((ROOT / "windows" / f"{name}.cmd").is_file(), name)
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        actions = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("gyro-120p",), actions)
        self.assertIn(("gyro-120p-putback",), actions)
        self.assertIn("--gyro-120p", opts["extra"])
        self.assertIn(("--gyro-120p",), [tuple(b["args"]) for b in opts["boxes"]])

        run = lambda *args: subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), *args, "--dry-run"],
            capture_output=True, text=True, encoding="utf8", errors="replace",
        )
        for what, step in (("apply", "W19"), ("putback", "W20")):
            r = run(what, "--gyro-120p")
            self.assertEqual(r.returncode, 0, (what, r.stdout[-300:], r.stderr[-300:]))
            order = [ln.split()[1] for ln in r.stdout.splitlines() if ln[:4].strip().rstrip(".").isdigit() and len(ln.split()) > 1]
            self.assertEqual(order[-1] if step == "W19" else order[0], step, order)
        self.assertNotEqual(run("ddxbase-check", "--gyro-120p").returncode, 0)

    def test_selftest_dry_run_and_header_ok(self):
        for what in ("gyro-120p", "gyro-120p-putback"):
            for mode in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), what, mode],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (what, mode, r.stdout[-400:], r.stderr[-400:]))
                if mode == "--selftest":
                    self.assertIn("all checks passed", r.stdout)

        with patch.object(fx3_run, "WHICH", "W19"):
            res19 = fx3_run.write_result(b"readcheck 1 level 19\neuid 0\n== level 19: apply the main-processor sites of gyro120_fx3_v1\nDONE: every site holds the target bytes (apply)\n== done, bytes written before this line: 90\n")
            self.assertTrue(res19["header_ok"] and res19["s3"]["ok"])
        with patch.object(fx3_run, "WHICH", "W20"):
            res20 = fx3_run.write_result(b"readcheck 1 level 20\neuid 0\n== level 20: put back the main-processor sites of gyro120_fx3_v1\nDONE: every site holds the target bytes (put back)\n== done, bytes written before this line: 90\n")
            self.assertTrue(res20["header_ok"] and res20["s3"]["ok"])

    def test_aarch64_elf_emulation_full_lifecycle(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
        site = design["sites"][0]
        sa = int(site["file_off"], 16)
        old_b, new_b = bytes.fromhex(site["old"]), bytes.fromhex(site["new"])

        lm_path = _find_fw("FX3_LIBMPR", "libmpr.so", "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha15/lib/libmpr.so")
        av_path = _find_fw("FX3_AVCAM", "av-cam.bin", "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8/av-cam.bin")
        if lm_path and av_path:
            stock_lm = lm_path.read_bytes()
            full_av = av_path.read_bytes()
            self.assertEqual(hashlib.sha256(stock_lm).hexdigest(), design["artifact_sha256"]["libmpr.so"])
            self.assertEqual(hashlib.sha256(full_av).hexdigest(), design["artifact_sha256"]["av-cam.bin"])
            stock_av = full_av[AV_FIRST:AV_FIRST + AV_BYTES]
        else:
            stock_lm_ba = bytearray(0x0CC000)
            stock_lm_ba[sa:sa + 4] = old_b
            for g in design["guards"]:
                ga = int(g["file_off"], 16)
                gb = bytes.fromhex(g["bytes"])
                stock_lm_ba[ga:ga + len(gb)] = gb
            stock_lm = bytes(stock_lm_ba)
            stock_av_ba = bytearray(AV_BYTES)
            ag = design["av_guards"][0]
            stock_av_ba[int(ag["file_off"], 16) - AV_FIRST:int(ag["file_off"], 16) - AV_FIRST + 16] = bytes.fromhex(ag["bytes"])
            stock_av = bytes(stock_av_ba)

        w19 = fx3_run.S3 / fx3_run.WRITE_STEPS["W19"][0]
        w20 = fx3_run.S3 / fx3_run.WRITE_STEPS["W20"][0]

        lm = bytearray(stock_lm)
        av = bytearray(stock_av)
        out, st = _run_mp_elf(w19, av, lm)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(st["lm_writes"], [(sa, new_b)])
        applied_lm = bytes(lm)

        out2, st2 = _run_mp_elf(w19, av, lm)
        self.assertIn("NOTHING TO DO", out2)
        self.assertEqual(st2["lm_writes"], [])

        out3, st3 = _run_mp_elf(w20, av, lm)
        self.assertIn("DONE: every site holds the target bytes (put back)", out3)
        self.assertEqual(st3["lm_writes"], [(sa, old_b)])
        self.assertEqual(bytes(lm), stock_lm)

        for so, base_lm in ((w19, stock_lm), (w20, applied_lm)):
            bad_av = bytearray(stock_av)
            bad_av[int(design["av_guards"][0]["file_off"], 16) - AV_FIRST] ^= 0x01
            bad_lm = bytearray(base_lm)
            o, s = _run_mp_elf(so, bad_av, bad_lm)
            self.assertEqual(s["lm_writes"], [])
            self.assertIn("nothing is written", o)
            for g in design["guards"]:
                ga = int(g["file_off"], 16)
                gl = len(bytes.fromhex(g["bytes"]))
                for off in {0, gl // 2, gl - 1}:
                    bad_lm = bytearray(base_lm)
                    bad_lm[ga + off] ^= 0x01
                    o, s = _run_mp_elf(so, bytearray(stock_av), bad_lm)
                    self.assertEqual(s["lm_writes"], [])
                    self.assertIn("nothing is written", o)
            bad_lm = bytearray(base_lm)
            bad_lm[sa] ^= 0xFF
            o, s = _run_mp_elf(so, bytearray(stock_av), bad_lm)
            self.assertEqual(s["lm_writes"], [])
            self.assertIn("nothing is written", o)

        for so, base_lm in ((w19, stock_lm), (w20, applied_lm)):
            bad_lm = bytearray(base_lm)
            o, _ = _run_mp_elf(so, bytearray(stock_av), bad_lm, fail_lm_write_readback=True)
            self.assertEqual(bytes(bad_lm), base_lm)
            self.assertIn("NOT DONE:", o)

    def test_aarch64_real_firmware_get_lmb_mlog_matrix_fx3_and_fx3a(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
        av_path = _find_fw("FX3_AVCAM", "av-cam.bin", "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8/av-cam.bin")
        targets = [
            ("fx3_702", _find_fw("FX3_LIBMPR", "libmpr.so", "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha15/lib/libmpr.so"), design["artifact_sha256"]["libmpr.so"]),
            ("fx3a_202", Path(os.environ["FX3A_LIBMPR"]) if os.environ.get("FX3A_LIBMPR") else None, design["artifact_sha256"]["libmpr.so_fx3a_202"]),
        ]
        present = [(name, p, sha) for name, p, sha in targets if p and p.is_file()]
        if not (av_path and present):
            self.skipTest("FX3/FX3A libmpr.so / av-cam.bin not present (set FX3_AVCAM, FX3_LIBMPR, FX3A_LIBMPR)")
        stock_av = av_path.read_bytes()[AV_FIRST:AV_FIRST + AV_BYTES]

        def expected(fps, skip_cap, cap_fps, dev_type, fs_type, speed, patched):
            if not (1 <= fps <= 120):
                return 0
            if not skip_cap and cap_fps > 120:
                return 0
            if dev_type == 9:
                return 1
            if dev_type != 3:
                return 0
            if patched:
                return 1
            if fs_type == 4 and speed > 80:
                return 1
            return 1 if fps <= 60 else 0

        for fw_name, lm_path, exp_sha in present:
            stock_lm = lm_path.read_bytes()
            self.assertEqual(hashlib.sha256(stock_lm).hexdigest(), exp_sha, fw_name)
            lm = bytearray(stock_lm)
            out19, _ = _run_mp_elf(fx3_run.S3 / fx3_run.WRITE_STEPS["W19"][0], bytearray(stock_av), lm)
            self.assertIn("DONE: every site holds the target bytes (apply)", out19, fw_name)
            applied_lm = bytes(lm)
            out20, _ = _run_mp_elf(fx3_run.S3 / fx3_run.WRITE_STEPS["W20"][0], bytearray(stock_av), lm)
            self.assertIn("DONE: every site holds the target bytes (put back)", out20, fw_name)
            self.assertEqual(bytes(lm), stock_lm, fw_name)

            for label, blob, patched in (("stock", stock_lm, False), ("W19", applied_lm, True), ("W20", bytes(lm), False)):
                call = _emu_get_lmb_mlog(blob)
                checked = 0
                for fps in (0, 1, 24, 25, 30, 50, 60, 100, 120, 121):
                    for skip_cap, cap_fps in ((0, 120), (0, 121), (1, 121)):
                        for dev_type, fs_type, speed in ((9, 4, 0), (3, 4, 81), (3, 4, 80), (3, 4, 40), (3, 2, 100), (0, 4, 100)):
                            for proxy in (0, 1):
                                got1, got2 = call(fps, skip_cap, cap_fps, dev_type, fs_type, speed, proxy)
                                exp1 = expected(fps, skip_cap, cap_fps, dev_type, fs_type, speed, patched)
                                exp2 = 0 if proxy else 0xFF
                                self.assertEqual((got1, got2), (exp1, exp2),
                                                 f"{fw_name}/{label} fps={fps} sc={skip_cap} cf={cap_fps} dt={dev_type} fs={fs_type} sp={speed} px={proxy}")
                                checked += 1
                self.assertEqual(checked, 360)


if __name__ == "__main__":
    unittest.main()
