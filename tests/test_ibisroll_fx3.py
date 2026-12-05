"""Offline verification, AArch64 ELF emulation, and ARM32 Thumb-2 Unicorn tests for 4-Axis Anamorphic IBIS Roll Lock (`ibisroll_fx3_v1`, r16 / r17).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn import arm64_const as A64
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import ct1_common as c  # noqa: E402
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402
import one_session as osn  # noqa: E402

BASE = 0x108000
DESIGN_PATH = ROOT / "windows/tools/modding/designs/ibisroll_fx3_v1.json"
HEADER_PATH = CT6 / "helper/expected_words_ibisroll_fx3_v1.h"


def _find_cpapp():
    candidates = []
    if os.environ.get("FX3_CPAPP_B"):
        candidates.append(Path(os.environ["FX3_CPAPP_B"]))
    if os.environ.get("FX3_FW_DIR"):
        fw_dir = Path(os.environ["FX3_FW_DIR"])
        candidates.extend([fw_dir / "nflasha8/cpapp-b.bin", fw_dir / "nflasha8_unpacked/cpapp-b.bin"])
    candidates.extend([
        ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8/cpapp-b.bin",
        ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin",
    ])
    for p in candidates:
        if p.is_file():
            return p
    return None


def parse_header():
    text = HEADER_PATH.read_text(encoding="utf8")
    words_block = text.split("ram_words[] = {")[1].split("};")[0]
    words = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", words_block):
        addr = int(m.group(1), 16)
        stock = bytes(int(x, 16) for x in m.group(2).split(","))
        changed = bytes(int(x, 16) for x in m.group(3).split(","))
        words.append((addr, stock, changed))
    guards_block = text.split("ram_guards[] = {")[1].split("};")[0]
    guards = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*\{([^}]+)\}\s*\}", guards_block):
        addr = int(m.group(1), 16)
        length = int(m.group(2))
        raw = bytes(int(x, 16) for x in m.group(3).split(","))[:length]
        guards.append((addr, length, raw))
    return words, guards


def encode_thumb_movw(rd, imm16):
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    return struct.pack("<HH", 0xF240 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)


def encode_thumb_bw(from_addr, to_addr):
    offset = to_addr - (from_addr + 4)
    imm24 = offset >> 1
    s = (imm24 >> 23) & 1
    i1 = (~((imm24 >> 22) & 1) ^ s) & 1
    i2 = (~((imm24 >> 21) & 1) ^ s) & 1
    imm10 = (imm24 >> 11) & 0x3FF
    imm11 = imm24 & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0x9000 | (i1 << 13) | (1 << 12) | (i2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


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


def _load_elf_arm64(so_path):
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
    return mu, SOB, STUB, BUF, PHYS, STACK, STOP, init


def _run_write_elf(so_path, ram, fail_readback_after=None):
    mu, _SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_elf_arm64(so_path)
    st = {"out": bytearray(), "writes": [], "alloc": 0, "n_writes": 0, "corrupt_next_read": False, "fds": {}}
    X = lambda n: getattr(A64, "UC_ARM64_REG_X%d" % n)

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
            if d == 0:
                assert dst == PHYS and src >= BASE and src + n <= BASE + len(ram)
                data = bytearray(ram[src - BASE:src - BASE + n])
                if st["corrupt_next_read"]:
                    for i in range(len(data)):
                        data[i] ^= 0x55
                    st["corrupt_next_read"] = False
                uc.mem_write(BUF, bytes(data))
            elif d == 1:
                assert src == PHYS and n == 64 and (dst & 63) == 0
                old_line = bytes(ram[dst - BASE:dst - BASE + 64])
                new_line = bytes(uc.mem_read(BUF, 64))
                diffs = [i for i in range(64) if old_line[i] != new_line[i]]
                ram[dst - BASE:dst - BASE + 64] = new_line
                st["writes"].append((dst, diffs))
                st["n_writes"] += 1
                if fail_readback_after is not None and st["n_writes"] == fail_readback_after:
                    st["corrupt_next_read"] = True
            else:
                raise AssertionError("bad DMA dir %d" % d)
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, _a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            if path == "/dev/mem":
                r = 4
            elif path.endswith("readcheck_result.txt"):
                r = 3
            elif path.startswith("/proc/"):
                r = 5
                st["fds"][5] = [b"im.elf\x00", 0]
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
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 57:
            st["fds"].pop(a0, None)
            r = 0
        elif nr == 222:
            assert a4 == 4 and a5 == PHYS
            r = BUF
        elif nr in (61, 78, 160, 215, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError("unexpected syscall %d" % nr)
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0
    return st["out"].decode(), st


def _make_fx3a_check_bytes():
    exp = fx3_run.expected()
    file_shas = dict(fx3_run.FX3A_202_ID_FILES)
    page_shas = dict(fx3_run.FX3A_202_ID_PAGES)
    lines = ["fx3read fx3read_v2 check for ILME-FX3 7.02; read-only", "== identity: files of this process"]
    for name, ref_sha in exp["id_files"].items():
        sha = file_shas[name]
        tag = "SAME as the 7.02 update" if sha == ref_sha else "DIFFERS from the 7.02 update"
        lines.append(f"file {name} path /usr/lib{name} mapped 0x7f00000000")
        lines.append(f"  bytes 1000 sha256 {sha}  {tag}")
    lines.append("== identity: coprocessor code pages")
    for addr, ref_sha in exp["id_pages"].items():
        sha = page_shas[addr]
        tag = "SAME as the 7.02 update" if sha == ref_sha else "DIFFERS from the 7.02 update"
        lines.append(f"page {addr} sha256 {sha}  {tag}")
    lines.append("== coprocessor sites")
    for s in exp["cp_sites"]:
        lines.append(f"site {s['name']} {s['address']} len {s['length']} bytes 00000000  STOCK")
    lines.append("== main-processor sites: libmpr.so in this process")
    for i in range(exp["lm_sites"]):
        lines.append(f"lm {hex(0x200000 + i * 4)} at {hex(0x7f00200000 + i * 4)} bytes 00000000  STOCK")
    lines.append("== main-processor sites: av-cam.bin in kernel memory")
    for g in exp["av_guards"]:
        lines.append(f"guard {g} 0x100000 len 16  SAME")
    for i in range(exp["av_sites"]):
        lines.append(f"av {hex(0x300000 + i * 4)} bytes 00000000  STOCK")
    lines.extend(["== summary", "places not as the 7.02 update or not read: 2", "VERDICT NOT READY", "== done", ""])
    return "\n".join(lines).encode("utf8")


class IbisRollFx3Test(unittest.TestCase):
    def setUp(self):
        fx3_run.set_target_firmware("7.02")
        fx3_run.use("check")

    def tearDown(self):
        fx3_run.set_target_firmware("7.02")
        fx3_run.use("check")

    def test_libraries_are_present_and_pinned(self):
        for step in ("r16", "r17"):
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            path = fx3_run.S3 / name
            self.assertTrue(path.is_file(), f"missing {path}")
            self.assertEqual(c.sha256(path.read_bytes()), sha, step)
            self.assertEqual(_elf_needed(path), ["libsencore.so"])
            self.assertIn(b"ibisroll_fx3_v1", path.read_bytes())

    def test_level_numbers_and_step_ids_do_not_collide(self):
        self.assertEqual(fx3_run.LEVELS["r16"], 3616)
        self.assertEqual(fx3_run.LEVELS["r17"], 3617)
        vals = [fx3_run.LEVELS[k] for k in fx3_run.WRITE_STEPS]
        self.assertEqual(len(set(vals)), len(vals))
        lower_keys = [k.lower() for k in fx3_run.WRITE_STEPS]
        self.assertEqual(len(set(lower_keys)), len(lower_keys))

    def test_design_header_alignment_and_no_overlap(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
        words, guards = parse_header()
        self.assertEqual(len(words), 5)
        self.assertEqual(len(design["sites"]), 5)
        self.assertEqual(len(guards), 7)
        self.assertEqual(len(design["guards"]), 7)
        for s, (wa, ws, wc) in zip(design["sites"], words):
            sa = int(s["ram_address"], 16)
            self.assertEqual(sa, wa)
            self.assertEqual(sa % 4, 0)
            self.assertLessEqual(sa & 63, 60)
            self.assertEqual(bytes.fromhex(s["old"]), ws)
            self.assertEqual(bytes.fromhex(s["new"]), wc)
            self.assertNotEqual(ws, wc)
        for g, (ga, gl, gb) in zip(design["guards"], guards):
            self.assertEqual(int(g["ram_address"], 16), ga)
            self.assertTrue(0 < gl <= 16)
            self.assertEqual(bytes.fromhex(g["bytes"]), gb)
            for wa, _, _ in words:
                self.assertFalse(ga < wa + 4 and wa < ga + gl)
        my_spans = [(wa, wa + 4) for wa, _, _ in words]
        for other_path in sorted((ROOT / "windows/tools/modding/designs").glob("*.json")):
            if other_path == DESIGN_PATH:
                continue
            other = json.loads(other_path.read_text(encoding="utf8"))
            for item in other.get("sites", []):
                if "ram_address" in item:
                    oa = int(item["ram_address"], 16)
                    on = len(item.get("old", "")) // 2
                    for a0, a1 in my_spans:
                        self.assertFalse(oa < a1 and a0 < oa + on, f"overlap with {other_path.name} at {oa:#x}")

    def test_forms_flags_launchers_and_desktop_options(self):
        self.assertEqual(fx3_apply.STEPS["ibis-roll-lock"], ("r16",))
        self.assertEqual(fx3_apply.STEPS["ibis-roll-lock-putback"], ("r17",))
        for name in ("ibis_roll_lock_apply", "ibis_roll_lock_putback"):
            self.assertTrue((ROOT / "macos" / f"{name}.command").is_file(), name)
            self.assertTrue((ROOT / "windows" / f"{name}.cmd").is_file(), name)
            self.assertTrue((ROOT / "linux" / f"{name}.sh").is_file(), name)
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        actions = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("ibis-roll-lock",), actions)
        self.assertIn(("ibis-roll-lock-putback",), actions)
        self.assertIn("--ibis-roll-lock", opts["extra"])
        box_args = [tuple(b["args"]) for b in opts["boxes"]]
        self.assertIn(("--ibis-roll-lock",), box_args)

        run = lambda *args: subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), *args, "--dry-run"],
            capture_output=True, text=True, encoding="utf8", errors="replace",
        )
        for what, step in (
            ("apply", "r16"), ("putback", "r17"),
            ("apply4224", "r16"), ("putback4224", "r17"),
            ("realrows", "r16"), ("realrows-putback", "r17"),
        ):
            r = run(what, "--ibis-roll-lock")
            self.assertEqual(r.returncode, 0, (what, r.stdout[-300:], r.stderr[-300:]))
            order = [ln.split()[1] for ln in r.stdout.splitlines() if ln[:4].strip().rstrip(".").isdigit() and len(ln.split()) > 1]
            if step == "r16":
                self.assertEqual(order[-1], "r16", order)
            else:
                self.assertEqual(order[0], "r17", order)
        self.assertNotEqual(run("ddxbase-check", "--ibis-roll-lock").returncode, 0)

    def test_selftest_dry_run_and_header_ok(self):
        for what in ("ibis-roll-lock", "ibis-roll-lock-putback"):
            for mode in ("--selftest", "--dry-run"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), what, mode],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (what, mode, r.stdout[-400:], r.stderr[-400:]))
                if mode == "--selftest":
                    self.assertIn("every check passed", r.stdout)

        with patch.object(fx3_run, "WHICH", "r16"):
            res16 = fx3_run.write_result(b"readcheck 1 level 16\neuid 0\n== level 16: apply the words of ibisroll_fx3_v1\nDONE: every site holds the target bytes (apply)\n== done, bytes written before this line: 90\n")
            self.assertTrue(res16["header_ok"])
            self.assertTrue(res16["s3"]["ok"])
        with patch.object(fx3_run, "WHICH", "r17"):
            res17 = fx3_run.write_result(b"readcheck 1 level 17\neuid 0\n== level 17: put back the words of ibisroll_fx3_v1\nDONE: every site holds the target bytes (put back)\n== done, bytes written before this line: 100\n")
            self.assertTrue(res17["header_ok"])
            self.assertTrue(res17["s3"]["ok"])

    def test_fx3a_202_compatibility_and_cross_build_refusal(self):
        fx3a_bytes = _make_fx3a_check_bytes()
        fx3a_facts = fx3_run.check_result(fx3a_bytes)
        fx3_run.set_target_firmware("7.02")
        ok_702, msg_702 = fx3_apply.check_ready(fx3a_facts)
        self.assertFalse(ok_702)
        self.assertIn("fx3a_202", msg_702)

        fx3_run.set_target_firmware("2.02")
        ok_202, _ = fx3_apply.check_ready(fx3a_facts)
        self.assertTrue(ok_202)

        keep_run_helper = fx3_run.run_helper
        keep_private = c.PRIVATE_ROOT
        try:
            for steps in (
                fx3_apply.STEPS["ibis-roll-lock"],
                fx3_apply.STEPS["ibis-roll-lock-putback"],
                fx3_apply.STEPS["apply"] + ("S16", "I19", "r16"),
            ):
                plan = fx3_apply.one_session_plan(steps, steps[0] != "r17")
                _, ad = fx3_apply.kit_adapter(plan)
                libs = osn.libraries(plan, ad)

                def connect_sim(_session, ad=ad, libs=libs, plan=plan):
                    ad.prepare(plan[0])
                    sim = ad.make_sim(plan[0], libs[ad.key(plan[0])])
                    shas = {c.sha256(b) for b in libs.values()}
                    rules = dict(fx3_run.R.rules(libs[ad.key(plan[0])]))
                    rules[(c.PFUNC_ADJUST, 0x1001, fx3_run.R.SET_FILE2)] = (
                        "SET_FILE2",
                        lambda p: p[:3] == b"\x00\xff\x00" and c.sha256(p[3:]) in shas,
                    )
                    sim.rules = rules
                    fx3_run.run_helper = lambda data: (fx3a_bytes, "canned") if fx3_run.WHICH == "check" else keep_run_helper(data)
                    return sim

                with tempfile.TemporaryDirectory() as tmp:
                    c.PRIVATE_ROOT = Path(tmp)
                    res = osn.run_live(
                        plan, libs, ad, "2.02",
                        connect=connect_sim,
                        record={"which": "one_session", "model": fx3_run.MODEL, "build": fx3_run.BUILD},
                    )
                self.assertEqual(res["one_session"]["done"], len(plan))
                self.assertEqual(res["build"], "fx3a_202")
        finally:
            fx3_run.run_helper = keep_run_helper
            c.PRIVATE_ROOT = keep_private

    def test_aarch64_elf_emulation_full_lifecycle(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
        cp_path = _find_cpapp()
        if cp_path is not None:
            stock = cp_path.read_bytes()
            self.assertEqual(hashlib.sha256(stock).hexdigest(), design["artifact_sha256"])
        else:
            max_end = max(int(e["ram_address"], 16) + 64 for e in design["sites"] + design["guards"])
            buf = bytearray(((max_end - BASE + 0x1FFF) & ~0xFFF))
            for s in design["sites"]:
                a = int(s["ram_address"], 16) - BASE
                buf[a:a + 4] = bytes.fromhex(s["old"])
            for g in design["guards"]:
                a = int(g["ram_address"], 16) - BASE
                b = bytes.fromhex(g["bytes"])
                buf[a:a + len(b)] = b
            stock = bytes(buf)

        r16 = fx3_run.S3 / fx3_run.WRITE_STEPS["r16"][0]
        r17 = fx3_run.S3 / fx3_run.WRITE_STEPS["r17"][0]

        ram = bytearray(stock)
        # 1. Clean apply (r16) -> 5 cache-line DMA writes
        out, st = _run_write_elf(r16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 5)
        expected_applied = bytearray(stock)
        for s in design["sites"]:
            a = int(s["ram_address"], 16) - BASE
            expected_applied[a:a + 4] = bytes.fromhex(s["new"])
        self.assertEqual(bytes(ram), bytes(expected_applied))

        # 2. Idempotency: re-running r16 writes 0 bytes
        out2, st2 = _run_write_elf(r16, ram)
        self.assertEqual(len(st2["writes"]), 0)
        self.assertIn("NOTHING TO DO", out2)

        # 3. Putback (r17) -> 5 cache-line DMA writes, bit-exact stock restored
        out3, st3 = _run_write_elf(r17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out3)
        self.assertEqual(len(st3["writes"]), 5)
        self.assertEqual(bytes(ram), stock)

        # 4. Guard-flip & foreign-site refusals across both r16 and r17 (0 writes!)
        for so, base_img in ((r16, stock), (r17, bytes(expected_applied))):
            for g in design["guards"]:
                ga = int(g["ram_address"], 16) - BASE
                gl = len(bytes.fromhex(g["bytes"]))
                for off in {0, gl // 2, gl - 1}:
                    bad = bytearray(base_img)
                    bad[ga + off] ^= 0x01
                    snap = bytes(bad)
                    o, s = _run_write_elf(so, bad)
                    self.assertEqual(len(s["writes"]), 0)
                    self.assertEqual(bytes(bad), snap)
                    self.assertIn("nothing is written", o)
            for s_row in design["sites"]:
                sa = int(s_row["ram_address"], 16) - BASE
                bad = bytearray(base_img)
                bad[sa] ^= 0xFF
                snap = bytes(bad)
                o, s = _run_write_elf(so, bad)
                self.assertEqual(len(s["writes"]), 0)
                self.assertEqual(bytes(bad), snap)
                self.assertIn("nothing is written", o)

        # 5. Readback-failure rollbacks restore bit-exact state
        for so, base_img in ((r16, stock), (r17, bytes(expected_applied))):
            for fail_k in (1, 3, 5):
                bad = bytearray(base_img)
                o, _ = _run_write_elf(so, bad, fail_readback_after=fail_k)
                self.assertEqual(bytes(bad), base_img)
                self.assertTrue("put back" in o or "rolled" in o or "did not stick" in o, o)

    def test_arm32_thumb2_roll_lock_and_putback_from_design(self):
        """ARM32 Thumb-2 Unicorn emulation proving Roll lock disables Roll IBIS & getters while preserving Pitch/Yaw, and putback restores 5-axis stock."""
        words, guards = parse_header()
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for base, size in ((0x00969000, 0x9000), (0x0116A000, 0x1000), (0x01391000, 0x2000), (0x01434000, 0x1000), (0x02000000, 0x2000)):
            uc.mem_map(base, size)

        for addr, stock, _ in words:
            uc.mem_write(addr, stock)
        for addr, _, raw in guards:
            uc.mem_write(addr, raw)
        uc.mem_write(0x0096A65C, bytes.fromhex("f0b503af"))          # push {r4..r7, lr}; add r7, sp, #0xc
        uc.mem_write(0x0096A684, bytes.fromhex("0880") + encode_thumb_bw(0x0096A686, 0x0096AF54))  # strh r0,[r1]; b.w 0x96af54
        uc.mem_write(0x0096AF54, bytes.fromhex("09b0bde8000ff0bd"))  # add sp,#0x24; pop.w {r8..fp}; pop {r4..r7,pc}
        uc.mem_write(0x00971180, bytes.fromhex("00207047"))          # movs r0, #0 (roll enabled); bx lr
        uc.mem_write(0x0096A730, encode_thumb_movw(0, 0x5A15) + bytes.fromhex("8446") + encode_thumb_bw(0x0096A736, 0x0096AF54))
        RET = 0x00971F00
        uc.mem_write(RET, bytes.fromhex("00be"))

        def run_func(pc_addr, r0=0, r1=0):
            uc.reg_write(UC_ARM_REG_SP, 0x02001800)
            uc.reg_write(UC_ARM_REG_LR, RET | 1)
            uc.reg_write(UC_ARM_REG_R0, r0)
            uc.reg_write(UC_ARM_REG_R1, r1)
            uc.reg_write(UC_ARM_REG_R12, 0)
            uc.emu_start(pc_addr | 1, RET)
            return uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R12)

        def seed_state():
            uc.mem_write(0x01434098, struct.pack("<HHh", 0x1234, 0x5678, -450))
            uc.mem_write(0x0116ACC0 + 0x0C, struct.pack("<HH", 0x0ABC, 0x0DEF))

        # 1. Stock (5-axis)
        seed_state()
        _, r12 = run_func(0x0096A65C)
        self.assertEqual(r12, 0x5A15)
        run_func(0x0096B154, r0=0x0116ACC0 + 0x1C, r1=0x0116ACC0 + 0x1E)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x1C, 4)), (0x1234, 0x5678))
        r_ang1, _ = run_func(0x0096B16E)
        r_ang2, _ = run_func(0x0096B17C)
        self.assertEqual(struct.unpack("<h", struct.pack("<H", r_ang1 & 0xFFFF))[0], -450)
        self.assertEqual(struct.unpack("<h", struct.pack("<H", r_ang2 & 0xFFFF))[0], -450)

        # 2. Apply r16
        for addr, _, changed in words:
            uc.mem_write(addr, changed)
        uc.ctl_remove_cache(0x00969000, 0x00972000)
        seed_state()
        _, r12 = run_func(0x0096A65C)
        self.assertEqual(r12, 0)
        self.assertEqual(struct.unpack("<H", uc.mem_read(0x01434098, 2))[0], 0)
        run_func(0x0096B154, r0=0x0116ACC0 + 0x1C, r1=0x0116ACC0 + 0x1E)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x1C, 4)), (0, 0))
        self.assertEqual((run_func(0x0096B16E)[0], run_func(0x0096B17C)[0]), (0, 0))
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x0C, 4)), (0x0ABC, 0x0DEF))

        # 3. Putback r17
        for addr, stock, _ in words:
            uc.mem_write(addr, stock)
        uc.ctl_remove_cache(0x00969000, 0x00972000)
        seed_state()
        _, r12 = run_func(0x0096A65C)
        self.assertEqual(r12, 0x5A15)
        run_func(0x0096B154, r0=0x0116ACC0 + 0x1C, r1=0x0116ACC0 + 0x1E)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x1C, 4)), (0x1234, 0x5678))
        r_ang1, _ = run_func(0x0096B16E)
        r_ang2, _ = run_func(0x0096B17C)
        self.assertEqual(struct.unpack("<h", struct.pack("<H", r_ang1 & 0xFFFF))[0], -450)
        self.assertEqual(struct.unpack("<h", struct.pack("<H", r_ang2 & 0xFFFF))[0], -450)

    def test_arm32_thumb2_full_cpapp_when_present(self):
        """When FX3 7.02 cpapp-b.bin is available, patch via compiled r16/r17 AArch64 ELFs and run the real reset block and getters in Unicorn."""
        cpapp_path = _find_cpapp()
        if cpapp_path is None:
            self.skipTest("FX3 7.02 cpapp-b.bin not present (set FX3_CPAPP_B to enable real-firmware ARM32 emulation)")
        stock = cpapp_path.read_bytes()
        self.assertEqual(hashlib.sha256(stock).hexdigest(), json.loads(DESIGN_PATH.read_text(encoding="utf8"))["artifact_sha256"])

        ram = bytearray(stock)
        _run_write_elf(fx3_run.S3 / fx3_run.WRITE_STEPS["r16"][0], ram)
        applied_bytes = bytes(ram)
        _run_write_elf(fx3_run.S3 / fx3_run.WRITE_STEPS["r17"][0], ram)
        self.assertEqual(bytes(ram), stock)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for base, size in ((0x00969000, 0x9000), (0x0116A000, 0x1000), (0x01391000, 0x2000), (0x01434000, 0x1000), (0x0147A000, 0x1000), (0x02000000, 0x2000)):
            uc.mem_map(base, size)
        uc.mem_write(0x00969000, stock[0x00969000 - BASE:0x00972000 - BASE])

        uc.mem_write(0x01391C00, struct.pack("<HH", 0, 0x0042))
        uc.mem_write(0x01391D04, struct.pack("<I", 0x01391C00))
        uc.mem_write(0x0116AB88 + 0x1C, struct.pack("<I", 0))
        RET = 0x00971F00
        uc.mem_write(RET, bytes.fromhex("00be"))

        # Sentinel at 0x0096a730..0x0096a73a to observe stock 5-axis integration branch
        sentinel = encode_thumb_movw(0, 0x5A15) + bytes.fromhex("8446") + encode_thumb_bw(0x0096A736, 0x0096AF54)
        uc.mem_write(0x0096A730, sentinel)

        def run_fn(addr, r0=0, r1=0):
            uc.reg_write(UC_ARM_REG_SP, 0x02001800)
            uc.reg_write(UC_ARM_REG_LR, RET | 1)
            uc.reg_write(UC_ARM_REG_R0, r0)
            uc.reg_write(UC_ARM_REG_R1, r1)
            uc.reg_write(UC_ARM_REG_R12, 0)
            uc.emu_start(addr | 1, RET)
            return uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R12)

        def seed():
            uc.mem_write(0x01434096, struct.pack("<HHHH", 0x1111, 0x1234, 0x5678, 0xFE3E))
            uc.mem_write(0x013918CC, struct.pack("<4I", 10, 20, 30, 40))
            uc.mem_write(0x013918E4, struct.pack("<5I", 50, 60, 70, 80, 90))
            uc.mem_write(0x0147A2A8, bytes([0, 7, 8]))
            uc.mem_write(0x0116ACC0 + 0x0C, struct.pack("<HH", 0x0ABC, 0x0DEF))

        # 1. Stock
        seed()
        _, r12 = run_fn(0x0096A65C)
        self.assertEqual(r12, 0x5A15)
        run_fn(0x00969F9C)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x1C, 4)), (0x1234, 0x5678))

        # 2. Applied via ELF r16
        uc.mem_write(0x00969000, applied_bytes[0x00969000 - BASE:0x00972000 - BASE])
        uc.mem_write(0x0096A730, sentinel)
        uc.ctl_remove_cache(0x00969000, 0x00972000)
        seed()
        _, r12 = run_fn(0x0096A65C)
        self.assertEqual(r12, 0)
        self.assertEqual(struct.unpack("<H", uc.mem_read(0x01434098, 2))[0], 0)
        self.assertEqual(struct.unpack("<H", uc.mem_read(0x0143409C, 2))[0], 0)
        self.assertEqual(struct.unpack("<H", uc.mem_read(0x01434096, 2))[0], 0)
        self.assertEqual(struct.unpack("<4I", uc.mem_read(0x013918CC, 16)), (0, 0, 0, 0))
        self.assertEqual(struct.unpack("<5I", uc.mem_read(0x013918E4, 20)), (0, 0, 0, 0, 0))
        self.assertEqual(list(uc.mem_read(0x0147A2A8, 3)), [1, 0, 0])
        run_fn(0x00969F9C)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x1C, 4)), (0, 0))
        self.assertEqual(run_fn(0x0096B16E)[0], 0)
        self.assertEqual(run_fn(0x0096B17C)[0], 0)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x0C, 4)), (0x0ABC, 0x0DEF))

        # 3. Putback via ELF r17
        uc.mem_write(0x00969000, stock[0x00969000 - BASE:0x00972000 - BASE])
        uc.mem_write(0x0096A730, sentinel)
        uc.ctl_remove_cache(0x00969000, 0x00972000)
        seed()
        _, r12 = run_fn(0x0096A65C)
        self.assertEqual(r12, 0x5A15)
        run_fn(0x00969F9C)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x0116ACC0 + 0x1C, 4)), (0x1234, 0x5678))


if __name__ == "__main__":
    unittest.main()
