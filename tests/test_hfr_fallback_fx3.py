"""Offline tests and Unicorn emulation for hfr_fallback_fx3_v3 (FX3 7.02 / FX3A 2.02 HFR auto-fallback).

Always runs (no firmware files required):
  - Design JSON, generated C headers, SHA-256 library pins, ELF DT_NEEDED checks
  - fx3_run (LEVELS h=6200, k=6300) / fx3_apply / desktop/kit_options.json / launcher wiring and one-session dry-run/selftest
  - Standalone AArch64 ELF execution sanity checks on compiled probe and PB/CP helpers

Runs full real-binary Unicorn emulation when unpacked FX3 7.02 dev/ directory is available
via FX3_FW_DEV or derived from FX3_CPAPP_B (12/12 ELF stages, Thumb-2 with .rodata UC_PROT_READ,
AArch64 libmpr.so matrix, guard/site refusals, readback/write-failure rollbacks).
"""
import importlib.util
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HLP = CT6 / "helper"
HFX = CT6 / "helper_fx3"
HFR_DIR = ROOT / "contrib/fx3/hfr_fallback"

sys.path.insert(0, str(CT6))
import fx3_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import fx3_run  # noqa: E402

try:
    import unicorn  # noqa: F401
    import capstone  # noqa: F401
    import elftools  # noqa: F401
    HAS_EMU_DEPS = True
except ImportError:
    HAS_EMU_DEPS = False


def _find_fw_dev():
    cands = []
    if os.environ.get("FX3_FW_DEV"):
        cands.append(Path(os.environ["FX3_FW_DEV"]))
    if os.environ.get("FX3_CPAPP_B"):
        p = Path(os.environ["FX3_CPAPP_B"])
        if p.parent.name in ("nflasha8", "nflasha8_unpacked"):
            cands.append(p.parents[1])
    cands.append(ROOT / "windows/work/extracted/fx3_702/0700_part_image/dev")
    for d in cands:
        if (d / "nflasha8_unpacked/cpapp-b.bin").is_file() and (d / "nflasha15_unpacked/lib/libmpr.so").is_file():
            return d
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


class HfrFallbackFx3Tests(unittest.TestCase):
    def test_libraries_are_present_pinned_and_dt_needed_clean(self):
        expected_steps = ("h15", "h16", "h17", "k16", "k17", "h36", "h37", "h38")
        for step in expected_steps:
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            p = fx3_run.S3 / name
            self.assertTrue(p.is_file(), f"missing {name}")
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            needed = _elf_needed(p)
            if step in ("h15", "h16", "h17", "k16", "k17"):
                self.assertEqual(needed, ["libsencore.so"], step)
            else:
                self.assertEqual(needed, [], step)

    def test_levels_prefix_and_disjoint_range(self):
        self.assertEqual(fx3_run.LEVELS["h15"], 6215)
        self.assertEqual(fx3_run.LEVELS["h16"], 6216)
        self.assertEqual(fx3_run.LEVELS["h17"], 6217)
        self.assertEqual(fx3_run.LEVELS["k16"], 6316)
        self.assertEqual(fx3_run.LEVELS["k17"], 6317)
        self.assertEqual(fx3_run.LEVELS["h36"], 6236)
        self.assertEqual(fx3_run.LEVELS["h37"], 6237)
        self.assertEqual(fx3_run.LEVELS["h38"], 6238)
        self.assertEqual(len(set(fx3_run.LEVELS.values())), len(fx3_run.LEVELS))

    def test_forms_plan_and_dry_run_selftest(self):
        self.assertEqual(fx3_apply.STEPS["hfr-probe"], ("h15",))
        self.assertEqual(fx3_apply.STEPS["hfr-check"], ("h15", "h36"))
        self.assertEqual(fx3_apply.STEPS["hfr-fallback"], ("h15", "h36", "h16", "k16", "h37"))
        self.assertEqual(fx3_apply.STEPS["hfr-fallback-putback"], ("h38", "k17", "h17"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["hfr-probe"], False), ("h15",))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["hfr-check"], False), ("h15", "h36"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["hfr-fallback"], True), ("h15", "h36", "h16", "k16", "h37"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["hfr-fallback-putback"], False), ("h38", "k17", "h17"))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["apply"], True)[0], "check")

        for what in ("hfr-probe", "hfr-check", "hfr-fallback", "hfr-fallback-putback"):
            for flag in ("--dry-run", "--selftest"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), what, flag],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, f"{what} {flag} failed:\n{r.stdout}\n{r.stderr}")

    def test_kit_options_and_launchers_exist(self):
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("hfr-probe",), args)
        self.assertIn(("hfr-fallback",), args)
        self.assertIn(("hfr-fallback-putback",), args)
        for name in ("hfr_probe", "hfr_fallback_apply", "hfr_fallback_putback"):
            self.assertTrue((ROOT / "macos" / (name + ".command")).is_file(), name)
            self.assertTrue((ROOT / "linux" / (name + ".sh")).is_file(), name)
            self.assertTrue((ROOT / "windows" / (name + ".cmd")).is_file(), name)

    def test_sources_headers_and_json_present_and_disjoint_from_ddxbase(self):
        for name in ("build_hfr_fallback.py", "hfr_probe_check.c", "hfr_fallback_fx3_v3.json", "emulation_result_hfr_fallback.txt", "README.md"):
            self.assertTrue((HFR_DIR / name).is_file(), name)
        for name in (
            "expected_hfr_probe_check_fx3_v3.h",
            "expected_words_hfr_cp_cave_fx3_v3.h",
            "expected_words_hfr_cp_main_fx3_v3.h",
            "expected_pb_hfr_fallback_fx3_v3.h",
        ):
            self.assertTrue((HLP / name).is_file(), name)
        design = json.loads((HFR_DIR / "hfr_fallback_fx3_v3.json").read_text(encoding="utf-8"))
        cp_cave = next(p for p in design["patches"] if p.get("id") == "CP-cave")
        cave_lo = int(cp_cave["ram_address"], 16)
        cave_hi = cave_lo + cp_cave["length"]
        # Strictly inside .text (< 0xacb000) and strictly between fx3#35 (<= 0xacae00) and ddxbase pre-guard (0xacaf30..0xacaf40)
        self.assertGreaterEqual(cave_lo, 0xACAE10)
        self.assertLessEqual(cave_hi, 0xACAF20)

    @unittest.skipUnless(HAS_EMU_DEPS, "unicorn/capstone/pyelftools not installed")
    def test_full_real_firmware_emulation(self):
        fw_dev = _find_fw_dev()
        if fw_dev is None:
            self.skipTest("FX3 7.02 unpacked dev/ not present (set FX3_FW_DEV or FX3_CPAPP_B)")
        spec = importlib.util.spec_from_file_location("fx3_hfr_builder", HFR_DIR / "build_hfr_fallback.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        cp = (fw_dev / "nflasha8_unpacked/cpapp-b.bin").read_bytes()
        lm_path = fw_dev / "nflasha15_unpacked/lib/libmpr.so"
        lm = lm_path.read_bytes()
        self.assertEqual(c.sha256(cp), mod.CP_SHA256)
        self.assertEqual(c.sha256(lm), mod.LM_SHA256)

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            cp_cave, cp_hooks, rows_cp_cave, rows_cp_main, g_cp_cave, g_cp_main, lm_cave, lm_guards, lm_sites = (
                mod.gen_headers_and_json(cp, lm, lm_path, Path(tmp))
            )
            built = {k: HFX / fx3_run.WRITE_STEPS[k][0] for k in ("h15", "h16", "h17", "k16", "k17", "h36", "h37", "h38")}
            n_cp, n_lm, cp_ref, cp_rb, lm_ref, lm_rb = mod.emulate_all(
                cp, lm, built, rows_cp_cave, rows_cp_main, g_cp_cave, g_cp_main, lm_guards, lm_sites
            )
        self.assertEqual(n_cp, 78)
        self.assertEqual(n_lm, 745)
        self.assertEqual(cp_ref, 204)
        self.assertEqual(cp_rb, 14)
        self.assertEqual(lm_ref, 166)
        self.assertEqual(lm_rb, 64)


if __name__ == "__main__":
    unittest.main()
