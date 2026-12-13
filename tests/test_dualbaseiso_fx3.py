"""Offline & Unicorn verification tests for dualbaseiso_fx3_v1 (FX3 7.02)."""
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
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(ROOT / "contrib/fx3/dualbaseiso"))

import ct1_common as c  # noqa: E402
import fx3_apply  # noqa: E402
import fx3_run  # noqa: E402
import build_dualbaseiso as bdb  # noqa: E402

DESIGN = ROOT / "contrib/fx3/dualbaseiso/dualbaseiso_fx3_v1.json"
HEADER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/expected_pb_dualbaseiso_fx3_v1.h"
LOCAL_HEADER = ROOT / "contrib/fx3/dualbaseiso/expected_pb_dualbaseiso_fx3_v1.h"


def _elf_needed_and_size(path: Path) -> tuple[int, list[int]]:
    elf = path.read_bytes()
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    dyn = next(
        struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        for k in range(e_phnum)
        if struct.unpack_from("<I", elf, e_phoff + k * e_phentsize)[0] == 2
    )
    needed = []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        tag, val = struct.unpack_from("<qQ", elf, o)
        if tag == 0:
            break
        if tag == 1:
            needed.append(val)
    return len(elf), needed


class DualBaseIsoFx3Tests(unittest.TestCase):
    def test_pinned_libraries_present_size_and_no_needed(self):
        for step in ("q36", "q37", "q38"):
            name, sha, _ = fx3_run.WRITE_STEPS[step]
            p = fx3_run.S3 / name
            self.assertTrue(p.is_file(), f"missing {p}")
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            sz, needed = _elf_needed_and_size(p)
            self.assertLessEqual(sz, 65520, f"{name} exceeds 65520 B: {sz}")
            self.assertEqual(needed, [], f"{name} DT_NEEDED non-empty: {needed}")

    def test_design_and_pb_header_consistency(self):
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        d2 = json.loads((ROOT / "windows/tools/modding/designs/dualbaseiso_fx3_v1.json").read_text(encoding="utf8"))
        self.assertEqual(d, d2)
        self.assertEqual(d["design"], "dualbaseiso_fx3_v1")
        self.assertEqual(d["hooks"], 5)
        self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
        h_text = HEADER.read_text(encoding="utf8")
        self.assertEqual(h_text, LOCAL_HEADER.read_text(encoding="utf8"))
        self.assertIn('#define PB_DESIGN "dualbaseiso_fx3_v1"', h_text)
        m = re.search(r"#define PB_N_S0 (\d+)", h_text)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), d["pb_entries"])

    def test_apply_wiring_and_launchers(self):
        self.assertEqual(fx3_apply.STEPS["dualbaseiso-check"], ("q36",))
        self.assertEqual(fx3_apply.STEPS["dualbaseiso"], ("q36", "q37"))
        self.assertEqual(fx3_apply.STEPS["dualbaseiso-putback"], ("q38",))
        self.assertEqual(fx3_apply.one_session_plan(fx3_apply.STEPS["dualbaseiso"], True), ("q36", "q37"))
        self.assertEqual(fx3_run.LEVELS["q36"], 8536)
        for p in (
            "macos/dualbaseiso_apply.command",
            "macos/dualbaseiso_putback.command",
            "linux/dualbaseiso_apply.sh",
            "linux/dualbaseiso_putback.sh",
            "windows/dualbaseiso_apply.cmd",
            "windows/dualbaseiso_putback.cmd",
        ):
            self.assertTrue((ROOT / p).is_file(), p)

    def test_unicorn_firmware_logic_and_elf_lifecycle(self):
        appfw = Path(os.environ.get("FX3_APPFW") or str(bdb.DEFAULT_FX3_APPFW))
        if not appfw.is_file():
            self.skipTest(f"FX3_APPFW not provided and default extracted path absent: {appfw}")
        z = appfw.read_bytes()
        self.assertEqual(hashlib.sha256(z).hexdigest(), bdb.FX3_SHA256)
        cave_new, _, hook_specs, _, _, _ = bdb.build_artifacts(z)
        built = {
            k: (fx3_run.S3 / fx3_run.WRITE_STEPS[k][0], fx3_run.WRITE_STEPS[k][1], 0)
            for k in ("q36", "q37", "q38")
        }
        log: list[str] = []
        bdb.emu_logic(z, cave_new, hook_specs, log)
        bdb.emu_elf(z, built, cave_new, hook_specs, log)
        self.assertEqual(len(log), 2)

    def test_cli_selftest_modes(self):
        for what in ("dualbaseiso-check", "dualbaseiso", "dualbaseiso-putback"):
            r = subprocess.run(
                [sys.executable, str(CT6 / "fx3_apply.py"), what, "--selftest"],
                cwd=str(ROOT), capture_output=True, text=True, check=True,
            )
            out = r.stdout + r.stderr
            self.assertIn("all checks passed", out)
            self.assertIn("every check passed", out)
            self.assertIn("Self-test only: nothing was sent", out)
            rd = subprocess.run(
                [sys.executable, str(CT6 / "fx3_apply.py"), what, "--dry-run"],
                cwd=str(ROOT), capture_output=True, text=True, check=True,
            )
            self.assertIn("Dry run only: nothing was sent", rd.stdout + rd.stderr)


if __name__ == "__main__":
    unittest.main()
