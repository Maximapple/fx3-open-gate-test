import hashlib
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import fx3_run as R
import fx3_apply as A

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    n = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    n += 1
    return n


class Wave28FFx3Tests(unittest.TestCase):
    def test_fx3a_rt300_pinned_clean_and_wired(self):
        entries = [
            ("RT26", "libJit_fx3a_rt300_apply.so", "66ca18e43e465c7a3e48126aba3be9f1bb425aca2dbe1187afaab00751aef0a3", 8526, 0),
            ("RT27", "libJit_fx3a_rt300_putback.so", "64fd4201e62f08a40afefbbfe15d2dd609c09d75ba6dfda07cca8a36d5faa252", 8527, 0),
        ]
        for step, fn, want_sha, want_lvl, want_needed in entries:
            b = (CT6 / "helper_fx3" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.WRITE_STEPS[step][:2], (fn, want_sha))
            self.assertEqual(R.PINS[step], (fn, want_sha))
            self.assertEqual(R.LEVELS[step], want_lvl)
        self.assertEqual(A.STEPS["og-remaintime-300m-fx3a"], ("RT26",))
        self.assertEqual(A.STEPS["og-remaintime-300m-fx3a-putback"], ("RT27",))
        # FX3 7.02 RT16/RT17 remains intact alongside FX3A RT26/RT27
        self.assertEqual(A.STEPS["og-remaintime-300m"], ("RT16",))
        self.assertEqual(A.STEPS["og-remaintime-300m-putback"], ("RT17",))
        vals = list(R.LEVELS.values())
        self.assertEqual(len(vals), len(set(vals)))

    def test_cli_dry_run(self):
        for cmd, step in (("og-remaintime-300m-fx3a", "RT26"), ("og-remaintime-300m-fx3a-putback", "RT27")):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "fx3_apply.py"), cmd, "--dry-run"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn(step, r.stdout)
            self.assertIn("OFFLINE-EMULATED ONLY", r.stdout)


if __name__ == "__main__":
    unittest.main()
